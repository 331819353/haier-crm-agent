"""Test configuration for the backend test suite.

Sets up sys.path and pre-mocks modules that would cause circular import
issues when unit-testing lightweight config/registry code in isolation.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import pytest_asyncio

# 网关在 pytest 收集模块时就会读取项目配置，此时普通 fixture 尚未运行。
# 给离线测试提供无凭证的占位地址。飞书的共用库测试由 make test-feishu-pg 显式开启，
# 仅使用本机受保护的连接配置，不从这些占位变量或 TEST_POSTGRES_URI 选择实例。
os.environ.setdefault("DATABASE_URL", "postgresql://deerflow@postgres.invalid/deerflow")
# config.yaml 的 database 段用 $DEER_FLOW_POSTGRES_DSN / $POSTGRES_SCHEMA 引用。
# 纯配置解析类用例（不连库）在收集阶段就需要这些变量存在，否则 AppConfig.resolve_env_variables
# 会直接抛 ValueError。这里只补离线占位值。
os.environ.setdefault("DEER_FLOW_POSTGRES_DSN", os.environ["DATABASE_URL"])
os.environ.setdefault("POSTGRES_SCHEMA", "feishurobot")

# Make 'app' and 'deerflow' importable from any working directory
sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

# Break the circular import chain that exists in production code:
#   deerflow.subagents.__init__
#     -> .executor (SubagentExecutor, SubagentResult)
#       -> deerflow.agents.thread_state
#         -> deerflow.agents.__init__
#           -> lead_agent.agent
#             -> subagent_limit_middleware
#               -> deerflow.subagents.executor  <-- circular!
#
# By injecting a mock for deerflow.subagents.executor *before* any test module
# triggers the import, __init__.py's "from .executor import ..." succeeds
# immediately without running the real executor module.
_executor_mock = MagicMock()
_executor_mock.SubagentExecutor = MagicMock
_executor_mock.SubagentResult = MagicMock
_executor_mock.SubagentStatus = MagicMock
_executor_mock.MAX_CONCURRENT_SUBAGENTS = 3
_executor_mock.get_background_task_result = MagicMock()

sys.modules["deerflow.subagents.executor"] = _executor_mock


@pytest.fixture
def feishu_agent_db(monkeypatch, tmp_path):
    """Keep both SQL writes and any agent file cleanup scoped to the current test."""
    from support.feishu_postgres import agent_database

    monkeypatch.setenv("DEER_FLOW_HOME", str(tmp_path))
    monkeypatch.setattr("deerflow.config.paths._paths", None)
    with agent_database(monkeypatch) as db:
        yield db


@pytest_asyncio.fixture
async def feishu_run_sessions():
    """Share a single rollback-only transaction across the gateway repositories."""
    from support.feishu_postgres import WORKER_TABLES, postgres_sessions

    async with postgres_sessions(WORKER_TABLES) as sessions:
        yield sessions


@pytest_asyncio.fixture
async def feishu_graph_connection():
    """Give LangGraph its own rollback-only connection, independent of concurrent ORM savepoints.

    The gateway already migrated the shared tables. Copy only their structure
    to avoid running LangGraph's non-transactional concurrent index builds.
    """
    from support.feishu_postgres import postgres_sessions

    async with postgres_sessions((), psycopg=True) as sessions:
        connection = sessions.kw["bind"]
        for table in ("checkpoints", "checkpoint_blobs", "checkpoint_writes", "store"):
            await connection.exec_driver_sql(f'CREATE TABLE "{table}" (LIKE feishurobot."{table}" INCLUDING ALL)')
        yield (await connection.get_raw_connection()).driver_connection


@pytest.fixture
def agent_definition_paths(tmp_path, monkeypatch):
    """Keep prompt assembly on test-owned paths, including default and named SOUL files."""
    from deerflow.config.paths import Paths

    paths = Paths(base_dir=tmp_path)
    monkeypatch.setattr("deerflow.config.agents_config.get_paths", lambda: paths)
    return paths


@pytest.fixture
def file_agent_definitions():
    """Keep tests of the config.yaml and SOUL.md layout independent of the operator's agent store.

    Only file-layout suites opt in. The real store selection still runs and
    the caller's context is restored even if a tool or graph raises.
    """
    from deerflow.config.app_config import AppConfig, pop_current_app_config, push_current_app_config

    push_current_app_config(AppConfig(sandbox={"use": "deerflow.sandbox.local:LocalSandboxProvider"}, agent_storage={"backend": "file"}))
    try:
        yield
    finally:
        pop_current_app_config()


@pytest.fixture
def run_lease_clock(monkeypatch):
    """Control run lease timestamps without changing SQLite or PostgreSQL server time."""
    import asyncio
    from datetime import UTC, datetime, timedelta

    from deerflow.persistence.run import sql as run_sql
    from deerflow.runtime.runs import manager as run_manager
    from deerflow.runtime.runs.store import memory
    from deerflow.utils import time as runtime_time

    class ClockType(type):
        def __instancecheck__(cls, instance):
            return isinstance(instance, datetime)

    # Preserve ordinary datetimes when serializing rows and binding SQL values.
    class Clock(datetime, metaclass=ClockType):
        current = datetime.now(UTC)
        fromisoformat = staticmethod(datetime.fromisoformat)

        @classmethod
        def now(cls, tz=None):
            return cls.current.replace(tzinfo=None) if tz is None else cls.current.astimezone(tz)

        @classmethod
        def track_loop(cls):
            # Opt in only for deadline tests. Real time keeps ticking so a stalled
            # worker still times out, even when the test stops advancing the clock.
            loop = asyncio.get_running_loop()
            real_time = loop.time
            start = cls.current
            monkeypatch.setattr(loop, "time", lambda: real_time() + (cls.current - start).total_seconds())

        @classmethod
        async def advance_past(cls, deadline):
            cls.current = deadline + timedelta(milliseconds=50)
            # Queue behind all timers due at the original deadline.
            elapsed = asyncio.Event()
            asyncio.get_running_loop().call_later(0, elapsed.set)
            await elapsed.wait()

    for module in (run_manager, memory, run_sql, runtime_time):
        monkeypatch.setattr(module, "datetime", Clock)
    return Clock


@pytest.fixture
def set_launch_db_time(monkeypatch):
    """Advance the database clock for launch leases independently of the poll timestamp."""
    from datetime import timedelta

    from sqlalchemy import literal

    from deerflow.persistence.scheduled_task_runs import sql

    def set_time(now):
        monkeypatch.setattr(sql, "_launch_lease_time", lambda session, *, seconds_from_now=0: literal(now + timedelta(seconds=seconds_from_now)))

    return set_time


@pytest.fixture()
def provisioner_module():
    """Load docker/provisioner/app.py as an importable test module.

    Shared by test_provisioner_kubeconfig and test_provisioner_pvc_volumes so
    that any change to the provisioner entry-point path or module name only
    needs to be updated in one place.
    """
    repo_root = Path(__file__).resolve().parents[2]
    module_path = repo_root / "docker" / "provisioner" / "app.py"
    spec = importlib.util.spec_from_file_location("provisioner_app_test", module_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    previous_module = sys.modules.get(spec.name)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
        yield module
    finally:
        if previous_module is None:
            sys.modules.pop(spec.name, None)
        else:
            sys.modules[spec.name] = previous_module


# ---------------------------------------------------------------------------
# Auto-set user context for every test unless marked no_auto_user
# ---------------------------------------------------------------------------
#
# Repository methods read ``user_id`` from a contextvar by default
# (see ``deerflow.runtime.user_context``). Without this fixture, every
# pre-existing persistence test would raise RuntimeError because the
# contextvar is unset. The fixture sets a default test user on every
# test; tests that explicitly want to verify behaviour *without* a user
# context should mark themselves ``@pytest.mark.no_auto_user``.


@pytest.fixture(autouse=True)
def _reset_sandbox_authz_config_state():
    """Reset the process-global authorization-config flag between tests.

    Several suites exercise the real ``safe_app_config()`` with an
    authorization-enabled config, while config-less suites rely on its no-op
    branch. Reset the flag for every test so collection order and pytest shard
    ordering cannot leak authorization state across modules.
    """
    from deerflow.authz import sandbox_authz

    sandbox_authz._authorization_config_loaded = False
    yield
    sandbox_authz._authorization_config_loaded = False


@pytest.fixture(autouse=True)
def _reset_skill_storage_singleton():
    """Reset the SkillStorage singleton between tests to prevent cross-test contamination."""
    try:
        from deerflow.skills.storage import reset_skill_storage
    except ImportError:
        yield
        return
    reset_skill_storage()
    try:
        yield
    finally:
        reset_skill_storage()


@pytest.fixture(autouse=True)
def _reset_frozen_checkpoint_channel_mode(monkeypatch):
    """Reset the process-global frozen checkpoint channel mode between tests.

    Production treats ``checkpoint_channel_mode`` (and the delta
    ``snapshot_frequency`` frozen alongside it) as restart-required: the
    first client/app freezes it for the process. The test suite builds many
    clients and apps with different modes in one process, so the freeze must
    not leak across tests. Mirrors the per-test ``monkeypatch.setattr``
    resets already used in test_client.py / test_lead_agent_model_resolution.py.
    """
    from deerflow.runtime import checkpoint_mode

    monkeypatch.setattr(checkpoint_mode, "_frozen_checkpoint_channel_mode", None)
    monkeypatch.setattr(checkpoint_mode, "_frozen_checkpoint_snapshot_frequency", None)
    yield


@pytest.fixture(autouse=True)
def _restore_title_config_singleton():
    """Reset ``_title_config`` to its pristine default after every test.

    ``AppConfig.from_file()`` writes the on-disk ``title`` block into the
    module-level singleton (``config/app_config.py`` calls
    ``load_title_config_from_dict``). Any test that loads the real
    ``config.yaml`` therefore leaves the singleton in a state that
    ``test_title_middleware_core_logic.py`` does not expect; that suite
    relies on the pristine ``TitleConfig()`` default (``enabled=True``).
    We restore the default after every test so test files stay
    independent regardless of order.
    """
    try:
        from deerflow.config.title_config import reset_title_config
    except ImportError:
        yield
        return

    try:
        yield
    finally:
        reset_title_config()


@pytest.fixture(autouse=True)
def _isolate_trace_context():
    """Give every test an unbound request trace context.

    Entry points bind a trace id unconditionally, and ``ensure_trace_id()``
    binds one for the remainder of whatever context it is called in. pytest
    runs the whole session in a single context, so without this reset one
    test's trace would leak into the next and quietly satisfy assertions
    about ids the test under exercise never bound.
    """
    from deerflow.trace_context import bind_trace_id, reset_trace_id

    token = bind_trace_id(None)
    try:
        yield
    finally:
        reset_trace_id(token)


@pytest.fixture(autouse=True)
def _auto_user_context(request):
    """Inject a default ``test-user-autouse`` into the contextvar.

    Opt-out via ``@pytest.mark.no_auto_user``. Uses lazy import so that
    tests which don't touch the persistence layer never pay the cost
    of importing runtime.user_context.
    """
    if request.node.get_closest_marker("no_auto_user"):
        yield
        return

    try:
        from deerflow.runtime.user_context import (
            reset_current_user,
            set_current_user,
        )
    except ImportError:
        yield
        return

    user = SimpleNamespace(id="test-user-autouse", email="test@local")
    token = set_current_user(user)
    try:
        yield
    finally:
        reset_current_user(token)


@pytest.fixture(scope="session")
def ci_marked_modules() -> dict[str, set[str]]:
    """Discover both CI selections in one pass per pytest session."""
    import ast
    import unicodedata

    tests_dir = Path(__file__).resolve().parent
    marked = {"benchmark": set(), "bundled_extension": set()}
    for path in tests_dir.rglob("test_*.py"):
        source = path.read_text(encoding="utf-8")
        # CI can run the checks in separate processes. Skip parsing non-candidates
        # in each one, accounting for Python's NFKC normalization of identifiers.
        if "pytestmark" not in unicodedata.normalize("NFKC", source):
            continue
        for node in ast.parse(source, filename=str(path)).body:
            if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "pytestmark" for target in node.targets):
                # Check only the pytestmark value so marker names in unrelated strings don't count.
                value = ast.dump(node.value)
                for marker, modules in marked.items():
                    if marker in value:
                        modules.add(path.relative_to(tests_dir).as_posix())
    return marked
