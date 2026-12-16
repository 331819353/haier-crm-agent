"""Rollback-only Feishu integration tests on the workstation's existing mock-pgvector instance."""

from __future__ import annotations

import asyncio
import os
import stat
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from uuid import uuid4

import pytest
from dotenv import dotenv_values
from sqlalchemy import Connection, create_engine, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from deerflow.config.database_config import DatabaseConfig
from deerflow.persistence.json_compat import dumps_json_safe

# No password in a URL, cached config, or failed assertion. Only the engine receives it.
PG_URL = "postgresql+psycopg://mock_app@127.0.0.1:5432/mock_data"
AGENT_TABLES = ("agents", "managed_subagents")
CHANNEL_TABLES = ("channel_connections", "channel_credentials", "channel_oauth_states", "channel_conversations")
EVENT_TABLES = ("run_events", "run_event_thread_seq")
NOTIFICATION_TABLES = CHANNEL_TABLES + ("users", "user_preferences", "im_notification_preferences", "notification_deliveries")
WORKER_TABLES = (
    NOTIFICATION_TABLES
    + EVENT_TABLES
    + (
        "channel_thread_bindings",
        "threads_meta",
        "runs",
        "run_change_clock",
        "extension_execution_leases",
        "run_producer_policy",
        "completed_run_snapshots",
        "coord_tasks",
        "coord_assignments",
        "coord_executions",
        "coord_inputs",
        "coord_task_grants",
        "coord_artifacts",
    )
)


def _engine_options(*, asyncpg: bool = False) -> dict:
    """Require opt-in and pin the configured host, role and database before making a connection."""
    if os.getenv("FEISHU_TEST_PG") != "1":
        pytest.skip("requires the existing shared PostgreSQL instance via make test-feishu-pg")
    path = Path.home() / ".config/local-mock-db/connections.env"
    if not path.is_file() or stat.S_IMODE(path.stat().st_mode) != 0o600:
        pytest.fail("Expected private local-mock-db/connections.env (mode 600)")
    settings = dotenv_values(path, interpolate=False)
    expected = {"HOST": "127.0.0.1", "PORT": "5432", "DATABASE": "mock_data", "USER": "mock_app"}
    if any(settings.get(f"MOCK_PGVECTOR_{key}") != value for key, value in expected.items()) or not settings.get("MOCK_PGVECTOR_PASSWORD"):
        pytest.fail("Shared mock-pgvector configuration is missing or points to another instance")
    # Match the gateway's ORM driver and LangGraph's native psycopg connection.
    if asyncpg:
        args = {"timeout": 5, "server_settings": {"search_path": "feishurobot,public", "statement_timeout": "15000", "lock_timeout": "3000"}}
    else:
        args = {"connect_timeout": 5, "options": "-c search_path=feishurobot,public -c statement_timeout=15000 -c lock_timeout=3000"}
    args["password"] = settings["MOCK_PGVECTOR_PASSWORD"]
    return {"connect_args": args, "poolclass": NullPool, "hide_parameters": True, "json_serializer": dumps_json_safe}


def _prepare(connection: Connection, tables: tuple[str, ...]) -> str:
    """Validate the live catalog read-only, then build empty tables in a transaction-local project schema."""
    import deerflow.persistence.models  # noqa: F401 — register the application's ORM tables
    from deerflow.persistence.base import Base

    identity = connection.exec_driver_sql(
        "SELECT current_database(), current_user, current_schema(), current_setting('server_version_num')::int / 10000, (SELECT extversion FROM pg_extension WHERE extname = 'vector' AND extnamespace = 'public'::regnamespace)"
    ).one()
    if tuple(identity) != ("mock_data", "mock_app", "feishurobot", 17, "0.8.2"):
        pytest.fail("Refusing to run outside the configured Feishu PostgreSQL 17 + pgvector instance")
    existing = set(connection.exec_driver_sql("SELECT tablename FROM pg_tables WHERE schemaname='feishurobot'").scalars())
    if not set(tables).issubset(existing):
        pytest.fail(f"Project tables missing: {sorted(set(tables) - existing)}")
    schema = f"feishurobot_test_{uuid4().hex}"
    connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
    connection.exec_driver_sql(f'SET LOCAL search_path TO "{schema}", public')
    if connection.exec_driver_sql("SELECT current_schema()").scalar_one() != schema:
        pytest.fail("Test schema is not first on the search path")
    # Use ORM DDL so serial defaults, indexes and foreign keys belong to this test.
    Base.metadata.create_all(connection, tables=[Base.metadata.tables[name] for name in tables], checkfirst=False)
    return schema


def _verify_rollback(connection: Connection, schema: str) -> None:
    """Verify that even a repository commit did not leave the private schema behind."""
    if connection.scalar(text("SELECT to_regnamespace(:name)"), {"name": schema}) is not None:
        pytest.fail("PostgreSQL test transaction escaped rollback")


@contextmanager
def agent_database(monkeypatch):
    """Bind both production agent stores to the same transaction, with one savepoint per session."""
    from deerflow.persistence.agents import sql as agents
    from deerflow.persistence.managed_subagents import sql as managed

    engine = create_engine(PG_URL, **_engine_options())
    try:
        with engine.connect() as connection:
            outer = connection.begin()
            schema = None
            try:
                schema = _prepare(connection, AGENT_TABLES)
                db = DatabaseConfig(backend="postgres", postgres_url=PG_URL, postgres_schema=schema)
                factory = sessionmaker(connection, expire_on_commit=False, join_transaction_mode="create_savepoint")

                def sessions(url):
                    """Reject all unexpected store destinations, including accidental use of operator config."""
                    if url != db.app_sync_sqlalchemy_url:
                        pytest.fail("Agent store attempted to leave the isolated test schema")
                    return factory

                with monkeypatch.context() as scoped:
                    scoped.setattr(agents, "get_sync_sessionmaker", sessions)
                    scoped.setattr(managed, "get_sync_sessionmaker", sessions)
                    yield db
            finally:
                outer.rollback()
                if schema:
                    _verify_rollback(connection, schema)
    finally:
        engine.dispose()


class _TransactionSession(AsyncSession):
    """Serialize sibling savepoints on the single test connection, even across background tasks."""

    def __init__(self, *args, gate: asyncio.Lock, **kwargs):
        """Share the per-connection gate without changing the production repositories."""
        super().__init__(*args, **kwargs)
        self._gate = gate

    async def __aenter__(self):
        """Acquire before the first SQL statement opens a savepoint."""
        await self._gate.acquire()
        return self

    async def __aexit__(self, *exc):
        """Finish rollback or release before allowing another savepoint on this connection."""
        try:
            await super().__aexit__(*exc)
        finally:
            self._gate.release()


class _TransactionSessions(async_sessionmaker):
    """Ensure that both session factory APIs acquire the same per-connection lock."""

    @asynccontextmanager
    async def begin(self):
        """SQLAlchemy's default begin() bypasses the session's __aenter__ hook."""
        async with self() as session, session.begin():
            yield session


@asynccontextmanager
async def postgres_sessions(tables=CHANNEL_TABLES, *, psycopg=False):
    """Share one async connection and roll back its schema and rows on success, cancellation or failure."""
    url = PG_URL if psycopg else PG_URL.replace("+psycopg", "+asyncpg")
    engine = create_async_engine(url, **_engine_options(asyncpg=not psycopg))
    try:
        async with engine.connect() as connection:
            outer = await connection.begin()
            schema = None
            try:
                schema = await connection.run_sync(_prepare, tables)
                yield _TransactionSessions(connection, class_=_TransactionSession, gate=asyncio.Lock(), expire_on_commit=False, join_transaction_mode="create_savepoint")
            finally:
                await outer.rollback()
                if schema:
                    await connection.run_sync(_verify_rollback, schema)
    finally:
        await engine.dispose()


async def run_with_channel_repository(operation):
    """Keep the repository, callback and transaction cleanup on the caller's event loop."""
    from deerflow.persistence.channel_connections import ChannelConnectionRepository, ChannelCredentialCipher

    async with postgres_sessions() as sessions:
        repo = ChannelConnectionRepository(sessions, cipher=ChannelCredentialCipher.from_key("test-channel-key"))
        return await operation(repo)
