DEER_FLOW_HOME ?= $(CURDIR)/.deer-flow
DEER_FLOW_HOME := $(abspath $(DEER_FLOW_HOME))
BACKEND_SANDBOX_HOME := $(abspath $(CURDIR)/sandbox)

install:
	uv sync --locked

dev:
	mkdir -p "$(DEER_FLOW_HOME)" "$(BACKEND_SANDBOX_HOME)"
	PYTHONPATH=. PYTHONIOENCODING=utf-8 PYTHONUTF8=1 DEER_FLOW_HOME="$(DEER_FLOW_HOME)" uv run --locked uvicorn app.gateway.app:app --host 127.0.0.1 --port 8001 \
		--reload \
		--reload-include='*.yaml' \
		--reload-include='.env' \
		--reload-exclude='*.pyc' \
		--reload-exclude='__pycache__' \
		--reload-exclude="$(BACKEND_SANDBOX_HOME)" \
		--reload-exclude="$(DEER_FLOW_HOME)"

gateway:
	PYTHONPATH=. PYTHONIOENCODING=utf-8 PYTHONUTF8=1 uv run --locked uvicorn app.gateway.app:app --host 127.0.0.1 --port 8001

# Run the Feishu checks without live APIs, databases or an MCP test server.
# Keep the full backend suite separate, including the integration cases.
.PHONY: test-feishu
test-feishu:
	PYTHONPATH=. PYTHONIOENCODING=utf-8 PYTHONUTF8=1 uv run --no-sync pytest -m "not live and not integration" \
		tests/haier_crm tests/test_feishu_parser.py tests/test_feishu_notifications.py \
		tests/test_feishu_card_size.py tests/test_feishu_upload_key_checks.py \
		tests/test_feishu_card_delivery.py tests/test_feishu_card_interaction.py \
		tests/test_channels.py::test_feishu_task_command_requires_exact_start_subcommand \
		tests/test_channels.py::TestFeishuChannel tests/test_channels.py::TestFeishuCardSuccessChecks \
		tests/test_channels.py::TestFeishuSendFileSuccessChecks tests/test_channels.py::TestFeishuSendRetry \
		tests/blocking_io/test_feishu_receive_file.py tests/blocking_io/test_channel_outbound_files.py::test_feishu_outbound_uploads_do_not_block_event_loop \
		tests/blocking_io/test_channel_stop_offloop.py::test_feishu_stop_releases_exclusive_card_update_worker \
		tests/test_persistence_engine_postgres_config.py tests/test_agent_assembly_descriptor.py \
		tests/test_agent_storage_backend.py::test_agent_postgres_connection_timeout_respects_operator_settings \
		tests/test_custom_agent.py tests/test_lead_agent_model_resolution.py \
		tests/test_setup_agent_tool.py tests/test_update_agent_tool.py \
		tests/test_setup_agent_e2e_user_isolation.py tests/test_update_agent_e2e_user_isolation.py \
		-q --tb=short --durations=10

# Use only the existing shared PostgreSQL server. Each integration test rolls back its own schema.
.PHONY: test-feishu-pg
test-feishu-pg:
	FEISHU_TEST_PG=1 PYTHONPATH=. PYTHONIOENCODING=utf-8 PYTHONUTF8=1 uv run --locked --extra postgres pytest -m "integration and not live" \
		tests/haier_crm/test_feishu_ingress_auth_and_threads.py \
		tests/test_agent_storage_backend.py tests/test_agent_store_sql.py tests/test_managed_subagent_store.py \
		tests/test_agent_display_name.py tests/test_custom_agent.py \
		tests/test_feishu_card_delivery.py tests/test_feishu_card_interaction.py \
		tests/test_additional_channel_connections.py tests/test_channels.py::TestChannelManagerConnectionRouting \
		tests/test_channel_connections_repository.py::TestChannelConnectionRepository::test_failed_confirmation_rolls_back_the_code_and_ownership_transfer \
		tests/test_channel_thread_binding_store.py tests/test_im_notification_preferences.py \
		tests/test_extension_agent_runs.py \
		-q --tb=short --durations=10

# Run the same duration-balanced shards as CI and wait for every shard on failure.
TEST_SHARD_TARGETS := $(addprefix test-shard-,1 2 3 4 5 6 7 8)
TEST_JOBS ?= $(words $(TEST_SHARD_TARGETS))
.PHONY: test test-shard test-bundled-extensions test-benchmark $(TEST_SHARD_TARGETS)
test:
	$(MAKE) --no-print-directory -k -j$(TEST_JOBS) $(TEST_SHARD_TARGETS)

$(TEST_SHARD_TARGETS):
	$(MAKE) --no-print-directory test-shard SPLITS=$(words $(TEST_SHARD_TARGETS)) GROUP=$(patsubst test-shard-%,%,$@)

test-live:
	DEER_FLOW_RUN_LIVE_TESTS=1 PYTHONPATH=. PYTHONIOENCODING=utf-8 PYTHONUTF8=1 uv run pytest -m live tests/ -v -s

test-blocking-io:
	PYTHONPATH=. PYTHONIOENCODING=utf-8 PYTHONUTF8=1 uv run pytest tests/blocking_io -q --tb=short

# Run the backend unit-test suite as one shard of a parallel CI split.
#   SPLITS = total number of shards; GROUP = 1-based shard index.
# Assign whole files before imports to avoid collecting every case eight times.
# Both strategies read .test_durations without writing (--store-durations),
# so concurrent CI jobs cannot race writes on it. Refresh it with
# `make test-shard-durations` after a meaningful change to the test set.
# `make test-shard SPLITS=8 GROUP=2` runs shard 2 of 8; a bare `make test-shard`
# runs the whole offline suite as a single split; `make test` runs all shards.
SPLITS ?= 1
GROUP ?= 1
DURATIONS_FILE ?= .test_durations
TEST_SPLIT ?= files
ifeq ($(TEST_SPLIT),files)
SHARD_ARGS = -p scripts.pytest_file_shards --file-shard $(GROUP) $(SPLITS)
else ifeq ($(TEST_SPLIT),cases)
SHARD_ARGS = --splits $(SPLITS) --group $(GROUP) --splitting-algorithm least_duration
else
SHARD_ARGS = $(error TEST_SPLIT must be cases or files)
endif

test-shard:
	@test -f "$(DURATIONS_FILE)" || \
		(echo "error: $(DURATIONS_FILE) is missing; run 'make test-shard-durations' to regenerate the duration baseline" >&2; exit 1)
	PYTHONPATH=. PYTHONIOENCODING=utf-8 PYTHONUTF8=1 uv run pytest -m "not live and not bundled_extension and not benchmark" --ignore=tests/blocking_io $(SHARD_ARGS) --durations-path=$(DURATIONS_FILE) tests/ -q

# Regenerate .test_durations from the offline core suite (non-live,
# non-blocking-I/O, non-bundled-extension, non-benchmark) so duration-aware
# sharding reflects real wall-clock cost. Run locally or in a periodic job, then
# commit the refreshed file.
test-shard-durations:
	PYTHONPATH=. PYTHONIOENCODING=utf-8 PYTHONUTF8=1 uv run pytest -m "not live and not bundled_extension and not benchmark" --ignore=tests/blocking_io --store-durations --clean-durations --durations-path=$(DURATIONS_FILE) tests/ -q

# Bundled extension examples own their behavior suites; the core shards exclude
# them so an optional example cannot fail an unrelated core PR. The extension CI
# workflow runs this target when an example, the extension contract or the
# bundled tests themselves change.
test-bundled-extensions:
	PYTHONPATH=. PYTHONIOENCODING=utf-8 PYTHONUTF8=1 uv run pytest -m "bundled_extension and not live" tests/ -q

# Offline benchmark script suites carry the `benchmark` marker; the core shards
# exclude them so benchmark harness scripts do not slow down unrelated core PRs.
# The benchmark CI workflow runs this target when benchmark scripts or tests change.
test-benchmark:
	PYTHONPATH=. PYTHONIOENCODING=utf-8 PYTHONUTF8=1 uv run pytest -m "benchmark and not live" tests/ -q

lint:
	uv run ruff check .
	uv run ruff format --check .

format:
	uv run ruff check . --fix && uv run ruff format .

detect-blocking-io:
	@PYTHONPATH=. PYTHONIOENCODING=utf-8 PYTHONUTF8=1 uv run python ../scripts/detect_blocking_io_static.py --output ../.deer-flow/blocking-io-findings.json

# Generate a new alembic revision by autogenerating the diff against the live
# ORM models. Usage: make migrate-rev MSG="add foo column to runs"
# The Gateway runs `alembic upgrade head` automatically at startup via
# `bootstrap_schema`, so there is intentionally no `migrate` / `migrate-stamp`
# target -- the single execution path keeps ops mistakes off the table.
# The script builds a fresh temp SQLite at head, then diffs the live models
# against it, so a clean checkout does NOT need a pre-existing ./data/deerflow.db.
migrate-rev:
	@if [ -z "$(MSG)" ]; then echo 'usage: make migrate-rev MSG="describe the change"'; exit 1; fi
	PYTHONPATH=. PYTHONIOENCODING=utf-8 PYTHONUTF8=1 uv run python scripts/_autogen_revision.py "$(MSG)"
