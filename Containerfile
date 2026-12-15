# 使用本地 Python 3.12 和 uv，锁定的生产依赖包含 PostgreSQL 驱动和 LangGraph 存储。
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS uv
FROM docker.io/library/python:3.12-slim
COPY --from=uv /usr/local/bin/uv /usr/local/bin/uv
WORKDIR /app/backend
ENV UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

# 将第三方依赖单独缓存，修改业务代码时无需重新下载。保留工作区相对路径供可编辑安装使用。
COPY deer-flow/backend/pyproject.toml deer-flow/backend/uv.lock deer-flow/backend/README.md ./
COPY deer-flow/backend/packages/harness/pyproject.toml packages/harness/
COPY deer-flow/backend/packages/extension-api/pyproject.toml packages/extension-api/
RUN --mount=type=cache,target=/root/.cache/uv uv sync --locked --no-dev --extra postgres --no-install-workspace
COPY deer-flow/backend/packages/ packages/
RUN --mount=type=cache,target=/root/.cache/uv uv sync --locked --no-dev --extra postgres

# 配置、密钥、技能和运行时目录均在创建容器时挂载。
COPY deer-flow/backend/app/ app/
WORKDIR /app
ENV PATH="/app/backend/.venv/bin:${PATH}" PYTHONPATH=/app/backend
COPY deploy/gateway.py /app/gateway.py
EXPOSE 8001
CMD ["python", "/app/gateway.py"]
