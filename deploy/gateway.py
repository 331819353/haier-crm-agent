"""在 Podman 网关容器内准备运行环境并启动唯一的飞书消费者。"""

import os
from io import StringIO
from pathlib import Path
from urllib.parse import quote

import uvicorn
import yaml
from dotenv import dotenv_values, load_dotenv


def verify_external_database(dsn: str, schema: str) -> None:
    """在运行项目迁移前只读核对外部实例。首次部署允许尚无项目 Schema、表或索引。"""
    import psycopg

    from deerflow.persistence.postgres_schema import build_psycopg_options

    try:
        with psycopg.connect(dsn, options=build_psycopg_options(schema), connect_timeout=5) as conn:
            conn.execute("SET TRANSACTION READ ONLY")
            identity = conn.execute(
                "SELECT current_database(), current_user, current_setting('server_version_num')::int / 10000, "
                "extnamespace::regnamespace::text FROM pg_catalog.pg_extension WHERE extname = 'vector'"
            ).fetchone()
            if identity != ("mock_data", "mock_app", 17, "public"):
                raise SystemExit("外部 PostgreSQL 17、应用账号或 public 中的 vector 扩展与部署配置不符。")
    except psycopg.Error:
        # 不输出驱动异常和连接串，避免凭证进入容器日志。
        raise SystemExit("无法读取外部 PostgreSQL，请检查连接配置、网络和访问权限。") from None


def project_schema(config: dict) -> str:
    """从同一份网关配置中读取独立 Schema，阻止存储组件绕过项目数据库或将表建到共享区域。"""
    from deerflow.config.postgres_schema import validate_postgres_schema

    database = config.get("database") or {}
    if (
        os.environ.get("DEER_FLOW_POSTGRES_EXTERNAL") != "1"
        or database.get("backend") != "postgres"
        or database.get("postgres_url") != "$DATABASE_URL"
        or config.get("checkpointer")
        or (config.get("run_events") or {}).get("backend") != "db"
        or (config.get("agent_storage") or {}).get("backend") != "db"
        or (config.get("dedupe_storage") or {}).get("backend") != "postgres"
    ):
        raise SystemExit("网关只使用外部 PostgreSQL，请检查 database 和各存储组件配置。")

    # Schema 只在 config.yaml 声明。拒绝空名称、系统 Schema 和多段搜索路径，防止共享表被写入。
    schema = database.get("postgres_schema")
    if not isinstance(schema, str) or schema in {"", "public", "information_schema"} or schema.startswith("pg_"):
        raise SystemExit("请在 config.yaml 的 database.postgres_schema 中指定独立的项目 Schema。")
    try:
        return validate_postgres_schema(schema)
    except ValueError:
        raise SystemExit("database.postgres_schema 必须是合法的小写 PostgreSQL 标识符。") from None


def configure_database() -> None:
    """只读取 PostgreSQL 凭证，用容器网络地址替换主机回环地址，所有持久化组件共用此连接。"""
    config = yaml.safe_load(Path(os.environ["DEER_FLOW_CONFIG_PATH"]).read_text(encoding="utf-8"))
    schema = project_schema(config)
    with Path("/run/secrets/connections.env").open(encoding="utf-8") as source:
        settings = dotenv_values(stream=StringIO("".join(line for line in source if line.startswith("MOCK_PGVECTOR_"))), interpolate=False)
    host = os.environ.get("PGHOST")
    port = settings.get("MOCK_PGVECTOR_PORT")
    user = settings.get("MOCK_PGVECTOR_USER")
    name = settings.get("MOCK_PGVECTOR_DATABASE")
    password = settings.get("MOCK_PGVECTOR_PASSWORD")
    if (host, port, user, name) != ("mock-pgvector", "5432", "mock_app", "mock_data") or not password:
        raise SystemExit("外部 PostgreSQL 连接配置缺失或与共用实例不符。")

    dsn = f"postgresql://{user}:{quote(password, safe='')}@{host}:{port}/{name}"
    verify_external_database(dsn, schema)
    os.environ["DATABASE_URL"] = dsn


def main() -> None:
    """加载项目密钥，保留外部回调地址和容器内部通信地址，开发模式仅监听业务源码。"""
    load_dotenv(os.environ["DEER_FLOW_ENV_FILE"], override=False)
    configure_database()
    port = int(os.environ["GATEWAY_PORT"])
    os.environ.setdefault("DEER_FLOW_CHANNELS_GATEWAY_URL", f"http://127.0.0.1:{port}")
    os.environ.setdefault("DEER_FLOW_CHANNELS_LANGGRAPH_URL", f"http://127.0.0.1:{port}/api")

    # 在配置生效后再导入业务模块。只打印公开回调地址，关闭含票据和授权码的访问日志。
    from app.haier_crm.provider import get_token_provider

    print("海尔 IAM 授权回调地址", get_token_provider().resolve_redirect_uri())
    dev = os.environ.get("GATEWAY_RELOAD") == "1"
    uvicorn.run(
        "app.gateway.app:app",
        host="0.0.0.0",
        port=port,
        workers=1,
        access_log=False,
        reload=dev,
        reload_dirs=["/app/backend/app"] if dev else None,
    )


if __name__ == "__main__":
    main()
