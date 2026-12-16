"""在 Podman 网关容器内准备运行环境并启动唯一的飞书消费者。"""

import os
from pathlib import Path
from urllib.parse import urlsplit

import uvicorn
import yaml
from dotenv import load_dotenv


def configure_database() -> None:
    """验证 .env 中的外部连接和项目 Schema，保留 DeerFlow 原有的建表、索引和迁移流程。"""
    from deerflow.config.postgres_schema import validate_postgres_schema

    config = yaml.safe_load(Path(os.environ["DEER_FLOW_CONFIG_PATH"]).read_text(encoding="utf-8"))
    database = config.get("database") or {}
    if (
        database.get("backend") != "postgres"
        or database.get("postgres_url") != "$DATABASE_URL"
        or database.get("postgres_schema") != "$POSTGRES_SCHEMA"
        or config.get("checkpointer")
    ):
        raise SystemExit("请让应用和 LangGraph 共用 .env 配置的外部 PostgreSQL。")

    # 仅校验连接格式，不绑定具体主机、账号、库名或服务提供方，也不在报错时回显凭证。
    try:
        url = urlsplit(os.environ.get("DATABASE_URL", ""))
        if url.scheme != "postgresql" or not url.hostname or not url.path.strip("/") or url.port == 0:
            raise ValueError
    except ValueError:
        raise SystemExit("请在 .env 中填写完整的 PostgreSQL 连接串 DATABASE_URL。") from None

    # 拒绝空值、系统 Schema 和多段搜索路径，防止把项目表写入共享区域。
    schema = os.environ.get("POSTGRES_SCHEMA", "")
    if schema in {"", "public", "information_schema"} or schema.startswith("pg_"):
        raise SystemExit("请在 .env 中用 POSTGRES_SCHEMA 指定独立的项目 Schema。")
    try:
        validate_postgres_schema(schema)
    except ValueError:
        raise SystemExit("POSTGRES_SCHEMA 必须是合法的小写 PostgreSQL 标识符。") from None

    # 由本项目的入口固定使用外部数据库，缺库时不调用框架的自动建库逻辑。
    os.environ["DEER_FLOW_POSTGRES_EXTERNAL"] = "1"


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
