"""在 Podman 网关容器内准备运行环境并启动唯一的飞书消费者。"""

import os
from pathlib import Path
from urllib.parse import quote

import uvicorn
import yaml
from dotenv import load_dotenv


def configure_database() -> None:
    """从只读密钥构造项目内网连接串，在创建任何数据库之前拒绝独立的存储后端。"""
    config = yaml.safe_load(Path(os.environ["DEER_FLOW_CONFIG_PATH"]).read_text(encoding="utf-8"))
    database = config.get("database") or {}
    if database.get("backend") != "postgres" or database.get("postgres_url") != "$DATABASE_URL" or config.get("checkpointer"):
        raise SystemExit("网关只使用项目 PostgreSQL，请检查 database 和 checkpointer 配置。")

    password = Path("/run/secrets/pg_app").read_text(encoding="utf-8").strip()
    if not password:
        raise SystemExit("PostgreSQL 应用密码为空。")
    os.environ["DATABASE_URL"] = f"postgresql://deerflow:{quote(password, safe='')}@postgres:5432/deerflow"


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
