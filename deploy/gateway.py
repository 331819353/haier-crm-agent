"""在 Podman 网关容器内准备运行环境并启动唯一的飞书消费者。"""

import os
import re
from ipaddress import IPv6Address, ip_address
from pathlib import Path
from urllib.parse import quote

import uvicorn
import yaml
from dotenv import dotenv_values, load_dotenv


def load_gateway_env() -> None:
    """保留数据库密码中的字面量 ${...}，其余网关配置沿用原有的变量展开和环境优先级。"""
    env_file = os.environ["DEER_FLOW_ENV_FILE"]
    password = dotenv_values(env_file, interpolate=False).get("DATABASE_PASSWORD")
    if password is not None:
        os.environ.setdefault("DATABASE_PASSWORD", password)
    load_dotenv(env_file, override=False)


def build_postgres_dsn() -> str:
    """校验独立的主机和端口，对原始凭证分别编码，只在网关进程中拼装驱动连接串。"""
    for key in (
        "DATABASE_HOST",
        "DATABASE_PORT",
        "DATABASE_NAME",
        "DATABASE_USER",
        "DATABASE_PASSWORD",
    ):
        if not os.environ.get(key, "").strip():
            raise SystemExit(f"请在 .env 中填写 {key}。")

    host = os.environ["DATABASE_HOST"].strip()
    # 主机字段只允许主机名、IPv4 或 IPv6，避免误填协议、端口或连接参数。
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if ":" in host:
        try:
            address = IPv6Address(host)
            if address.scope_id is not None:
                raise ValueError
        except ValueError:
            raise SystemExit(
                "DATABASE_HOST 应单独填写主机名或 IP，端口请填在 DATABASE_PORT。"
            ) from None
        host = f"[{address}]"
    elif not re.fullmatch(r"[A-Za-z0-9_.-]+", host):
        raise SystemExit("DATABASE_HOST 应单独填写主机名或 IP。")

    port = os.environ["DATABASE_PORT"].strip()
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise SystemExit("DATABASE_PORT 必须是 1 到 65535 之间的整数。")

    user = quote(os.environ["DATABASE_USER"], safe="")
    password = quote(os.environ["DATABASE_PASSWORD"], safe="")
    # SQLAlchemy 保留数据库路径原文，libpq 则会解码。避免特殊分隔符导致两者选中不同的库。
    name = os.environ["DATABASE_NAME"]
    if re.search(r"[\s%?#/]", name):
        raise SystemExit(
            "DATABASE_NAME 应填写数据库名称，不能包含空白、路径或连接参数。"
        )
    return f"postgresql://{user}:{password}@{host}:{port}/{name}"


def configure_database() -> None:
    """验证 .env 中的外部连接和项目 Schema，保留 DeerFlow 原有的建表、索引和迁移流程。"""
    from deerflow.config.postgres_schema import validate_postgres_schema

    config = yaml.safe_load(
        Path(os.environ["DEER_FLOW_CONFIG_PATH"]).read_text(encoding="utf-8")
    )
    database = config.get("database") or {}
    if (
        database.get("backend") != "postgres"
        or database.get("postgres_url") != "$DEER_FLOW_POSTGRES_DSN"
        or database.get("postgres_schema") != "$POSTGRES_SCHEMA"
        or config.get("checkpointer")
    ):
        raise SystemExit("请让应用和 LangGraph 共用 .env 配置的外部 PostgreSQL。")

    # 拒绝空值、系统 Schema 和多段搜索路径，防止把项目表写入共享区域。
    schema = os.environ.get("POSTGRES_SCHEMA", "")
    if schema in {"", "public", "information_schema"} or schema.startswith("pg_"):
        raise SystemExit("请在 .env 中用 POSTGRES_SCHEMA 指定独立的项目 Schema。")
    try:
        validate_postgres_schema(schema)
    except ValueError:
        raise SystemExit(
            "POSTGRES_SCHEMA 必须是合法的小写 PostgreSQL 标识符。"
        ) from None

    # 由本项目的入口固定使用外部数据库，缺库时不调用框架的自动建库逻辑。
    os.environ["DEER_FLOW_POSTGRES_DSN"] = build_postgres_dsn()
    os.environ["DEER_FLOW_POSTGRES_EXTERNAL"] = "1"


def gateway_endpoint() -> tuple[str, int, str]:
    """计算监听地址和容器内访问地址。host 模式直接绑定指定 IP，桥接模式由端口映射限制外部访问。"""
    raw_port = os.environ.get("GATEWAY_PORT", "")
    if not re.fullmatch(r"[0-9]{1,5}", raw_port) or not 1 <= int(raw_port) <= 65535:
        raise SystemExit("GATEWAY_PORT 必须是 1 到 65535 之间的整数。")
    port = int(raw_port)
    host = "0.0.0.0"
    if os.environ.get("PODMAN_NETWORK") == "host":
        host = os.environ.get("GATEWAY_HOST") or "127.0.0.1"
    try:
        address = ip_address(host)
    except ValueError:
        raise SystemExit("GATEWAY_HOST 必须是本机的监听 IP。") from None
    # 通配地址只用于监听。指定网卡时，通道和健康检查必须访问同一网卡。
    if address.is_unspecified:
        address = ip_address("::1" if address.version == 6 else "127.0.0.1")
    target = f"[{address}]" if address.version == 6 else str(address)
    return host, port, f"http://{target}:{port}"


def check_health() -> None:
    """沿用网关的实际监听配置直连就绪探针，避免代理环境变量转发本地请求。"""
    from urllib.request import ProxyHandler, build_opener

    _, _, url = gateway_endpoint()
    with build_opener(ProxyHandler({})).open(f"{url}/health/ready", timeout=5):
        pass


def main() -> None:
    """加载项目密钥，保留外部回调地址和容器内部通信地址，开发模式仅监听业务源码。"""
    load_gateway_env()
    configure_database()
    host, port, url = gateway_endpoint()
    os.environ.setdefault("DEER_FLOW_CHANNELS_GATEWAY_URL", url)
    os.environ.setdefault("DEER_FLOW_CHANNELS_LANGGRAPH_URL", f"{url}/api")

    # 在配置生效后再导入业务模块。只打印公开回调地址，关闭含票据和授权码的访问日志。
    from app.haier_crm.provider import get_token_provider

    print("海尔 IAM 授权回调地址", get_token_provider().resolve_redirect_uri())
    dev = os.environ.get("GATEWAY_RELOAD") == "1"
    uvicorn.run(
        "app.gateway.app:app",
        host=host,
        port=port,
        workers=1,
        access_log=False,
        reload=dev,
        reload_dirs=["/app/backend/app"] if dev else None,
    )


if __name__ == "__main__":
    main()
