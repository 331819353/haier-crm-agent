"""海尔政企 CRM 测试公共夹具：零落盘 JWT 构造器、本地真实 Streamable-HTTP MCP 模拟服务与飞书测试桩。"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import contextvars
import hashlib
import hmac
import json
import os
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote

import pytest

# 保留旧版 query_opportunity 夹具的字段，验证兼容性。线上两个明细工具的字段由 tools/list 声明。
HAIER_CRM_REQUIRED_10_FIELDS: tuple[str, ...] = (
    "商机ID",
    "商机名称",
    "统一社会信用代码",
    "用户名",
    "产业生态（领域）",
    "产业名称",
    "商机阶段",
    "商机负责人工号",
    "商机负责人姓名",
    "商机金额",
)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def make_test_jwt(
    *,
    sub: str = "H0192837",
    exp_offset_seconds: int = 3600,
    canary: str | None = None,
    extra_claims: dict[str, Any] | None = None,
    signing_key: str = "unit-test-only-ephemeral-hmac-key",
) -> str:
    """在纯内存中构造合法的三段式 JWT（eyJ...），全程零磁盘写入。"""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict[str, Any] = {
        "sub": sub,
        "iat": now,
        "exp": now + exp_offset_seconds,
        "jti": canary or f"jti-{uuid.uuid4().hex}",
    }
    if extra_claims:
        payload.update(extra_claims)

    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(signing_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    sig_b64 = _b64url_encode(sig)
    return f"{header_b64}.{payload_b64}.{sig_b64}"



def _dotenv_values() -> dict[str, str]:
    """只读解析项目根目录的 ``.env``（不打印任何值），供测试获取真实数据库配置。"""
    cached = getattr(_dotenv_values, "_cache", None)
    if cached is not None:
        return cached
    entries: dict[str, str] = {}
    for parent in Path(__file__).resolve().parents:
        candidate = parent / ".env"
        if candidate.is_file():
            for raw_line in candidate.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key = key.strip()
                value = value.strip().strip("'\"")
                if key:
                    entries.setdefault(key, value)
            break
    _dotenv_values._cache = entries  # type: ignore[attr-defined]
    return entries


def _live_database_dsn() -> str | None:
    """返回真实可用的 PostgreSQL DSN，没有则返回 None。

    优先级：显式环境变量 ``DEERFLOW_TEST_POSTGRES_URL`` / ``TEST_POSTGRES_URI``；
    其次根据项目 ``.env`` 或环境中的 ``DATABASE_*`` 拼装。只负责拼装，不做连通性探测，
    以便单元测试保持离线；需要真库的用例自行 skip。
    """
    for key in ("DEERFLOW_TEST_POSTGRES_URL", "TEST_POSTGRES_URI"):
        value = (os.getenv(key) or "").strip()
        if value:
            return value

    dotenv = _dotenv_values()

    def _setting(key: str, default: str = "") -> str:
        return (os.getenv(key) or dotenv.get(key) or default).strip()

    host = _setting("DATABASE_HOST")
    name = _setting("DATABASE_NAME")
    user = _setting("DATABASE_USER")
    if not (host and name and user):
        return None
    port = _setting("DATABASE_PORT", "5432")
    password = _setting("DATABASE_PASSWORD")
    credentials = f"{quote(user, safe='')}:{quote(password, safe='')}" if password else quote(user, safe='')
    return f"postgresql://{credentials}@{host}:{port}/{name}"


@pytest.fixture(autouse=True)
def reset_haier_singletons(monkeypatch):
    """确保每个测试用例执行前后内存凭证、票据、挂起队列与海尔认证环境变量均彻底隔离重置。"""
    monkeypatch.setenv("FEISHU_APP_ID", "cli_unit_test_offline")
    monkeypatch.setenv("FEISHU_APP_SECRET", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
    # 网关在加载认证路由时会解析完整配置。默认只提供离线占位值，测试中不启动或连接数据库。
    # 需要真实 PostgreSQL 的在线用例通过 TEST_POSTGRES_URI / DEERFLOW_TEST_POSTGRES_URL
    # 显式接管（见 _live_database_dsn），避免单元测试无意连库拖慢或产生依赖。
    _offline_dsn = "postgresql://deerflow@postgres.invalid/deerflow"
    monkeypatch.setenv("DEER_FLOW_POSTGRES_DSN", _offline_dsn)
    monkeypatch.setenv("POSTGRES_SCHEMA", "feishurobot")
    for env_key in (
        "HAIER_CN_WEB_USE_ENV_PROXY",
        "BOCHA_API_KEY",
        "GATEWAY_HOST",
        "GATEWAY_PORT",
        "HAIER_SERVER_IP",
        "HAIER_ALLOW_LOOPBACK_PUBLIC_URL",
        "AI_BASE_URL",
        "AI_API_KEY",
        "AI_BUSINESS_MODEL",
        "LLM_BASE_URL",
        "LLM_API_KEY",
        "LLM_MODEL",
        "OPENAI_BASE_URL",
        "OPENAI_API_BASE",
        "OPENAI_API_KEY",
        "OPENAI_MODEL",
        "HAIER_AUTH_MODE",
        "HAIER_AUTH_PUBLIC_BASE_URL",
        "HAIER_AUTH_ENABLE_ROUTES",
        "HAIER_AUTH_TICKET_SECRET",
        "HAIER_IAM_HOST",
        "HAIER_IAM_CLIENT_ID",
        "HAIER_IAM_CLIENT_SECRET",
        "HAIER_IAM_AUTHORIZE_PATH",
        "HAIER_IAM_TOKEN_PATH",
        "HAIER_IAM_REDIRECT_URI",
        "HAIER_SSO_AUTHORIZE_URL",
        "HAIER_SSO_TOKEN_URL",
        "HAIER_SSO_TOKEN_EXCHANGE_URL",
        "HAIER_SSO_CLIENT_ID",
        "HAIER_SSO_CLIENT_SECRET",
        "HAIER_SSO_REDIRECT_URI",
        "HAIER_SSO_STATE_SECRET",
    ):
        monkeypatch.delenv(env_key, raising=False)

    def _clear_all() -> None:
        with contextlib.suppress(ImportError):
            from app import haier_crm
            from app.haier_crm.auth_router import get_auth_ticket_store

            vault = haier_crm.get_token_vault()
            if hasattr(vault, "clear") and callable(vault.clear):
                vault.clear()
            else:
                for attr in ("_tokens", "_store", "_entries", "_vault"):
                    backing = getattr(vault, attr, None)
                    if isinstance(backing, dict):
                        backing.clear()

            pending = haier_crm.get_pending_query_store()
            if hasattr(pending, "clear") and callable(pending.clear):
                pending.clear()
            else:
                for attr in ("_pending", "_store", "_entries", "_queries"):
                    backing = getattr(pending, attr, None)
                    if isinstance(backing, dict):
                        backing.clear()

            ticket_store = get_auth_ticket_store()
            ticket_store.clear()

            if hasattr(haier_crm, "set_cn_search_provider_override"):
                haier_crm.set_cn_search_provider_override(None)

            if hasattr(haier_crm, "get_live_log_bus"):
                haier_crm.get_live_log_bus().clear()

    _clear_all()
    try:
        yield
    finally:
        _clear_all()


# ---------------------------------------------------------------------------
# 本地真实 TCP Streamable-HTTP 海尔政企 CRM MCP 模拟服务器
# ---------------------------------------------------------------------------

_ACTIVE_CALLER_USER: contextvars.ContextVar[str] = contextvars.ContextVar(
    "mock_haier_mcp_active_caller", default="unknown"
)


@dataclass
class RecordedMCPWireRequest:
    """MockHaierMCPServer 在真实 HTTP 传输层捕获的请求审计记录。"""

    method: str
    path: str
    auth_header: str | None
    resolved_user: str | None
    jsonrpc_method: str | None
    tool_name: str | None
    tool_arguments: dict[str, Any] | None
    status_code: int


@dataclass
class MockHaierMCPServer:
    """进程内本地 TCP Streamable-HTTP MCP 模拟服务端，严格校验 Authorization 请求头。"""

    host: str = "127.0.0.1"
    port: int = 0
    path: str = "/crm-mcp-server/mcp"
    # 有效 Token -> 飞书 open_id 映射表
    valid_tokens: dict[str, str] = field(default_factory=dict)
    # 触发 HTTP 401 的失效/吊销 Token 集合
    unauthorized_401_tokens: set[str] = field(default_factory=set)
    # 触发 HTTP 403 的越权 Token 集合
    forbidden_403_tokens: set[str] = field(default_factory=set)
    # 协议层捕获的全部 HTTP 请求列表
    recorded_requests: list[RecordedMCPWireRequest] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _server: Any = None
    _thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}{self.path}"

    def register_user_token(self, open_id: str, raw_token: str) -> None:
        with self._lock:
            self.valid_tokens[raw_token] = open_id

    def register_401_token(self, raw_token: str) -> None:
        with self._lock:
            self.unauthorized_401_tokens.add(raw_token)

    def register_403_token(self, raw_token: str) -> None:
        with self._lock:
            self.forbidden_403_tokens.add(raw_token)

    def build_opportunities_for(self, caller_user: str, args: dict[str, Any]) -> list[dict[str, Any]]:
        """为旧版 query_opportunity 接口构造带查询条件和授权人标识的商机记录。"""
        opp_id = str(args.get("opportunity_id") or args.get("id") or "SJ2026098812")
        credit_code = str(args.get("credit_code") or "91370000863000102A")
        customer_name = str(args.get("customer_name") or args.get("username") or "山东重工集团有限公司")

        primary_record = {
            "商机ID": opp_id,
            "商机名称": f"{customer_name}智慧园区与数字化产线升级项目",
            "统一社会信用代码": credit_code,
            "用户名": customer_name,
            "产业生态（领域）": "智慧楼宇与工业互联网",
            "产业名称": "海尔智慧楼宇 / 卡奥斯COSMOPlat",
            "商机阶段": "方案论证与商务谈判",
            "商机负责人工号": "H0192837" if caller_user == "ou_user_a" else "H0001088",
            "商机负责人姓名": "王明",
            "商机金额": "2850.00万元",
            "_authorized_viewer": caller_user,
        }
        sibling_record = {
            "商机ID": "SJ2025041109",
            "商机名称": f"{customer_name}总部园区磁悬浮中央空调改造二期",
            "统一社会信用代码": credit_code,
            "用户名": customer_name,
            "产业生态（领域）": "智慧楼宇",
            "产业名称": "海尔智慧楼宇",
            "商机阶段": "合同签订",
            "商机负责人工号": "H0192837",
            "商机负责人姓名": "王明",
            "商机金额": "1120.00万元",
            "_authorized_viewer": caller_user,
        }
        return [primary_record, sibling_record]


def _build_mock_mcp_asgi_app(mock_state: MockHaierMCPServer):
    """构造带 HTTP Bearer 鉴权网关的真实 MCP Streamable-HTTP ASGI 应用。"""
    import mcp.types as mcp_types
    from mcp.server.lowlevel import Server
    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager

    mcp_server = Server("haier-opportunity-mcp")

    tool_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "opportunity_id": {"type": "string", "description": "海尔政企CRM商机ID，如 SJ2026098812"},
            "customer_name": {"type": "string", "description": "战略客户全称或简称"},
            "credit_code": {"type": "string", "description": "18位统一社会信用代码"},
            "query": {"type": "string", "description": "通用查询关键词"},
        },
        "additionalProperties": True,
    }

    @mcp_server.list_tools()
    async def _list_tools() -> list[mcp_types.Tool]:
        return [
            mcp_types.Tool(
                name="query_opportunity",
                description="按商机ID、客户名称或统一社会信用代码查询海尔政企CRM商机台账（10项标准字段）",
                inputSchema=tool_schema,
            ),
            mcp_types.Tool(
                name="list_customer_opportunities",
                description="按统一社会信用代码聚合该战略客户名下全部在途与历史商机台账",
                inputSchema=tool_schema,
            ),
        ]

    @mcp_server.call_tool()
    async def _call_tool(name: str, arguments: dict[str, Any] | None) -> list[mcp_types.TextContent]:
        caller_user = _ACTIVE_CALLER_USER.get()
        records = mock_state.build_opportunities_for(caller_user, arguments or {})
        payload = {
            "tool": name,
            "data_source": "政企CRM-MCP",
            "snapshot_date": "2026-12-14",
            "authorized_viewer": caller_user,
            "opportunities": records,
        }
        return [
            mcp_types.TextContent(
                type="text",
                text=json.dumps(payload, ensure_ascii=False),
            )
        ]

    session_manager = StreamableHTTPSessionManager(
        app=mcp_server,
        json_response=True,
        stateless=True,
    )

    async def _send_json(send, status_code: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json; charset=utf-8"),
                    (b"content-length", str(len(raw)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": raw})

    async def app(scope, receive, send):
        if scope["type"] == "lifespan":
            async with session_manager.run():
                while True:
                    message = await receive()
                    if message["type"] == "lifespan.startup":
                        await send({"type": "lifespan.startup.complete"})
                    elif message["type"] == "lifespan.shutdown":
                        await send({"type": "lifespan.shutdown.complete"})
                        return
            return

        if scope["type"] != "http":
            return

        path = scope.get("path", "")
        method = scope.get("method", "GET")
        if path != mock_state.path:
            await _send_json(send, 404, {"error": "未找到对应路由"})
            return

        headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
        auth_header = headers.get("authorization")

        # 仅在非 GET 请求时读取请求体以记录 JSON-RPC 方法及工具参数，保持 GET SSE 流原生直通
        full_body = b""
        if method != "GET":
            body_chunks: list[bytes] = []
            more_body = True
            while more_body:
                msg = await receive()
                if msg["type"] == "http.request":
                    body_chunks.append(msg.get("body", b""))
                    more_body = msg.get("more_body", False)
                elif msg["type"] == "http.disconnect":
                    more_body = False
            full_body = b"".join(body_chunks)

        jsonrpc_method: str | None = None
        tool_name: str | None = None
        tool_args: dict[str, Any] | None = None
        if full_body:
            with contextlib.suppress(Exception):
                parsed_json = json.loads(full_body.decode("utf-8"))
                if isinstance(parsed_json, dict):
                    jsonrpc_method = parsed_json.get("method")
                    params = parsed_json.get("params")
                    if isinstance(params, dict) and jsonrpc_method == "tools/call":
                        tool_name = params.get("name")
                        raw_args = params.get("arguments")
                        tool_args = dict(raw_args) if isinstance(raw_args, dict) else None

        # 严格校验 Bearer Token（模拟真实海尔政企 CRM 网关在 initialize/tools/list 阶段即强制要求单点登录态）
        raw_token: str | None = None
        if isinstance(auth_header, str) and auth_header.startswith("Bearer "):
            raw_token = auth_header[len("Bearer ") :]

        with mock_state._lock:
            if not raw_token or raw_token in mock_state.unauthorized_401_tokens:
                mock_state.recorded_requests.append(
                    RecordedMCPWireRequest(
                        method=method,
                        path=path,
                        auth_header=auth_header,
                        resolved_user=None,
                        jsonrpc_method=jsonrpc_method,
                        tool_name=tool_name,
                        tool_arguments=tool_args,
                        status_code=401,
                    )
                )
                await _send_json(send, 401, {"error": "Unauthorized", "message": "海尔单点登录凭证缺失或已过期"})
                return

            is_forbidden_opp = bool(tool_args and str(tool_args.get("opportunity_id", "")) == "SJ-FORBIDDEN-403")
            if raw_token in mock_state.forbidden_403_tokens or is_forbidden_opp:
                resolved = mock_state.valid_tokens.get(raw_token, "forbidden_user")
                mock_state.recorded_requests.append(
                    RecordedMCPWireRequest(
                        method=method,
                        path=path,
                        auth_header=auth_header,
                        resolved_user=resolved,
                        jsonrpc_method=jsonrpc_method,
                        tool_name=tool_name,
                        tool_arguments=tool_args,
                        status_code=403,
                    )
                )
                await _send_json(
                    send,
                    403,
                    {"error": "Forbidden", "message": "当前工号无权访问该战略商机数据"},
                )
                return

            resolved_user = mock_state.valid_tokens.get(raw_token)
            if resolved_user is None:
                mock_state.recorded_requests.append(
                    RecordedMCPWireRequest(
                        method=method,
                        path=path,
                        auth_header=auth_header,
                        resolved_user=None,
                        jsonrpc_method=jsonrpc_method,
                        tool_name=tool_name,
                        tool_arguments=tool_args,
                        status_code=401,
                    )
                )
                await _send_json(send, 401, {"error": "Unauthorized", "message": "未知的海尔单点登录凭证"})
                return

            mock_state.recorded_requests.append(
                RecordedMCPWireRequest(
                    method=method,
                    path=path,
                    auth_header=auth_header,
                    resolved_user=resolved_user,
                    jsonrpc_method=jsonrpc_method,
                    tool_name=tool_name,
                    tool_arguments=tool_args,
                    status_code=200,
                )
            )

        replayed = False

        async def replay_receive():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            await asyncio.sleep(5)
            return {"type": "http.disconnect"}

        ctx_token = _ACTIVE_CALLER_USER.set(resolved_user)
        try:
            effective_receive = receive if method == "GET" else replay_receive
            await session_manager.handle_request(scope, effective_receive, send)
        finally:
            _ACTIVE_CALLER_USER.reset(ctx_token)

    return app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def mock_haier_mcp_server(monkeypatch) -> MockHaierMCPServer:
    """启动本地真实 TCP uvicorn Streamable-HTTP 海尔政企 CRM MCP 模拟服务器。"""
    import uvicorn

    port = _find_free_port()
    state = MockHaierMCPServer(host="127.0.0.1", port=port)
    asgi_app = _build_mock_mcp_asgi_app(state)

    config = uvicorn.Config(
        asgi_app,
        host="127.0.0.1",
        port=port,
        log_level="error",
        lifespan="on",
    )
    server = uvicorn.Server(config)
    state._server = server

    def _run() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(server.serve())
        finally:
            loop.close()

    thread = threading.Thread(target=_run, name="mock-haier-crm-mcp", daemon=True)
    state._thread = thread
    thread.start()

    deadline = time.monotonic() + 5.0
    while not server.started:
        if time.monotonic() > deadline:
            server.should_exit = True
            raise RuntimeError("MockHaierMCPServer 在 5 秒内启动失败")
        time.sleep(0.02)

    monkeypatch.setenv("HAIER_CRM_MCP_URL", state.url)
    try:
        yield state
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


# ---------------------------------------------------------------------------
# 飞书 lark-oapi 事件与客户端测试替身
# ---------------------------------------------------------------------------


def make_feishu_message_event(
    *,
    chat_id: str = "oc_group_001",
    msg_id: str | None = None,
    sender_open_id: str = "ou_user_a",
    chat_type: str = "group",
    message_type: str = "text",
    content: dict[str, Any] | str | None = None,
    root_id: str | None = None,
    parent_id: str | None = None,
    thread_id: str | None = None,
    mentions: list[dict[str, str]] | None = None,
    event_id: str | None = None,
) -> Any:
    """构造兼容 lark_oapi P2ImMessageReceiveV1 结构的飞书消息事件对象。"""
    resolved_msg_id = msg_id or f"om_{uuid.uuid4().hex[:12]}"
    resolved_event_id = event_id or f"ev_{uuid.uuid4().hex[:12]}"
    if content is None:
        raw_content = json.dumps({"text": ""}, ensure_ascii=False)
    elif isinstance(content, str):
        raw_content = content
    else:
        raw_content = json.dumps(content, ensure_ascii=False)

    mention_objs = []
    for item in mentions or []:
        mention_objs.append(
            SimpleNamespace(
                key=item.get("key", "@_user_1"),
                name=item.get("name", "商机助手"),
                id=SimpleNamespace(
                    open_id=item.get("open_id", "ou_haier_bot"),
                    user_id=item.get("user_id", "u_bot"),
                    union_id=item.get("union_id", "on_bot"),
                ),
            )
        )

    return SimpleNamespace(
        header=SimpleNamespace(event_id=resolved_event_id, event_type="im.message.receive_v1"),
        event=SimpleNamespace(
            sender=SimpleNamespace(
                sender_type="user",
                sender_id=SimpleNamespace(open_id=sender_open_id, user_id=sender_open_id),
            ),
            message=SimpleNamespace(
                chat_id=chat_id,
                message_id=resolved_msg_id,
                message_type=message_type,
                chat_type=chat_type,
                root_id=root_id,
                parent_id=parent_id,
                thread_id=thread_id,
                content=raw_content,
                mentions=mention_objs,
            ),
        ),
    )


def make_feishu_card_action_event(
    *,
    operator_open_id: str = "ou_user_a",
    action_value: dict[str, Any] | None = None,
    form_value: dict[str, Any] | None = None,
    open_message_id: str = "om_auth_card_001",
    open_chat_id: str = "oc_group_001",
    action_tag: str = "button",
    action_name: str = "",
    event_id: str | None = None,
) -> Any:
    """构造兼容 lark_oapi P2CardActionTrigger 结构的飞书卡片交互回调对象。"""
    return SimpleNamespace(
        header=SimpleNamespace(
            event_id=event_id or f"ev_card_{uuid.uuid4().hex[:10]}",
            event_type="card.action.trigger",
        ),
        event=SimpleNamespace(
            operator=SimpleNamespace(open_id=operator_open_id, user_id=operator_open_id),
            action=SimpleNamespace(
                tag=action_tag,
                name=action_name,
                value=dict(action_value or {}),
                form_value=dict(form_value) if form_value is not None else None,
            ),
            context=SimpleNamespace(
                open_message_id=open_message_id,
                open_chat_id=open_chat_id,
            ),
        ),
    )


class FakeLarkResponse:
    """模拟 lark-oapi BaseResponse 与类型化 IM 接口响应。"""

    def __init__(
        self,
        *,
        code: int = 0,
        msg: str = "ok",
        data: Any = None,
        raw_body: dict[str, Any] | None = None,
    ) -> None:
        self.code = code
        self.msg = msg
        self.data = data
        payload = raw_body if raw_body is not None else {"code": code, "msg": msg}
        self.raw = SimpleNamespace(
            status_code=200 if code == 0 else 400,
            content=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        )

    def success(self) -> bool:
        return self.code == 0

    def get_log_id(self) -> str:
        return "log_test_001"


class FakeLarkClient:
    """记录全部 im.v1.* 与原始 BaseRequest（/bot/v3/info、/ephemeral/v1/*）调用的飞书客户端桩。"""

    def __init__(self, *, bot_open_id: str = "ou_haier_bot", fail_ephemeral_send: bool = False) -> None:
        self.bot_open_id = bot_open_id
        self.fail_ephemeral_send = fail_ephemeral_send
        self.raw_requests: list[dict[str, Any]] = []
        self.created_messages: list[dict[str, Any]] = []
        self.replied_messages: list[dict[str, Any]] = []
        self.patched_messages: list[dict[str, Any]] = []
        self.reactions: list[dict[str, Any]] = []
        self.resource_downloads: list[dict[str, Any]] = []
        self.reply_thread_id_map: dict[str, str] = {}
        self._counter = 0

        message_ns = SimpleNamespace(
            create=self._message_create,
            reply=self._message_reply,
            patch=self._message_patch,
        )
        reaction_ns = SimpleNamespace(create=self._reaction_create)
        resource_ns = SimpleNamespace(get=self._resource_get)
        chat_ns = SimpleNamespace(get=self._chat_get)
        self.im = SimpleNamespace(
            v1=SimpleNamespace(
                message=message_ns,
                message_reaction=reaction_ns,
                message_resource=resource_ns,
                chat=chat_ns,
            )
        )

    def _next_msg_id(self, prefix: str = "om_out") -> str:
        self._counter += 1
        return f"{prefix}_{self._counter:04d}"

    def request(self, base_req: Any, option: Any = None) -> FakeLarkResponse:
        uri = getattr(base_req, "uri", "") or ""
        http_method = getattr(base_req, "http_method", None)
        method_name = getattr(http_method, "name", str(http_method or "GET"))
        body = getattr(base_req, "body", None)
        if isinstance(body, (bytes, bytearray)):
            with contextlib.suppress(Exception):
                body = json.loads(body.decode("utf-8"))
        elif isinstance(body, str):
            with contextlib.suppress(Exception):
                body = json.loads(body)

        self.raw_requests.append({"method": method_name, "uri": uri, "body": body})

        if "/bot/v3/info" in uri:
            raw_payload = {
                "code": 0,
                "msg": "ok",
                "bot": {"open_id": self.bot_open_id, "app_name": "海尔政企商机助手"},
            }
            return FakeLarkResponse(
                code=0,
                data=SimpleNamespace(bot=SimpleNamespace(open_id=self.bot_open_id)),
                raw_body=raw_payload,
            )

        if "/ephemeral/v1/send" in uri:
            if self.fail_ephemeral_send:
                return FakeLarkResponse(
                    code=230099,
                    msg="话题群不支持发送临时消息卡片",
                    raw_body={"code": 230099, "msg": "话题群不支持发送临时消息卡片"},
                )
            eph_id = self._next_msg_id("om_eph")
            return FakeLarkResponse(
                code=0,
                data=SimpleNamespace(message_id=eph_id),
                raw_body={"code": 0, "msg": "ok", "data": {"message_id": eph_id}},
            )

        if "/ephemeral/v1/delete" in uri:
            return FakeLarkResponse(code=0, raw_body={"code": 0, "msg": "ok"})

        return FakeLarkResponse(code=0, raw_body={"code": 0, "msg": "ok"})

    async def arequest(self, base_req: Any, option: Any = None) -> FakeLarkResponse:
        return self.request(base_req, option)

    def _message_create(self, req: Any, option: Any = None) -> FakeLarkResponse:
        body = getattr(req, "request_body", None)
        queries = getattr(req, "queries", None)
        receive_id_type = getattr(req, "receive_id_type", None)
        if not receive_id_type and isinstance(queries, list):
            for k, v in queries:
                if k == "receive_id_type":
                    receive_id_type = v
        content_raw = getattr(body, "content", "")
        parsed_content = None
        if isinstance(content_raw, str):
            with contextlib.suppress(Exception):
                parsed_content = json.loads(content_raw)
        out_id = self._next_msg_id("om_create")
        self.created_messages.append(
            {
                "message_id": out_id,
                "receive_id_type": receive_id_type,
                "receive_id": getattr(body, "receive_id", None),
                "msg_type": getattr(body, "msg_type", None),
                "content_raw": content_raw,
                "content": parsed_content,
            }
        )
        return FakeLarkResponse(code=0, data=SimpleNamespace(message_id=out_id))

    def _message_reply(self, req: Any, option: Any = None) -> FakeLarkResponse:
        body = getattr(req, "request_body", None)
        content_raw = getattr(body, "content", "")
        parsed_content = None
        if isinstance(content_raw, str):
            with contextlib.suppress(Exception):
                parsed_content = json.loads(content_raw)
        out_id = self._next_msg_id("om_reply")
        target_id = getattr(req, "message_id", None)
        reply_in_thread = getattr(body, "reply_in_thread", None)
        synth_thread_id = self.reply_thread_id_map.get(target_id) if isinstance(target_id, str) else None
        if not synth_thread_id and reply_in_thread and isinstance(target_id, str) and target_id:
            synth_thread_id = f"omt_auto_{target_id}"
        synth_root_id = target_id if reply_in_thread and isinstance(target_id, str) and target_id else None
        self.replied_messages.append(
            {
                "message_id": out_id,
                "target_message_id": target_id,
                "thread_id": synth_thread_id,
                "root_id": synth_root_id,
                "msg_type": getattr(body, "msg_type", None),
                "reply_in_thread": reply_in_thread,
                "content_raw": content_raw,
                "content": parsed_content,
            }
        )
        return FakeLarkResponse(
            code=0,
            data=SimpleNamespace(message_id=out_id, thread_id=synth_thread_id, root_id=synth_root_id),
        )

    def _message_patch(self, req: Any, option: Any = None) -> FakeLarkResponse:
        body = getattr(req, "request_body", None)
        content_raw = getattr(body, "content", "")
        parsed_content = None
        if isinstance(content_raw, str):
            with contextlib.suppress(Exception):
                parsed_content = json.loads(content_raw)
        self.patched_messages.append(
            {
                "target_message_id": getattr(req, "message_id", None),
                "content_raw": content_raw,
                "content": parsed_content,
            }
        )
        return FakeLarkResponse(code=0)

    def _reaction_create(self, req: Any, option: Any = None) -> FakeLarkResponse:
        body = getattr(req, "request_body", None)
        reaction_type = getattr(body, "reaction_type", None)
        self.reactions.append(
            {
                "target_message_id": getattr(req, "message_id", None),
                "emoji_type": getattr(reaction_type, "emoji_type", None),
            }
        )
        return FakeLarkResponse(code=0)

    def _resource_get(self, req: Any, option: Any = None) -> FakeLarkResponse:
        self.resource_downloads.append(
            {
                "message_id": getattr(req, "message_id", None),
                "file_key": getattr(req, "file_key", None),
                "type": getattr(req, "type", None),
            }
        )
        raise AssertionError("违反 SKILL.md 第 5 条规则：严禁下载用户在飞书会话中上传的本地文件或图片！")

    def _chat_get(self, req: Any, option: Any = None) -> FakeLarkResponse:
        return FakeLarkResponse(code=0, data=SimpleNamespace(name="海尔政企战略商机研判群"))


@dataclass
class StartedFeishuHarness:
    """挂载了 FakeLarkClient、MessageBus 与 JsonChannelStore 的真实 FeishuChannel 集成测试夹具。"""

    channel: Any
    bus: Any
    client: FakeLarkClient
    store: Any

    async def deliver_message(self, event: Any) -> None:
        """从独立工作线程投递 im.message.receive_v1 事件（还原 lark.ws 回调线程模型）。"""
        await asyncio.to_thread(self.channel._on_message, event)
        await self.drain()

    async def deliver_card_action(self, card_event: Any) -> Any:
        """从独立工作线程投递 card.action.trigger 卡片交互回调并等待后台协程排空。"""
        resp = await asyncio.to_thread(self.channel._on_card_action, card_event)
        await self.drain()
        return resp

    async def drain(self) -> None:
        """等待 FeishuChannel 调度的全部跨线程协程与后台任务执行完毕。"""
        for _ in range(15):
            await asyncio.sleep(0.02)
            with self.channel._threadsafe_submissions_lock:
                subs = list(self.channel._threadsafe_submissions)
            bg = list(self.channel._background_tasks)
            rc = list(self.channel._running_card_tasks.values())
            if not subs and not bg and not rc:
                break
            for sub in subs:
                with contextlib.suppress(Exception):
                    await asyncio.shield(asyncio.wrap_future(sub.completion))
            if bg or rc:
                await asyncio.gather(*bg, *rc, return_exceptions=True)

    def drain_inbound_messages(self) -> list[Any]:
        """取出当前队列中已发布的全部 InboundMessage。"""
        items = []
        while not self.bus.inbound_queue.empty():
            items.append(self.bus.inbound_queue.get_nowait())
            self.bus.inbound_task_done()
        return items


@contextlib.asynccontextmanager
async def create_feishu_harness(
    tmp_path,
    monkeypatch,
    *,
    bot_open_id: str = "ou_haier_bot",
    fail_ephemeral_send: bool = False,
    extra_config: dict[str, Any] | None = None,
):
    """启动绑定 FakeLarkClient 的真实 FeishuChannel 实例（不发起外部飞书长连接拨号）。"""
    import lark_oapi as lark

    from app.channels.feishu import FeishuChannel
    from app.channels.message_bus import MessageBus
    from app.channels.store import JsonChannelStore

    fake_client = FakeLarkClient(bot_open_id=bot_open_id, fail_ephemeral_send=fail_ephemeral_send)

    class _FakeClientBuilder:
        def app_id(self, *_a, **_kw):
            return self

        def app_secret(self, *_a, **_kw):
            return self

        def domain(self, *_a, **_kw):
            return self

        def log_level(self, *_a, **_kw):
            return self

        def build(self):
            return fake_client

    monkeypatch.setattr(lark.Client, "builder", staticmethod(lambda: _FakeClientBuilder()))

    ws_stop_event = threading.Event()

    def _fake_run_ws(self_ch, app_id: str, app_secret: str, domain: str) -> None:
        self_ch._build_event_handler(lark)
        ws_stop_event.wait(timeout=10.0)

    monkeypatch.setattr(FeishuChannel, "_run_ws", _fake_run_ws)

    bus = MessageBus()
    bus.open_inbound()
    # 集成用例可传入项目 PostgreSQL 的事务会话，断言与通道必须共用同一份绑定。
    store = (extra_config or {}).get("channel_store")
    if store is None:
        store = JsonChannelStore(tmp_path / f"feishu_store_{uuid.uuid4().hex[:8]}.json")
    cfg: dict[str, Any] = {
        "app_id": "cli_haier_test_app",
        "app_secret": "haier_test_app_secret",
        "card_interaction_enabled": True,
        "channel_store": store,
    }
    if extra_config:
        cfg.update(extra_config)

    channel = FeishuChannel(bus, cfg)
    await channel.start()
    try:
        yield StartedFeishuHarness(channel=channel, bus=bus, client=fake_client, store=store)
    finally:
        ws_stop_event.set()
        await channel.stop()
