"""按发言人实时动态鉴权的海尔政企 CRM ``opportunity`` Streamable-HTTP MCP 桥接与拦截器模块。

同时解决 DeerFlow v2.3.0 接入企业个人单点登录 MCP 服务的三大核心挑战：
1. **零持久化按发言人隔离鉴权**：每次 MCP 请求从 LangGraph ``Runtime.context``
   （``channel_user_id`` / ``feishu_open_id``）或 ``current_feishu_open_id`` ``ContextVar``
   解析当前轮次发言人的飞书 ``open_id``，仅从进程内存 :class:`InMemoryTokenVault` 提取
   ``SecretToken`` 注入 HTTP ``Authorization`` 头；群聊同一话题下多人并发追问完全按个人凭证隔离，
   全程零磁盘、零数据库、零 Checkpoint、零日志落盘。
2. **零启动静态 Token 按需发现**：通过 ``mcp.client.streamable_http.streamable_http_client``
   与 ``mcp.ClientSession`` 按次按需连接，避免服务冷启动无用户登录时触发 401 导致空工具缓存。
3. **HTTP 401 / 403 精准熔断**：
   - HTTP ``401 Unauthorized``：立即自动销毁该用户内存中已失效的 Token，并提示点击
     「🔐 点击进行海尔认证」或发送 ``/auth`` 重新认证。
   - HTTP ``403 Forbidden``：保留该用户有效会话凭证，明确告知当前账号无目标商机访问权限并严禁编造数据。
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Callable, Generator, Mapping
from datetime import datetime, timezone
from typing import Any

import httpx
from langchain_core.tools import StructuredTool, ToolException
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from pydantic import BaseModel, Field

from app.haier_crm.provider import get_token_provider
from app.haier_crm.secret import SecretToken, redact_sensitive_text
from app.haier_crm.vault import get_token_vault, resolve_active_feishu_open_id
from deerflow.mcp.headers import apply_header_overrides, illegal_header_value_reason
from deerflow.tools.types import Runtime

logger = logging.getLogger(__name__)

DEFAULT_HAIER_CRM_MCP_URL = "https://pregecrm.haier.net/crm-mcp-server/mcp"
DEFAULT_HAIER_MCP_SERVER_NAMES = frozenset({"opportunity", "haier-crm", "haier_crm"})

HAIER_CRM_EXPECTED_FIELDS: tuple[str, ...] = (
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

# 远端 MCP 工具参数名同义词映射表，用于在未指定具体 tool_name 时自动适配远端 JSON Schema。
_PARAM_SYNONYMS: dict[str, tuple[str, ...]] = {
    "opportunity_id": ("opportunity_id", "opp_id", "opportunityId", "id", "商机ID", "商机编号"),
    "credit_code": (
        "credit_code",
        "unified_social_credit_code",
        "social_credit_code",
        "creditCode",
        "uscc",
        "统一社会信用代码",
    ),
    "customer_name": (
        "customer_name",
        "customer",
        "customerName",
        "username",
        "user_name",
        "company_name",
        "account_name",
        "客户名称",
        "用户名",
    ),
    "query": ("query", "keyword", "keywords", "q", "search"),
}

HttpClientFactory = Callable[[httpx.Auth, httpx.Timeout], httpx.AsyncClient]
_CUSTOM_HTTP_CLIENT_FACTORY: HttpClientFactory | None = None


def set_haier_mcp_http_client_factory(factory: HttpClientFactory | None) -> None:
    """供自动化测试注入自定义 ``httpx.AsyncClient`` 工厂（例如内存态 ASGI 模拟传输层）。"""
    global _CUSTOM_HTTP_CLIENT_FACTORY
    _CUSTOM_HTTP_CLIENT_FACTORY = factory


def get_haier_crm_mcp_url() -> str:
    """动态读取海尔政企 CRM Streamable-HTTP MCP 服务端地址。"""
    url = os.getenv("HAIER_CRM_MCP_URL", DEFAULT_HAIER_CRM_MCP_URL).strip()
    return url or DEFAULT_HAIER_CRM_MCP_URL


class HaierMCPAuthError(RuntimeError):
    """海尔政企 CRM MCP 鉴权缺失或被服务端拒绝（401/403）时抛出的受控异常。"""

    def __init__(self, status_code: int, message: str, *, open_id: str | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.open_id = open_id


class _PerCallBearerAuth(httpx.Auth):
    """按单次 HTTP 请求注入 ``Authorization: Bearer <token>``，不缓存也不记录任何凭证。"""

    def __init__(self, secret: SecretToken) -> None:
        self._secret = secret
        self.last_status_code: int | None = None

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        header_val = self._secret.as_bearer_header()
        reason = illegal_header_value_reason(header_val)
        if reason is not None:
            raise HaierMCPAuthError(401, f"海尔单点登录凭证格式非法（{reason}），请点击「🔐 点击进行海尔认证」或发送 `/auth` 重新绑定。")
        request.headers["Authorization"] = header_val
        response = yield request
        self.last_status_code = response.status_code


def _extract_http_status_code(exc: BaseException, auth_tracker: _PerCallBearerAuth | None = None) -> int | None:
    """从异常（含 Python 3.11+ ``BaseExceptionGroup`` 嵌套异常组）中提取 HTTP 状态码。"""
    if isinstance(exc, HaierMCPAuthError):
        return exc.status_code
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code
    if isinstance(exc, BaseExceptionGroup):
        for sub in exc.exceptions:
            code = _extract_http_status_code(sub, None)
            if code is not None:
                return code
    cause = exc.__cause__ or exc.__context__
    if cause is not None and cause is not exc:
        code = _extract_http_status_code(cause, None)
        if code is not None:
            return code
    if auth_tracker is not None and auth_tracker.last_status_code in (401, 403):
        return auth_tracker.last_status_code
    msg = redact_sensitive_text(str(exc))
    if "401 Unauthorized" in msg or "status_code=401" in msg or "HTTP 401" in msg:
        return 401
    if "403 Forbidden" in msg or "status_code=403" in msg or "HTTP 403" in msg:
        return 403
    return None


def _missing_token_message(open_id: str | None) -> str:
    user_hint = f"（当前用户 `{open_id}`）" if open_id else ""
    return (
        f"🔐 **需要海尔政企 CRM 单点登录授权**{user_hint}：当前内存中未找到有效的海尔单点登录凭证。"
        "请点击飞书会话中的「🔐 点击进行海尔认证」（仅本人可见）或发送 `/auth` 安全注入凭证后再执行商机查询。"
        "根据《战略用户商机智能分析》合规要求，在获取政企CRM-MCP内部数据前**严禁编造任何商机台账数据**。"
    )


def _unauthorized_401_message(open_id: str | None) -> str:
    return (
        "🔐 **海尔政企 CRM 登录态已失效（HTTP 401）**：服务端拒绝了当前 Bearer Token，"
        "系统已自动从内存中清除该失效凭证。请点击「🔐 点击进行海尔认证」（仅本人可见）或发送 `/auth` 重新提交最新凭证后重试；"
        "**严禁在未获取 MCP 数据时编造内部商机数据**。"
    )


def _forbidden_403_message(open_id: str | None) -> str:
    return (
        "⛔ **政企 CRM-MCP 权限校验未通过（HTTP 403）**：当前登录账号无权访问目标战略商机或客户台账（个人登录态本身仍有效，无需重复绑定）。"
        "根据《战略用户商机智能分析》边界约束，**严禁编造或推测任何内部台账数据**；请明确标注「内部无该数据/当前账号无访问权限，建议核实授权范围或线下核实」。"
    )


def _build_http_client(auth: httpx.Auth, timeout: httpx.Timeout) -> httpx.AsyncClient:
    if _CUSTOM_HTTP_CLIENT_FACTORY is not None:
        return _CUSTOM_HTTP_CLIENT_FACTORY(auth, timeout)
    return httpx.AsyncClient(
        auth=auth,
        timeout=timeout,
        trust_env=False,
        follow_redirects=False,
    )


def _resolve_sender_secret(runtime: Any | None = None) -> tuple[str, SecretToken]:
    """解析当前轮次发言人的 ``(open_id, SecretToken)``，缺失时抛出 ``HaierMCPAuthError``。"""
    open_id = resolve_active_feishu_open_id(runtime)
    if not open_id:
        raise HaierMCPAuthError(401, _missing_token_message(None), open_id=None)

    secret = get_token_provider().try_silent_exchange(open_id)
    if secret is None:
        secret = get_token_vault().get_secret(open_id)
    if secret is None:
        raise HaierMCPAuthError(401, _missing_token_message(open_id), open_id=open_id)
    return open_id, secret


def _select_tool_and_map_args(
    remote_tools: list[Any],
    *,
    requested_tool_name: str | None,
    opportunity_id: str | None,
    customer_name: str | None,
    credit_code: str | None,
    query: str | None,
    extra_arguments: Mapping[str, Any] | None,
) -> tuple[str, dict[str, Any]]:
    """选择最匹配的远端 MCP 工具并将查询条件自动映射至远端工具声明的 JSON Schema 参数。"""
    if not remote_tools:
        raise RuntimeError("海尔政企 CRM MCP 服务未返回任何可用工具（tools/list 为空）。")

    explicit_args: dict[str, Any] = dict(extra_arguments) if isinstance(extra_arguments, Mapping) else {}
    provided_canonical: dict[str, str] = {}
    if isinstance(opportunity_id, str) and opportunity_id.strip():
        provided_canonical["opportunity_id"] = opportunity_id.strip()
    if isinstance(credit_code, str) and credit_code.strip():
        provided_canonical["credit_code"] = credit_code.strip()
    if isinstance(customer_name, str) and customer_name.strip():
        provided_canonical["customer_name"] = customer_name.strip()
    if isinstance(query, str) and query.strip():
        provided_canonical["query"] = query.strip()

    chosen_tool = None
    if isinstance(requested_tool_name, str) and requested_tool_name.strip() and requested_tool_name.strip().lower() != "auto":
        wanted = requested_tool_name.strip()
        chosen_tool = next((t for t in remote_tools if getattr(t, "name", None) == wanted), None)
        if chosen_tool is None:
            available = ", ".join(str(getattr(t, "name", "")) for t in remote_tools)
            raise ValueError(f"远端政企CRM-MCP不存在工具 {wanted!r}；当前可用工具：{available}")
    elif len(remote_tools) == 1:
        chosen_tool = remote_tools[0]
    else:
        best_score = -1
        for candidate in remote_tools:
            schema = getattr(candidate, "inputSchema", None) or {}
            props = schema.get("properties") if isinstance(schema, dict) else {}
            prop_names = set(props.keys()) if isinstance(props, dict) else set()
            t_name = str(getattr(candidate, "name", "")).lower()
            t_desc = str(getattr(candidate, "description", "")).lower()
            score = 0
            for canonical_key in provided_canonical:
                synonyms = _PARAM_SYNONYMS.get(canonical_key, (canonical_key,))
                if any(syn in prop_names for syn in synonyms):
                    score += 10
                if any(syn.lower() in t_name or syn.lower() in t_desc for syn in synonyms):
                    score += 4
            for explicit_key in explicit_args:
                if explicit_key in prop_names:
                    score += 10
            if score > best_score:
                best_score = score
                chosen_tool = candidate

    assert chosen_tool is not None
    target_name = str(getattr(chosen_tool, "name"))
    schema = getattr(chosen_tool, "inputSchema", None) or {}
    props = schema.get("properties") if isinstance(schema, dict) else None
    prop_names = list(props.keys()) if isinstance(props, dict) else []
    lower_to_actual = {p.lower(): p for p in prop_names}

    final_args: dict[str, Any] = {}
    for canonical_key, value in provided_canonical.items():
        synonyms = _PARAM_SYNONYMS.get(canonical_key, (canonical_key,))
        matched_prop: str | None = None
        if prop_names:
            for syn in synonyms:
                if syn in prop_names:
                    matched_prop = syn
                    break
                if syn.lower() in lower_to_actual:
                    matched_prop = lower_to_actual[syn.lower()]
                    break
            # 若远端工具仅声明了唯一通用查询参数，则自动回退映射至该单参数。
            if matched_prop is None and len(prop_names) == 1 and not explicit_args:
                matched_prop = prop_names[0]
        final_args[matched_prop or canonical_key] = value

    final_args.update(explicit_args)
    return target_name, final_args


def _format_mcp_call_result(call_result: Any, *, tool_name: str) -> str:
    """格式化 ``mcp.types.CallToolResult`` 并附带快照日期，供报告模块级「口径说明」引用。"""
    snapshot_date = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d")
    parts: list[str] = []

    for item in getattr(call_result, "content", None) or ():
        text = getattr(item, "text", None)
        if isinstance(text, str) and text.strip():
            parts.append(text.strip())
            continue
        resource = getattr(item, "resource", None)
        res_text = getattr(resource, "text", None) if resource is not None else None
        if isinstance(res_text, str) and res_text.strip():
            parts.append(res_text.strip())

    structured = getattr(call_result, "structuredContent", None)
    if structured is not None and not parts:
        parts.append(json.dumps(structured, ensure_ascii=False, indent=2))

    body = "\n\n".join(parts) if parts else "(政企CRM-MCP 返回空结果)"
    if getattr(call_result, "isError", False):
        return f"⚠️ 政企CRM-MCP 工具 `{tool_name}` 返回错误（严禁编造缺失数据）：\n{redact_sensitive_text(body)}"

    return (
        f"【政企CRM-MCP 内部台账数据快照 | 日期：{snapshot_date} | 调用工具：{tool_name}】\n"
        f"{redact_sensitive_text(body)}"
    )


async def list_haier_crm_mcp_tools(
    *,
    runtime: Any | None = None,
    mcp_url: str | None = None,
    raise_on_auth_error: bool = False,
) -> list[dict[str, Any]] | str:
    """以当前发言人内存凭证连接海尔政企 CRM Streamable-HTTP MCP 并列出远端可用工具。"""
    try:
        open_id, secret = _resolve_sender_secret(runtime)
    except HaierMCPAuthError as err:
        if raise_on_auth_error:
            raise
        return err.message

    url = (mcp_url or get_haier_crm_mcp_url()).strip()
    auth = _PerCallBearerAuth(secret)
    timeout = httpx.Timeout(30.0, read=120.0)

    try:
        async with _build_http_client(auth, timeout) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read_stream, write_stream, _):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    listed = await session.list_tools()
                    return [
                        {
                            "name": t.name,
                            "description": t.description or "",
                            "inputSchema": t.inputSchema,
                        }
                        for t in listed.tools
                    ]
    except BaseException as exc:
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        status_code = _extract_http_status_code(exc, auth)
        if status_code == 401:
            get_token_vault().revoke(open_id)
            err = HaierMCPAuthError(401, _unauthorized_401_message(open_id), open_id=open_id)
            if raise_on_auth_error:
                raise err from None
            return err.message
        if status_code == 403:
            err = HaierMCPAuthError(403, _forbidden_403_message(open_id), open_id=open_id)
            if raise_on_auth_error:
                raise err from None
            return err.message
        logger.warning("海尔政企 CRM MCP 工具列表拉取失败 open_id=%s (%s)", open_id, type(exc).__name__)
        if raise_on_auth_error:
            raise
        return f"⚠️ 连接政企CRM-MCP服务失败（{type(exc).__name__}）。严禁编造内部商机数据，请稍后重试或线下核实。"


async def call_haier_crm_mcp(
    *,
    tool_name: str | None = None,
    opportunity_id: str | None = None,
    customer_name: str | None = None,
    credit_code: str | None = None,
    query: str | None = None,
    arguments: Mapping[str, Any] | None = None,
    runtime: Any | None = None,
    mcp_url: str | None = None,
    raise_on_auth_error: bool = False,
) -> str:
    """以当前发言人内存凭证执行海尔政企 CRM Streamable-HTTP MCP 工具查询。"""
    try:
        open_id, secret = _resolve_sender_secret(runtime)
    except HaierMCPAuthError as err:
        if raise_on_auth_error:
            raise
        return err.message

    url = (mcp_url or get_haier_crm_mcp_url()).strip()
    auth = _PerCallBearerAuth(secret)
    timeout = httpx.Timeout(30.0, read=120.0)

    try:
        async with _build_http_client(auth, timeout) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read_stream, write_stream, _):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    listed = await session.list_tools()
                    selected_name, call_args = _select_tool_and_map_args(
                        list(listed.tools),
                        requested_tool_name=tool_name,
                        opportunity_id=opportunity_id,
                        customer_name=customer_name,
                        credit_code=credit_code,
                        query=query,
                        extra_arguments=arguments,
                    )
                    result = await session.call_tool(selected_name, call_args)
                    return _format_mcp_call_result(result, tool_name=selected_name)
    except ValueError as val_err:
        return f"⚠️ 政企CRM-MCP 调用参数错误：{redact_sensitive_text(str(val_err))}"
    except BaseException as exc:
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        status_code = _extract_http_status_code(exc, auth)
        if status_code == 401:
            get_token_vault().revoke(open_id)
            err = HaierMCPAuthError(401, _unauthorized_401_message(open_id), open_id=open_id)
            if raise_on_auth_error:
                raise err from None
            return err.message
        if status_code == 403:
            err = HaierMCPAuthError(403, _forbidden_403_message(open_id), open_id=open_id)
            if raise_on_auth_error:
                raise err from None
            return err.message
        logger.warning("海尔政企 CRM MCP 工具调用失败 open_id=%s (%s)", open_id, type(exc).__name__)
        if raise_on_auth_error:
            raise
        return f"⚠️ 调用政企CRM-MCP失败（{type(exc).__name__}）。根据合规红线严禁编造内部商机数据，请提示人工/线下核实。"


class OpportunityMcpQueryInput(BaseModel):
    """``opportunity_mcp_query`` 工具入参定义（大模型对个人 Bearer Token 完全无感知）。"""

    opportunity_id: str | None = Field(
        default=None,
        description="商机ID（按商机编号精确拉取内部商机底数时传入）",
    )
    credit_code: str | None = Field(
        default=None,
        description="18位统一社会信用代码（用于聚合该战略客户名下全部在途与历史商机清单）",
    )
    customer_name: str | None = Field(
        default=None,
        description="客户全称或用户名（按客户名称检索商机台账时传入）",
    )
    query: str | None = Field(
        default=None,
        description="通用检索关键词（可选）",
    )
    tool_name: str | None = Field(
        default=None,
        description="可选：指定远端 opportunity MCP 的具体工具名；默认自动匹配远端工具 Schema",
    )
    arguments: dict[str, Any] | None = Field(
        default=None,
        description="可选：透传给远端 MCP 工具的额外结构化参数字典（严禁传入任何 token 或密码）",
    )


class OpportunityMcpListToolsInput(BaseModel):
    """查询海尔政企 CRM ``opportunity`` MCP 远端工具清单的空入参模型。"""


async def _opportunity_mcp_query_coro(
    opportunity_id: str | None = None,
    credit_code: str | None = None,
    customer_name: str | None = None,
    query: str | None = None,
    tool_name: str | None = None,
    arguments: dict[str, Any] | None = None,
    runtime: Runtime | None = None,
) -> str:
    return await call_haier_crm_mcp(
        tool_name=tool_name,
        opportunity_id=opportunity_id,
        customer_name=customer_name,
        credit_code=credit_code,
        query=query,
        arguments=arguments,
        runtime=runtime,
    )


async def _opportunity_mcp_list_tools_coro(
    runtime: Runtime | None = None,
) -> str:
    res = await list_haier_crm_mcp_tools(runtime=runtime)
    if isinstance(res, str):
        return res
    return json.dumps(res, ensure_ascii=False, indent=2)


opportunity_mcp_query_tool = StructuredTool.from_function(
    coroutine=_opportunity_mcp_query_coro,
    name="opportunity_mcp_query",
    description=(
        "调用海尔政企 CRM 唯一内部事实源（opportunity MCP: https://pregecrm.haier.net/crm-mcp-server/mcp）"
        "获取商机台账底数（返回字段：商机ID、商机名称、统一社会信用代码、用户名、产业生态（领域）、产业名称、"
        "商机阶段、商机负责人工号、商机负责人姓名、商机金额）。"
        "支持按 opportunity_id（商机ID）、credit_code（统一社会信用代码，用于聚合客户名下全部商机）或 "
        "customer_name（客户名称）查询。当前发言用户的海尔单点登录 Bearer Token 由底层传输层从内存中自动注入，"
        "无需也不允许在参数中传递任何 token。"
    ),
    args_schema=OpportunityMcpQueryInput,
)

opportunity_mcp_list_tools_tool = StructuredTool.from_function(
    coroutine=_opportunity_mcp_list_tools_coro,
    name="opportunity_mcp_list_tools",
    description="列出海尔政企 CRM opportunity MCP 服务端当前暴露的远端工具名称与参数 Schema（自动使用当前用户的内存登录态）。",
    args_schema=OpportunityMcpListToolsInput,
)


def _configured_target_servers() -> frozenset[str]:
    raw = os.getenv("HAIER_CRM_MCP_SERVERS", "")
    if not raw.strip():
        return DEFAULT_HAIER_MCP_SERVER_NAMES
    return frozenset(part.strip() for part in raw.split(",") if part.strip())


def build_haier_crm_interceptor() -> Callable[[Any, Any], Any]:
    """构建 DeerFlow ``mcpInterceptors`` 钩子，从 ``InMemoryTokenVault`` 按当前发言人动态注入 Bearer 凭证。

    供 ``extensions_config.json -> mcpServers`` 中直接声明的 ``opportunity`` 等服务复用内存凭证保险箱。
    """
    target_servers = _configured_target_servers()

    async def haier_crm_auth_interceptor(request: Any, handler: Any) -> Any:
        server_name = getattr(request, "server_name", None)
        if server_name not in target_servers:
            return await handler(request)

        runtime = getattr(request, "runtime", None)
        open_id = resolve_active_feishu_open_id(runtime)
        if not open_id:
            raise ToolException(_missing_token_message(None))

        secret = get_token_provider().try_silent_exchange(open_id)
        if secret is None:
            secret = get_token_vault().get_secret(open_id)
        if secret is None:
            raise ToolException(_missing_token_message(open_id))

        bearer_value = secret.as_bearer_header()
        reason = illegal_header_value_reason(bearer_value)
        if reason is not None:
            get_token_vault().revoke(open_id)
            raise ToolException("海尔单点登录凭证包含非法 HTTP 头字符，已自动清除，请点击「🔐 点击进行海尔认证」或发送 `/auth` 重新授权。")

        updated_headers = apply_header_overrides(
            getattr(request, "headers", None),
            {"Authorization": bearer_value},
        )
        try:
            return await handler(request.override(headers=updated_headers))
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            status_code = _extract_http_status_code(exc, None)
            if status_code == 401:
                get_token_vault().revoke(open_id)
                raise ToolException(_unauthorized_401_message(open_id)) from None
            if status_code == 403:
                raise ToolException(_forbidden_403_message(open_id)) from None
            raise

    return haier_crm_auth_interceptor
