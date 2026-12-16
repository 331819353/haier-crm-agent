"""按发言人实时动态鉴权的海尔政企 CRM ``opportunity`` Streamable-HTTP MCP 桥接与拦截器模块。

同时解决 DeerFlow v2.3.0 接入企业个人单点登录 MCP 服务的三大核心挑战：
1. **零持久化按发言人隔离鉴权**：每次 MCP 请求从 LangGraph ``Runtime.context``
   （``channel_user_id`` / ``feishu_open_id``）或 ``current_feishu_open_id`` ``ContextVar``
   解析当前轮次发言人的飞书 ``open_id``，仅从进程内存 :class:`InMemoryTokenVault` 提取
   ``SecretToken`` 注入 HTTP ``Authorization`` 头；群聊同一话题下多人并发追问完全按个人凭证隔离，
   全程零磁盘、零数据库、零 Checkpoint、零日志落盘。
2. **零启动静态 Token 按需发现与海尔线上 Schema 自适应**：通过 ``streamable_http_client``
   与 ``mcp.ClientSession`` 按需连接，自动适配线上 ``opportunity-mcp-server`` 的
   ``query_opportunity_details`` 和 ``query_strategic_customer_details``，并兼容旧版商机查询 Schema。
3. **HTTP 层与 MCP 业务层双重 401 / 403 精准熔断**：
   - HTTP ``401`` 或 MCP 工具返回 ``isError=True`` 且 ``code="UNAUTHORIZED"``：立即自动销毁该用户内存中
     已失效的 Token，并提示点击「🔐 点击进行海尔认证」或发送 ``/auth`` 重新认证。
   - HTTP ``403`` 或 MCP 工具返回 ``code="FORBIDDEN"``：保留该用户有效会话凭证，明确告知当前账号无目标商机
     访问权限并严禁编造数据。
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import copy
import http.cookiejar
import json
import logging
import os
import re
import threading
import time
import weakref
from collections import Counter, defaultdict
from collections.abc import AsyncIterator, Callable, Generator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx
from langchain_core.tools import StructuredTool, ToolException
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from pydantic import BaseModel, Field

from app.haier_crm.live_log import (
    emit_live_log,
    format_compact_tool_args,
    resolve_active_haier_thread_id,
    sanitize_live_log_message,
)
from app.haier_crm.secret import SecretToken, redact_sensitive_text
from app.haier_crm.vault import get_token_vault, resolve_feishu_request
from deerflow.mcp.headers import apply_header_overrides, illegal_header_value_reason
from deerflow.tools.types import Runtime

logger = logging.getLogger(__name__)

DEFAULT_HAIER_CRM_MCP_URL = "https://pregecrm.haier.net/crm-mcp-server/mcp"
DEFAULT_HAIER_MCP_SERVER_NAMES = frozenset({"opportunity", "haier-crm", "haier_crm"})
DEFAULT_HAIER_MCP_MAX_RESULT_CHARS = 18_000
CUSTOMER_DETAILS_TOOL = "query_strategic_customer_details"
OPPORTUNITY_DETAILS_TOOL = "query_opportunity_details"
_DETAIL_TOOLS = frozenset({CUSTOMER_DETAILS_TOOL, OPPORTUNITY_DETAILS_TOOL})

_AMOUNT_NUMBER_RE = re.compile(r"[-+]?\d+(?:,\d{3})*(?:\.\d+)?")
_INACTIVE_STAGE_KEYWORDS = ("丢单", "关闭", "终止", "取消", "废标", "战败", "作废", "closed", "lost")

# 旧版 query_opportunity 的导出字段仅供兼容。两个明细工具按各自的远端 Schema 查询。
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

# 按所选工具的 Schema 翻译通用参数，避免向商机明细传入客户视图专用字段。
_PARAM_SYNONYMS: dict[str, tuple[str, ...]] = {
    "opportunity_id": (
        "opportunity_id",
        "opp_id",
        "opportunityId",
        "OPPORTUNITY_ID",
        "OPP_ID",
        "id",
        "商机ID",
        "商机编号",
    ),
    "credit_code": (
        "credit_code",
        "CUS_UNIFORM_CREDIT",
        "unified_social_credit_code",
        "social_credit_code",
        "creditCode",
        "CREDIT_CODE",
        "UNIFIED_SOCIAL_CREDIT_CODE",
        "uscc",
        "统一社会信用代码",
    ),
    "customer_name": (
        "customer_name",
        "USER_NAME",
        "CUS_NAME",
        "user_name",
        "customer",
        "customerName",
        "username",
        "company_name",
        "account_name",
        "GROUP_NAME",
        "客户名称",
        "用户名",
    ),
    "query": ("query", "keyword", "keywords", "q", "search", "USER_NAME", "user_name", "CUS_NAME"),
}

HttpClientFactory = Callable[[httpx.Auth, httpx.Timeout], httpx.AsyncClient]
_CUSTOM_HTTP_CLIENT_FACTORY: HttpClientFactory | None = None
_SHARED_POOL_TRANSPORT_OVERRIDE: httpx.AsyncBaseTransport | None = None

_MCP_HTTP_POOL_LIMITS = httpx.Limits(
    max_connections=64,
    max_keepalive_connections=24,
    keepalive_expiry=60.0,
)
_SHARED_MCP_CLIENTS_LOCK = threading.Lock()
_SHARED_MCP_CLIENTS_BY_LOOP: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient] = (
    weakref.WeakKeyDictionary()
)

# 远端 MCP 工具 Schema（纯公开结构元数据：name / description / inputSchema，不含任何个人凭证或业务数据）短时缓存
_REMOTE_TOOL_SCHEMA_TTL_SECONDS = 300.0
_REMOTE_TOOL_SCHEMA_LOCK = threading.Lock()


@dataclass(frozen=True, slots=True)
class _CachedRemoteToolSpec:
    name: str
    description: str
    inputSchema: dict[str, Any]
    outputSchema: dict[str, Any] | None = None


_REMOTE_TOOL_SCHEMA_CACHE: dict[str, tuple[float, tuple[_CachedRemoteToolSpec, ...]]] = {}


def clear_haier_mcp_tool_schema_cache() -> None:
    """清空远端 MCP 工具 Schema 元数据缓存。"""
    with _REMOTE_TOOL_SCHEMA_LOCK:
        _REMOTE_TOOL_SCHEMA_CACHE.clear()


def _get_cached_remote_tool_specs(url: str) -> list[_CachedRemoteToolSpec] | None:
    now_mono = time.monotonic()
    with _REMOTE_TOOL_SCHEMA_LOCK:
        entry = _REMOTE_TOOL_SCHEMA_CACHE.get(url)
        if entry is None:
            return None
        expires_at, specs = entry
        if expires_at <= now_mono:
            _REMOTE_TOOL_SCHEMA_CACHE.pop(url, None)
            return None
        return list(specs)


def _store_cached_remote_tool_specs(url: str, tools: list[Any]) -> list[_CachedRemoteToolSpec]:
    specs: list[_CachedRemoteToolSpec] = []
    for tool in tools:
        raw_schema = getattr(tool, "inputSchema", None)
        schema_copy = copy.deepcopy(raw_schema) if isinstance(raw_schema, dict) else {}
        raw_out_schema = getattr(tool, "outputSchema", None)
        out_schema_copy = copy.deepcopy(raw_out_schema) if isinstance(raw_out_schema, dict) else None
        specs.append(
            _CachedRemoteToolSpec(
                name=str(getattr(tool, "name", "")),
                description=str(getattr(tool, "description", "") or ""),
                inputSchema=schema_copy,
                outputSchema=out_schema_copy,
            )
        )
    if specs:
        with _REMOTE_TOOL_SCHEMA_LOCK:
            _REMOTE_TOOL_SCHEMA_CACHE[url] = (time.monotonic() + _REMOTE_TOOL_SCHEMA_TTL_SECONDS, tuple(specs))
    return specs


def _hydrate_session_output_schemas(session: Any, specs: list[_CachedRemoteToolSpec]) -> None:
    """将已缓存的工具 outputSchema 预填充至 ClientSession，避免 call_tool 校验阶段重复触发 tools/list 网络往返。"""
    target_map = getattr(session, "_tool_output_schemas", None)
    if isinstance(target_map, dict):
        for spec in specs:
            target_map[spec.name] = copy.deepcopy(spec.outputSchema) if spec.outputSchema is not None else None


def set_haier_mcp_http_client_factory(factory: HttpClientFactory | None) -> None:
    """供自动化测试注入自定义 ``httpx.AsyncClient`` 工厂（例如内存态 ASGI 模拟传输层）。"""
    global _CUSTOM_HTTP_CLIENT_FACTORY
    _CUSTOM_HTTP_CLIENT_FACTORY = factory
    clear_haier_mcp_tool_schema_cache()


def set_haier_mcp_shared_pool_transport(transport: httpx.AsyncBaseTransport | None) -> None:
    """供并发隔离压测在不绕过共享连接池的前提下替换底层异步传输层。"""
    global _SHARED_POOL_TRANSPORT_OVERRIDE
    _SHARED_POOL_TRANSPORT_OVERRIDE = transport
    with _SHARED_MCP_CLIENTS_LOCK:
        _SHARED_MCP_CLIENTS_BY_LOOP.clear()
    clear_haier_mcp_tool_schema_cache()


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

    def __init__(self, open_id: str, secret: SecretToken, message_id: str | None = None) -> None:
        """保留本次请求的身份，用于在收到 HTTP 401 时及时撤销对应的登录。"""
        self._open_id = open_id
        self._message_id = message_id
        self._secret = secret
        self.last_status_code: int | None = None

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        """每次发送前重查有效期与会话身份，避免排队或多步握手期间已过期的凭证离开网关。"""
        if get_token_vault().get_secret(self._open_id, message_id=self._message_id) is not self._secret:
            raise HaierMCPAuthError(401, _missing_token_message(self._open_id), open_id=self._open_id)
        header_val = self._secret.as_bearer_header()
        reason = illegal_header_value_reason(header_val)
        if reason is not None:
            raise HaierMCPAuthError(401, f"海尔单点登录凭证格式非法（{reason}），请点击「🔐 点击进行海尔认证」或发送 `/auth` 重新绑定。")
        request.headers["Authorization"] = header_val
        response = yield request
        self.last_status_code = response.status_code
        # 不等待 MCP 流关闭或超时。外层异常处理再次收到同一 401 时会按凭证身份去重。
        if response.status_code == 401:
            get_token_vault().invalidate(self._open_id, self._secret, self._message_id)


# 当前协程作用域内的单次 MCP 调用鉴权器 ContextVar：
# streamable_http_client 内部的 anyio TaskGroup 子任务自动继承创建瞬间的 Context 快照，
# 使 10+ 并发用户复用同一长连接池时，每个底层 HTTP 请求均严格注入各自独立的 Bearer Token，100% 零串号。
_ACTIVE_MCP_CALL_AUTH: contextvars.ContextVar[_PerCallBearerAuth | None] = contextvars.ContextVar(
    "haier_active_mcp_call_auth",
    default=None,
)


class _ContextScopedBearerAuth(httpx.Auth):
    """绑定在共享 ``httpx.AsyncClient`` 上的零状态鉴权路由，严格从调用协程 ``ContextVar`` 读取当前发言人凭证。"""

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        active_auth = _ACTIVE_MCP_CALL_AUTH.get()
        if active_auth is None:
            request.headers.pop("Authorization", None)
            raise HaierMCPAuthError(401, _missing_token_message(None), open_id=None)
        yield from active_auth.auth_flow(request)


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


def _extract_result_text_parts(call_result: Any) -> list[str]:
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
    return parts


def _classify_mcp_tool_error_status(call_result: Any) -> int | None:
    """识别线上 ``opportunity-mcp-server`` 在 HTTP 200 下通过 ``CallToolResult(isError=True)`` 返回的鉴权错误。"""
    if not getattr(call_result, "isError", False):
        return None
    parts = _extract_result_text_parts(call_result)
    # MCP 可以同时返回说明文本和结构化错误，此时优先采用明确的错误码。
    errors = [getattr(call_result, "structuredContent", None)]
    for chunk in parts:
        if chunk.startswith("{"):
            try:
                errors.append(json.loads(chunk))
            except ValueError:
                continue
    for error in errors:
        if isinstance(error, dict):
            code = str(error.get("code") or "").strip().upper()
            if code in {"UNAUTHORIZED", "UNAUTHENTICATED", "401", "TOKEN_EXPIRED", "INVALID_TOKEN"}:
                return 401
            if code in {"FORBIDDEN", "PERMISSION_DENIED", "ACCESS_DENIED", "403"}:
                return 403
    combined = "\n".join(parts)
    upper = combined.upper()
    if any(marker in upper for marker in ("UNAUTHORIZED", "TOKEN_EXPIRED", "INVALID_TOKEN", "TOKEN 无效", "TOKEN无效", "TOKEN已过期", "TOKEN 已过期")):
        return 401
    if '"CODE":"FORBIDDEN"' in upper or "PERMISSION_DENIED" in upper:
        return 403
    return None


def _missing_token_message(open_id: str | None) -> str:
    user_hint = f"（当前用户 `{open_id}`）" if open_id else ""
    return (
        f"🔐 **需要海尔政企 CRM 单点登录授权**{user_hint}：当前内存中未找到有效的海尔单点登录凭证。"
        "请点击飞书会话中的「🔐 点击进行海尔认证」（仅本人可见）或发送 `/auth` 完成海尔认证后再执行商机查询。"
        "根据《战略用户商机智能分析》合规要求，在获取政企CRM-MCP内部数据前**严禁编造任何商机台账数据**。"
    )


def _unauthorized_401_message(open_id: str | None) -> str:
    return (
        "🔐 **海尔政企 CRM 登录态已失效（401 / UNAUTHORIZED）**：服务端拒绝了当前 Bearer Token，"
        "系统已自动从内存中清除该失效凭证。请点击「🔐 点击进行海尔认证」（仅本人可见）或发送 `/auth` 重新完成海尔单点登录后重试；"
        "**严禁在未获取 MCP 数据时编造内部商机数据**。"
    )


def _forbidden_403_message(open_id: str | None) -> str:
    return (
        "⛔ **政企 CRM-MCP 权限校验未通过（403 / FORBIDDEN）**：当前登录账号无权访问目标战略商机或客户台账（个人登录态本身仍有效，无需重复绑定）。"
        "根据《战略用户商机智能分析》边界约束，**严禁编造或推测任何内部台账数据**；请明确标注「内部无该数据/当前账号无访问权限，建议核实授权范围或线下核实」。"
    )


def _get_shared_mcp_http_client(timeout: httpx.Timeout) -> httpx.AsyncClient:
    """获取绑定到当前事件循环的线程/协程安全无状态 MCP HTTP 长连接池客户端。"""
    loop = asyncio.get_running_loop()
    client = _SHARED_MCP_CLIENTS_BY_LOOP.get(loop)
    if client is not None and not client.is_closed:
        return client
    with _SHARED_MCP_CLIENTS_LOCK:
        client = _SHARED_MCP_CLIENTS_BY_LOOP.get(loop)
        if client is None or client.is_closed:
            jar = http.cookiejar.CookieJar(policy=http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
            client_kwargs: dict[str, Any] = {
                "auth": _ContextScopedBearerAuth(),
                "timeout": timeout,
                "limits": _MCP_HTTP_POOL_LIMITS,
                "cookies": jar,
                "trust_env": False,
                "follow_redirects": False,
            }
            if _SHARED_POOL_TRANSPORT_OVERRIDE is not None:
                client_kwargs["transport"] = _SHARED_POOL_TRANSPORT_OVERRIDE
            client = httpx.AsyncClient(**client_kwargs)
            _SHARED_MCP_CLIENTS_BY_LOOP[loop] = client
        return client


def _build_http_client(auth: httpx.Auth, timeout: httpx.Timeout) -> httpx.AsyncClient:
    if _CUSTOM_HTTP_CLIENT_FACTORY is not None:
        return _CUSTOM_HTTP_CLIENT_FACTORY(auth, timeout)
    return httpx.AsyncClient(
        auth=auth,
        timeout=timeout,
        limits=_MCP_HTTP_POOL_LIMITS,
        trust_env=False,
        follow_redirects=False,
    )


@contextlib.asynccontextmanager
async def _borrow_mcp_http_client(auth: _PerCallBearerAuth, timeout: httpx.Timeout) -> AsyncIterator[httpx.AsyncClient]:
    """在测试自定义工厂模式下按次创建并关闭客户端；生产模式下复用事件循环级长连接池并按 ContextVar 严格隔离个人凭证。"""
    if _CUSTOM_HTTP_CLIENT_FACTORY is not None:
        async with _CUSTOM_HTTP_CLIENT_FACTORY(auth, timeout) as custom_client:
            yield custom_client
        return

    token = _ACTIVE_MCP_CALL_AUTH.set(auth)
    try:
        yield _get_shared_mcp_http_client(timeout)
    finally:
        _ACTIVE_MCP_CALL_AUTH.reset(token)


def _resolve_sender_secret(runtime: Any | None = None) -> tuple[str, SecretToken, str | None]:
    """解析当前发言人、有效凭证及原消息编号，缺失时抛出 ``HaierMCPAuthError``。"""
    open_id, message_id = resolve_feishu_request(runtime)
    if not open_id:
        raise HaierMCPAuthError(401, _missing_token_message(None), open_id=None)

    secret = get_token_vault().get_secret(open_id, message_id=message_id)
    if secret is None:
        raise HaierMCPAuthError(401, _missing_token_message(open_id), open_id=open_id)
    return open_id, secret, message_id


def _normalize_key_lookup(name: str) -> str:
    return name.replace("_", "").lower()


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
    """选择最匹配的远端 MCP 工具并将查询条件安全映射至远端工具声明的 JSON Schema 参数。"""
    if not remote_tools:
        raise RuntimeError("海尔政企 CRM MCP 服务未返回任何可用工具（tools/list 为空）。")

    raw_explicit_args: dict[str, Any] = dict(extra_arguments) if isinstance(extra_arguments, Mapping) else {}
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
            lower_props = {p.lower() for p in prop_names}
            t_name = str(getattr(candidate, "name", "")).lower()
            t_desc = str(getattr(candidate, "description", "")).lower()
            # 只有名称或分页时两者都可匹配。保留旧调用默认查商机，客户查询可显式指定工具。
            score = 1 if t_name == OPPORTUNITY_DETAILS_TOOL else 0
            for canonical_key in provided_canonical:
                synonyms = _PARAM_SYNONYMS.get(canonical_key, (canonical_key,))
                if any(syn in prop_names or syn.lower() in lower_props for syn in synonyms):
                    score += 10
                # 两个已知接口只按字段匹配，避免工具名中的 customer 改变旧调用的默认路由。
                if t_name not in _DETAIL_TOOLS and any(syn.lower() in t_name or syn.lower() in t_desc for syn in synonyms):
                    score += 4
            for explicit_key in raw_explicit_args:
                if explicit_key in prop_names or explicit_key.lower() in lower_props:
                    score += 10
            if score > best_score:
                best_score = score
                chosen_tool = candidate

    assert chosen_tool is not None
    target_name = str(getattr(chosen_tool, "name"))
    schema = getattr(chosen_tool, "inputSchema", None) or {}
    props = schema.get("properties") if isinstance(schema, dict) else None
    prop_names = list(props.keys()) if isinstance(props, dict) else []
    strict_no_additional = isinstance(schema, dict) and schema.get("additionalProperties") is False and bool(prop_names)
    is_detail_query = target_name in _DETAIL_TOOLS
    lower_to_actual = {p.lower(): p for p in prop_names}
    compact_to_actual = {_normalize_key_lookup(p): p for p in prop_names}

    # 规范化 extra_arguments 参数键大小写（例如 group_name -> GROUP_NAME，publish_date_start -> publishDateStart）
    normalized_explicit: dict[str, Any] = {}
    for k, v in raw_explicit_args.items():
        if v is None:
            continue
        if k in prop_names:
            normalized_explicit[k] = v
        elif k.lower() in lower_to_actual:
            normalized_explicit[lower_to_actual[k.lower()]] = v
        elif _normalize_key_lookup(k) in compact_to_actual:
            normalized_explicit[compact_to_actual[_normalize_key_lookup(k)]] = v
        elif not strict_no_additional:
            normalized_explicit[k] = v
        elif is_detail_query:
            # 忽略拼错或跨工具的筛选会无意扩大数据范围，单个条件也不能静默丢失。
            raise ValueError(f"{target_name} 不支持筛选参数 {k!r}，请核对工具和字段。")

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
                if _normalize_key_lookup(syn) in compact_to_actual:
                    matched_prop = compact_to_actual[_normalize_key_lookup(syn)]
                    break
            if matched_prop is None and not is_detail_query and len(prop_names) == 1 and not normalized_explicit:
                matched_prop = prop_names[0]

        if matched_prop is not None:
            # 避免 query 覆盖已经明确指定的 customer_name -> USER_NAME
            if matched_prop not in final_args:
                final_args[matched_prop] = value
        elif not strict_no_additional:
            final_args[canonical_key] = value
        elif is_detail_query:
            raise ValueError(f"{target_name} 不支持 {canonical_key}，请核对工具或提供可用的客户名称。")

    final_args.update(normalized_explicit)
    return target_name, final_args


def _resolve_mcp_max_result_chars() -> int:
    raw = os.getenv("HAIER_MCP_MAX_RESULT_CHARS", "").strip()
    if raw:
        try:
            parsed = int(raw)
            if parsed >= 2_000:
                return parsed
        except ValueError:
            pass
    return DEFAULT_HAIER_MCP_MAX_RESULT_CHARS


def _extract_mcp_record_list(parts: list[str], call_result: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """从结构化或文本结果提取本页记录与分页字段，兼容旧接口的 total 和嵌套列表。"""
    candidates: list[Any] = []
    structured = getattr(call_result, "structuredContent", None)
    if structured is not None:
        candidates.append(structured)
    for chunk in parts:
        stripped = chunk.strip()
        if stripped.startswith(("{", "[")):
            try:
                candidates.append(json.loads(stripped))
            except Exception:
                continue

    page_keys = ("table", "totalRows", "page", "pageSize", "hasMore")
    for obj in candidates:
        if isinstance(obj, list) and obj and all(isinstance(item, Mapping) for item in obj):
            return [dict(item) for item in obj], {}
        if isinstance(obj, Mapping):
            for block in (obj, obj.get("data"), obj.get("result"), obj.get("payload")):
                if not isinstance(block, Mapping):
                    continue
                page = {key: block.get(key, obj.get(key)) for key in page_keys if key in block or key in obj}
                if "totalRows" not in page and isinstance(total := block.get("total", obj.get("total")), int):
                    page["totalRows"] = total
                for key in ("records", "rows", "list", "items", "opportunities", "data", "result", "payload"):
                    rows = block.get(key)
                    if isinstance(rows, list) and rows and all(isinstance(row, Mapping) for row in rows):
                        return [dict(row) for row in rows], page
    return [], {}


def _compact_customer_page(records: list[dict[str, Any]], page: dict[str, Any], max_chars: int) -> str:
    """统计本页客户类型与状态，按服务端原顺序保留预算内完整档案，避免混算母子公司的商机数。"""
    summary: dict[str, Any] = {"returnedRows": len(records), "omittedRows": len(records)}
    for key in ("CUS_TYPE", "IS_SIGNED", "IS_CONTACT"):
        summary[key] = dict(Counter(str(row[key]) if row.get(key) is not None else "未知" for row in records))
    result: dict[str, Any] = {**page, "pageSummary": summary, "items": []}
    # 先扣除分页和统计占用的字符，再按完整 JSON 行计费，避免截断字段或把 null 当作零。
    remaining = max_chars - len(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
    for row in records:
        size = len(json.dumps(row, ensure_ascii=False, separators=(",", ":"))) + 1
        if size > remaining:
            break
        result["items"].append(row)
        remaining -= size
    summary["omittedRows"] = len(records) - len(result["items"])
    return json.dumps(result, ensure_ascii=False, separators=(",", ":"))


def _pick_record_field(rec: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for k in keys:
        val = rec.get(k)
        if val is not None and str(val).strip() != "":
            return val
    lower_map = {str(k).lower(): v for k, v in rec.items()}
    for k in keys:
        val = lower_map.get(k.lower())
        if val is not None and str(val).strip() != "":
            return val
    return None


def _parse_opportunity_amount(raw_val: Any) -> float | None:
    if raw_val is None or isinstance(raw_val, bool):
        return None
    if isinstance(raw_val, (int, float)):
        return float(raw_val)
    text = str(raw_val).strip()
    if not text:
        return None
    m = _AMOUNT_NUMBER_RE.search(text)
    if m is None:
        return None
    try:
        return float(m.group(0).replace(",", ""))
    except ValueError:
        return None


def _compact_record_dict(rec: Mapping[str, Any]) -> dict[str, Any]:
    """剔除单条记录中的空值/空白冗余字段，提升单位 Token 有效信息密度。"""
    cleaned: dict[str, Any] = {}
    for k, v in rec.items():
        if v is None or v == "" or v == [] or v == {}:
            continue
        if isinstance(v, str):
            s = v.strip()
            if not s:
                continue
            cleaned[str(k)] = s[:360] + "..." if len(s) > 360 else s
        else:
            cleaned[str(k)] = v
    return cleaned


def compact_oversized_mcp_body(
    raw_body: str,
    *,
    parts: list[str],
    call_result: Any,
    max_chars: int,
    tool_name: str | None = None,
) -> str:
    """按客户档案或商机明细分别压缩超长结果，区分本页汇总和服务端匹配总数。"""
    if len(raw_body) <= max_chars:
        return raw_body

    records, page = _extract_mcp_record_list(parts, call_result)
    if records and (tool_name == CUSTOMER_DETAILS_TOOL or "CUS_NAME" in records[0]):
        return _compact_customer_page(records, page, max_chars)
    if len(records) >= 2:
        total_n = len(records)
        declared_total = page.get("totalRows")
        amount_sum = 0.0
        amount_count = 0
        raw_amount_unit_hint = ""
        stage_counts: Counter[str] = Counter()
        stage_amounts: defaultdict[str, float] = defaultdict(float)
        industry_counts: Counter[str] = Counter()
        industry_amounts: defaultdict[str, float] = defaultdict(float)
        credit_codes: list[str] = []
        customer_names: list[str] = []
        owner_counts: Counter[str] = Counter()

        for rec in records:
            stage = str(
                _pick_record_field(rec, ("商机阶段", "STAGE_NAME", "stage_name", "商机状态", "STATUS_NAME"))
                or "未标注阶段"
            ).strip()
            eco = str(_pick_record_field(rec, ("产业生态（领域）", "产业生态", "ST_PT_NAME", "st_pt_name")) or "").strip()
            ind = str(_pick_record_field(rec, ("产业名称", "PT_NAME", "pt_name")) or "").strip()
            ind_label = f"{eco}/{ind}".strip("/") or "未标注产业"

            raw_amt = _pick_record_field(rec, ("商机金额", "OPPORTUNITY_AMOUNT", "AMOUNT", "amount"))
            if not raw_amount_unit_hint and isinstance(raw_amt, str):
                for unit_kw in ("万元", "亿元", "元"):
                    if unit_kw in raw_amt:
                        raw_amount_unit_hint = unit_kw
                        break
            amt = _parse_opportunity_amount(raw_amt)

            stage_counts[stage] += 1
            industry_counts[ind_label] += 1
            if amt is not None:
                amount_sum += amt
                amount_count += 1
                stage_amounts[stage] += amt
                industry_amounts[ind_label] += amt

            cc = str(_pick_record_field(rec, ("统一社会信用代码", "CREDIT_CODE", "UNIFIED_SOCIAL_CREDIT_CODE", "credit_code")) or "").strip()
            if cc and cc not in credit_codes:
                credit_codes.append(cc)

            cname = str(_pick_record_field(rec, ("用户名", "客户名称", "USER_NAME", "GROUP_NAME", "customer_name")) or "").strip()
            if cname and cname not in customer_names:
                customer_names.append(cname)

            owner_name = str(_pick_record_field(rec, ("商机负责人姓名", "OWNER_NAME", "MANAGER_NAME", "owner_name")) or "").strip()
            owner_code = str(_pick_record_field(rec, ("商机负责人工号", "OWNER_CODE", "MANAGER_CODE", "owner_id")) or "").strip()
            owner_tag = f"{owner_name}({owner_code})" if (owner_name and owner_code) else (owner_name or owner_code)
            if owner_tag:
                owner_counts[owner_tag] += 1

        unit_suffix = raw_amount_unit_hint or "（按台账原登记数值口径）"
        total_banner = f"本次返回 {total_n} 条（远端匹配总数 {declared_total} 条）" if isinstance(declared_total, int) and declared_total > total_n else f"共 {total_n} 条"
        amt_line = (
            f"{amount_sum:,.2f}{unit_suffix}（含有效金额记录 {amount_count}/{total_n} 条）"
            if amount_count > 0
            else "台账未返回数值型金额字段"
        )
        stage_parts = [
            f"{st}: {cnt}条" + (f"（合计 {stage_amounts[st]:,.2f}）" if stage_amounts[st] > 0 else "")
            for st, cnt in stage_counts.most_common(12)
        ]
        ind_parts = [
            f"{ind_k}: {cnt}条" + (f"（合计 {industry_amounts[ind_k]:,.2f}）" if industry_amounts[ind_k] > 0 else "")
            for ind_k, cnt in industry_counts.most_common(15)
        ]
        owner_parts = [f"{ow}({cnt}条)" for ow, cnt in owner_counts.most_common(10)]

        summary_lines = [
            f"【全量台账无损聚合统计（已对本次返回的全部 {total_n} 条商机记录 100% 精确汇总，可直接用于「历史合作概况」统计）】",
            f"- 商机记录规模：{total_banner}",
            f"- 登记商机金额汇总：{amt_line}",
            f"- 客户主体识别：{', '.join(customer_names[:8]) or '见明细'}"
            + (f" | 统一社会信用代码：{', '.join(credit_codes[:5])}" if credit_codes else ""),
            f"- 商机阶段分布：{'；'.join(stage_parts)}",
            f"- 涉及产业分布：{'；'.join(ind_parts)}",
        ]
        if owner_parts:
            summary_lines.append(f"- 主要跟进负责人分布：{'、'.join(owner_parts)}")
        if "page" in page:
            summary_lines[0] = f"【本页商机统计，覆盖 {total_n} 条记录】"
            summary_lines.insert(1, f"- 分页信息：{json.dumps(page, ensure_ascii=False)}")
        summary_block = "\n".join(summary_lines)

        def _record_priority(rec: Mapping[str, Any]) -> tuple[int, float]:
            st_lower = str(
                _pick_record_field(rec, ("商机阶段", "STAGE_NAME", "stage_name", "商机状态", "STATUS_NAME")) or ""
            ).lower()
            is_active = 1 if not any(kw in st_lower for kw in _INACTIVE_STAGE_KEYWORDS) else 0
            amt_val = _parse_opportunity_amount(
                _pick_record_field(rec, ("商机金额", "OPPORTUNITY_AMOUNT", "AMOUNT", "amount"))
            )
            return (is_active, amt_val if amt_val is not None else -1.0)

        prioritized = sorted(records, key=_record_priority, reverse=True)
        detail_header_tpl = (
            "\n\n【重点与在途代表性商机明细（按在途优先及金额降序保留前 {kept}/{total} 条紧凑明细；"
            "其余记录已纳入上方全量无损聚合统计，如需特定产业/阶段明细可通过 arguments 传入 ST_PT_NAME 或 STAGE_NAME 精准筛选）】\n"
        )
        budget_for_details = max(1_200, max_chars - len(summary_block) - 260)
        kept_lines: list[str] = []
        used_chars = 0
        for idx, rec in enumerate(prioritized, start=1):
            compact_rec = _compact_record_dict(rec)
            rec_line = f"{idx}. {json.dumps(compact_rec, ensure_ascii=False)}"
            if kept_lines and (used_chars + len(rec_line) + 1 > budget_for_details):
                break
            if not kept_lines and len(rec_line) > budget_for_details:
                rec_line = rec_line[: max(200, budget_for_details - 20)] + "...}"
            kept_lines.append(rec_line)
            used_chars += len(rec_line) + 1

        detail_header = detail_header_tpl.format(kept=len(kept_lines), total=total_n)
        return f"{summary_block}{detail_header}" + "\n".join(kept_lines)

    # 非结构化超大文本回退：按换行边界保留首部 75% + 尾部 25%
    usable = max(800, max_chars - 120)
    head_len = int(usable * 0.75)
    tail_len = max(200, usable - head_len)
    nl_head = raw_body.rfind("\n", head_len // 2, head_len)
    if nl_head > 0:
        head_len = nl_head + 1
    tail_pos = max(head_len, len(raw_body) - tail_len)
    nl_tail = raw_body.find("\n", tail_pos, min(len(raw_body), tail_pos + 300))
    if nl_tail > 0:
        tail_pos = nl_tail + 1
    omitted = max(0, tail_pos - head_len)
    return (
        f"{raw_body[:head_len].rstrip()}\n"
        f"[...政企CRM-MCP单次返回超长，已自动折叠中间 {omitted} 字符以保障模型上下文窗口安全...]\n"
        f"{raw_body[tail_pos:].lstrip()}"
    )


def _format_mcp_call_result(call_result: Any, *, tool_name: str) -> str:
    """格式化 ``mcp.types.CallToolResult`` 并附带快照日期，供报告模块级「口径说明」引用。"""
    snapshot_date = datetime.now(UTC).astimezone().strftime("%Y-%m-%d")
    parts = _extract_result_text_parts(call_result)

    body = "\n\n".join(parts) if parts else "(政企CRM-MCP 返回空结果)"
    max_chars = _resolve_mcp_max_result_chars()
    if getattr(call_result, "isError", False):
        safe_err = redact_sensitive_text(body)
        if len(safe_err) > max_chars:
            safe_err = safe_err[: max_chars - 80] + "\n...[错误信息过长已截断]"
        return f"⚠️ 政企CRM-MCP 工具 `{tool_name}` 返回错误（严禁编造缺失数据）：\n{safe_err}"

    compacted_body = compact_oversized_mcp_body(
        body,
        parts=parts,
        call_result=call_result,
        max_chars=max_chars,
        tool_name=tool_name,
    )
    return (
        f"【政企CRM-MCP 内部台账数据快照 | 日期：{snapshot_date} | 调用工具：{tool_name}】\n"
        f"{redact_sensitive_text(compacted_body)}"
    )


def _count_mcp_result_records(parts: list[str], call_result: Any) -> int:
    """统计本次实际返回的档案或商机条数，分页时只计当前页。"""
    candidates: list[Any] = []
    structured = getattr(call_result, "structuredContent", None)
    if structured is not None:
        candidates.append(structured)
    for chunk in parts:
        stripped = chunk.strip()
        if stripped.startswith(("{", "[")):
            try:
                candidates.append(json.loads(stripped))
            except Exception:
                continue

    for obj in candidates:
        if isinstance(obj, list):
            return len(obj)
        if isinstance(obj, Mapping):
            for list_key in ("records", "rows", "list", "items", "opportunities"):
                val = obj.get(list_key)
                if isinstance(val, list):
                    return len(val)
            for container_key in ("data", "result", "payload"):
                sub = obj.get(container_key)
                if isinstance(sub, list):
                    return len(sub)
                if isinstance(sub, Mapping):
                    for list_key in ("records", "rows", "list", "items", "opportunities"):
                        sub_list = sub.get(list_key)
                        if isinstance(sub_list, list):
                            return len(sub_list)
                    if isinstance(sub.get("total"), int):
                        return max(0, int(sub["total"]))
            if any(k in obj for k in ("商机ID", "OPPORTUNITY_ID", "opportunity_id", "商机名称")):
                return 1
            if isinstance(obj.get("total"), int):
                return max(0, int(obj["total"]))

    combined = "\n".join(parts).strip()
    if not combined or combined in {"[]", "{}"}:
        return 0
    opp_id_hits = combined.count("商机ID")
    if opp_id_hits > 0:
        return opp_id_hits
    return 1


async def list_haier_crm_mcp_tools(
    *,
    runtime: Any | None = None,
    mcp_url: str | None = None,
    raise_on_auth_error: bool = False,
) -> list[dict[str, Any]] | str:
    """以当前发言人内存凭证连接海尔政企 CRM Streamable-HTTP MCP 并列出远端可用工具。"""
    tid = resolve_active_haier_thread_id(runtime=runtime)
    try:
        open_id, secret, message_id = _resolve_sender_secret(runtime)
    except HaierMCPAuthError as err:
        emit_live_log(
            "mcp",
            f"鉴权拦截 tools/list -> HTTP {err.status_code} 未找到当前发言人有效内存凭证",
            thread_id=tid,
        )
        if raise_on_auth_error:
            raise
        return err.message

    url = (mcp_url or get_haier_crm_mcp_url()).strip()
    auth = _PerCallBearerAuth(open_id, secret, message_id)
    timeout = httpx.Timeout(30.0, read=120.0)
    t0 = time.perf_counter()
    emit_live_log("mcp", f"连接 POST {url} (initialize + tools/list)", thread_id=tid)

    try:
        async with _borrow_mcp_http_client(auth, timeout) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read_stream, write_stream, _):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    listed = await session.list_tools()
                    _store_cached_remote_tool_specs(url, list(listed.tools))
                    elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
                    tool_names = [str(t.name) for t in listed.tools]
                    emit_live_log(
                        "mcp",
                        f"响应 tools/list -> 状态=ok 远端工具={tool_names} ({elapsed_ms}ms)",
                        thread_id=tid,
                    )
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
        elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
        status_code = _extract_http_status_code(exc, auth)
        if status_code == 401:
            get_token_vault().invalidate(open_id, secret, message_id)
            emit_live_log("mcp", f"传输异常 POST {url} tools/list -> HTTP 401 已吊销失效凭证 ({elapsed_ms}ms)", thread_id=tid)
            err = HaierMCPAuthError(401, _unauthorized_401_message(open_id), open_id=open_id)
            if raise_on_auth_error:
                raise err from None
            return err.message
        if status_code == 403:
            emit_live_log("mcp", f"传输异常 POST {url} tools/list -> HTTP 403 权限不足 ({elapsed_ms}ms)", thread_id=tid)
            err = HaierMCPAuthError(403, _forbidden_403_message(open_id), open_id=open_id)
            if raise_on_auth_error:
                raise err from None
            return err.message
        emit_live_log(
            "mcp",
            f"传输异常 POST {url} tools/list -> {type(exc).__name__}: {sanitize_live_log_message(exc, max_chars=120)} ({elapsed_ms}ms)",
            thread_id=tid,
        )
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
    tid = resolve_active_haier_thread_id(runtime=runtime)
    base_crm_meta: dict[str, Any] = {
        k: v
        for k, v in {
            "opportunity_id": opportunity_id,
            "tool_name": tool_name,
            "customer_name": customer_name,
            "credit_code": credit_code,
            "query": query,
            "arguments": dict(arguments) if isinstance(arguments, Mapping) else None,
        }.items()
        if v is not None and v != "" and v != {}
    }
    try:
        open_id, secret, message_id = _resolve_sender_secret(runtime)
    except HaierMCPAuthError as err:
        emit_live_log(
            "mcp",
            f"鉴权拦截 -> HTTP {err.status_code} 未找到当前发言人有效内存凭证",
            thread_id=tid,
            meta={**base_crm_meta, "status_code": err.status_code, "is_error": True},
        )
        if raise_on_auth_error:
            raise
        return err.message

    url = (mcp_url or get_haier_crm_mcp_url()).strip()
    auth = _PerCallBearerAuth(open_id, secret, message_id)
    timeout = httpx.Timeout(30.0, read=120.0)
    t0 = time.perf_counter()
    emit_live_log("mcp", f"连接 POST {url} (initialize + tools/list)", thread_id=tid, meta=base_crm_meta)

    try:
        async with _borrow_mcp_http_client(auth, timeout) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read_stream, write_stream, _):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    cached_tools = _get_cached_remote_tool_specs(url)
                    # 优先使用已有 Schema。旧缓存无法映射新增工具或参数时，只重新发现一次。
                    while True:
                        if cached_tools is None:
                            listed = await session.list_tools()
                            remote_tools = _store_cached_remote_tool_specs(url, list(listed.tools))
                        else:
                            _hydrate_session_output_schemas(session, cached_tools)
                            remote_tools = cached_tools
                        try:
                            selected_name, call_args = _select_tool_and_map_args(
                                remote_tools,
                                requested_tool_name=tool_name,
                                opportunity_id=opportunity_id,
                                customer_name=customer_name,
                                credit_code=credit_code,
                                query=query,
                                extra_arguments=arguments,
                            )
                            break
                        except ValueError as exc:
                            if cached_tools is not None:
                                cached_tools = None
                                continue
                            # 在 SDK 任务组退出前处理映射错误，避免 ExceptionGroup 掩盖具体字段名。
                            reason = sanitize_live_log_message(str(exc), max_chars=140)
                            emit_live_log("mcp", f"参数映射错误 -> {reason}", thread_id=tid, meta={**base_crm_meta, "is_error": True})
                            return f"⚠️ 政企CRM-MCP 调用参数错误：{reason}"
                    handshake_ms = int(round((time.perf_counter() - t0) * 1000))
                    discovered_names = [str(getattr(t, "name", "")) for t in remote_tools]
                    args_json = format_compact_tool_args(call_args, max_chars=200)
                    call_meta = {**base_crm_meta, "tool_name": selected_name, "arguments": call_args}
                    emit_live_log(
                        "mcp",
                        f"发现远端工具={discovered_names} ({handshake_ms}ms) -> 调用远端 {selected_name}({args_json})",
                        thread_id=tid,
                        meta=call_meta,
                    )
                    t_call = time.perf_counter()
                    result = await session.call_tool(selected_name, call_args)
                    call_ms = int(round((time.perf_counter() - t_call) * 1000))
                    parts = _extract_result_text_parts(result)
                    raw_byte_count = len("\n".join(parts).encode("utf-8"))

                    tool_err_status = _classify_mcp_tool_error_status(result)
                    if tool_err_status == 401:
                        get_token_vault().invalidate(open_id, secret, message_id)
                        emit_live_log(
                            "mcp",
                            f"响应 {selected_name} -> 状态=error(UNAUTHORIZED/401) 字节={raw_byte_count}B 已吊销失效凭证 ({call_ms}ms)",
                            thread_id=tid,
                        )
                        err = HaierMCPAuthError(401, _unauthorized_401_message(open_id), open_id=open_id)
                        if raise_on_auth_error:
                            raise err
                        return err.message
                    if tool_err_status == 403:
                        emit_live_log(
                            "mcp",
                            f"响应 {selected_name} -> 状态=error(FORBIDDEN/403) 字节={raw_byte_count}B ({call_ms}ms)",
                            thread_id=tid,
                        )
                        err = HaierMCPAuthError(403, _forbidden_403_message(open_id), open_id=open_id)
                        if raise_on_auth_error:
                            raise err
                        return err.message

                    if getattr(result, "isError", False):
                        err_snippet = sanitize_live_log_message(" ".join(parts), max_chars=96)
                        emit_live_log(
                            "mcp",
                            f"响应 {selected_name} -> 状态=error 字节={raw_byte_count}B ({call_ms}ms) {err_snippet}",
                            thread_id=tid,
                            meta={**call_meta, "is_error": True},
                        )
                    else:
                        rec_count = _count_mcp_result_records(parts, result)
                        emit_live_log(
                            "mcp",
                            f"响应 {selected_name} -> 状态=ok 字节={raw_byte_count}B 记录={rec_count}条 ({call_ms}ms)",
                            thread_id=tid,
                            meta={**call_meta, "record_count": rec_count, "is_error": False},
                        )
                    return _format_mcp_call_result(result, tool_name=selected_name)
    except HaierMCPAuthError as auth_err:
        if raise_on_auth_error:
            raise
        return auth_err.message
    except BaseException as exc:
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
        status_code = _extract_http_status_code(exc, auth)
        if status_code == 401:
            get_token_vault().invalidate(open_id, secret, message_id)
            emit_live_log(
                "mcp",
                f"传输异常 POST {url} -> HTTP 401 Unauthorized 已吊销失效凭证 ({elapsed_ms}ms)",
                thread_id=tid,
            )
            err = HaierMCPAuthError(401, _unauthorized_401_message(open_id), open_id=open_id)
            if raise_on_auth_error:
                raise err from None
            return err.message
        if status_code == 403:
            emit_live_log(
                "mcp",
                f"传输异常 POST {url} -> HTTP 403 Forbidden ({elapsed_ms}ms)",
                thread_id=tid,
            )
            err = HaierMCPAuthError(403, _forbidden_403_message(open_id), open_id=open_id)
            if raise_on_auth_error:
                raise err from None
            return err.message
        emit_live_log(
            "mcp",
            f"传输异常 POST {url} -> {type(exc).__name__}: {sanitize_live_log_message(exc, max_chars=120)} ({elapsed_ms}ms)",
            thread_id=tid,
        )
        logger.warning("海尔政企 CRM MCP 工具调用失败 open_id=%s (%s)", open_id, type(exc).__name__)
        if raise_on_auth_error:
            raise
        return f"⚠️ 调用政企CRM-MCP失败（{type(exc).__name__}）。根据合规红线严禁编造内部商机数据，请提示人工/线下核实。"


class OpportunityMcpQueryInput(BaseModel):
    """``opportunity_mcp_query`` 工具入参定义（大模型对个人 Bearer Token 完全无感知）。"""

    customer_name: str | None = Field(
        default=None,
        description="客户全称，按工具映射为客户档案 CUS_NAME 或商机 USER_NAME，均为模糊匹配",
    )
    opportunity_id: str | None = Field(
        default=None,
        description="仅当远端工具明确声明支持商机 ID 时使用，当前两种明细查询均不支持",
    )
    credit_code: str | None = Field(
        default=None,
        description="按统一社会信用代码查客户档案，映射至 CUS_UNIFORM_CREDIT，命中后核对完整代码",
    )
    query: str | None = Field(
        default=None,
        description="通用客户或商机检索关键词（可选）",
    )
    tool_name: str | None = Field(
        default=None,
        description="按维度指定远端工具 query_strategic_customer_details（客户）或 query_opportunity_details（商机）",
    )
    arguments: dict[str, Any] | None = Field(
        default=None,
        description=(
            "按所选工具传筛选字典。客户支持 CUS_NAME、CUS_NAME_SHORT、CUS_UNIFORM_CREDIT、CUS_INDUSTRY_CODE、"
            "CUS_INDUSTRY_NAME、CUS_OWNER_CODE、CUS_OWNER_NAME、CUS_TYPE、IS_SIGNED、IS_CONTACT、"
            "LATEST_SIGNING_DATEStart、LATEST_SIGNING_DATEEnd、OPP_COUNTMin、OPP_COUNTMax、FOLLOW_OPP_CODEMin、"
            "FOLLOW_OPP_CODEMax。商机支持 USER_NAME、GROUP_NAME、ST_PT_NAME、PT_NAME、REGION_NAME、STAGE_NAME、"
            "STATUS_NAME、OPPORTUNITY_AMOUNT、CREATED_DATE、publishDateStart、publishDateEnd。"
            "Start/End 日期 yyyy-MM-dd 和 Min/Max 数值均含边界。其他条件含裸 OPP_COUNT、FOLLOW_OPP_CODE 均按字符串模糊匹配。"
            "共用 page（从 1 开始）和 pageSize（1～10000，默认 1000）。"
        ),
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
        "只读查询海尔政企 CRM。用 tool_name 指定 query_strategic_customer_details 查战略客户档案、母子公司类型、"
        "签约、合作、商机总数和跟进中数量，或 query_opportunity_details 查商机明细及阶段、金额、产业、发布日期统计。"
        "筛选条件放入 arguments，不混用两种工具的字段。"
        "当前发言用户的海尔单点登录 Bearer Token 由底层传输层从内存中自动注入，严禁在参数中传递任何 token。"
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
        try:
            open_id, secret, message_id = _resolve_sender_secret(runtime)
        except HaierMCPAuthError as err:
            raise ToolException(err.message) from None

        bearer_value = secret.as_bearer_header()
        reason = illegal_header_value_reason(bearer_value)
        if reason is not None:
            get_token_vault().invalidate(open_id, secret, message_id)
            raise ToolException("海尔单点登录凭证包含非法 HTTP 头字符，已自动清除，请点击「🔐 点击进行海尔认证」或发送 `/auth` 重新授权。")

        updated_headers = apply_header_overrides(
            getattr(request, "headers", None),
            {"Authorization": bearer_value},
        )
        try:
            result = await handler(request.override(headers=updated_headers))
            tool_err_status = _classify_mcp_tool_error_status(result)
            if tool_err_status == 401:
                get_token_vault().invalidate(open_id, secret, message_id)
                raise ToolException(_unauthorized_401_message(open_id))
            if tool_err_status == 403:
                raise ToolException(_forbidden_403_message(open_id))
            return result
        except ToolException:
            raise
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            status_code = _extract_http_status_code(exc, None)
            if status_code == 401:
                get_token_vault().invalidate(open_id, secret, message_id)
                raise ToolException(_unauthorized_401_message(open_id)) from None
            if status_code == 403:
                raise ToolException(_forbidden_403_message(open_id)) from None
            raise

    return haier_crm_auth_interceptor
