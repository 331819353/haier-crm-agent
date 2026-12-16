"""海尔政企 CRM 临时签名票据（Signed Ticket）与私有认证 FastAPI 路由模块。

飞书卡片通过一次性签名票据跳转海尔 IAMA，网关仅接受授权码回调。

路由支持从浏览器实际请求的 ``X-Forwarded-Proto`` + ``X-Forwarded-Host`` / ``Host`` 请求头动态推导
网关访问源地址，并将 ``redirect_uri`` 绑定固定在当前内存认证票据上，确保授权请求与回调换票阶段的
``redirect_uri`` 100% 一致，随后将换取到的个人 Bearer Token 直接写入 :class:`InMemoryTokenVault`，
全程零磁盘、零 Cookie、零日志落盘。
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import inspect
import json
import logging
import os
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlencode, urlsplit

from fastapi import APIRouter, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from app.haier_crm.vault import get_token_vault

logger = logging.getLogger(__name__)

DEFAULT_AUTH_TICKET_TTL_SECONDS = 300
_EPHEMERAL_TICKET_KEY = secrets.token_bytes(32)

_NO_STORE_HEADERS: dict[str, str] = {
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "Expires": "0",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}


def _non_placeholder_env(name: str) -> str:
    val = os.getenv(name, "").strip()
    if val.startswith("<") and val.endswith(">"):
        return ""
    return val


def _get_ticket_signing_secret() -> bytes:
    """获取内存签名密钥（优先使用显式签名密钥，否则使用当前进程随机内存密钥）。"""
    configured = (
        _non_placeholder_env("HAIER_SSO_STATE_SECRET")
        or _non_placeholder_env("HAIER_AUTH_TICKET_SECRET")
    )
    if configured:
        return configured.encode("utf-8")
    return _EPHEMERAL_TICKET_KEY


@dataclass(frozen=True, slots=True)
class AuthTicketClaims:
    """短期内存签名认证票据载荷（严格绑定单个飞书用户 ``open_id`` 及实际回调 ``redirect_uri``）。"""

    open_id: str
    pending_request_id: str
    nonce: str
    expires_at: float
    pinned_redirect_uri: str = ""
    # 仅随本进程的票据保存，不进入签名载荷、URL 或日志。即使没有挂起问题也能更新发起登录的那张卡。
    on_authenticated: Callable[[], None] | None = field(default=None, repr=False, compare=False)


class HaierAuthTicketStore:
    """纯内存短期单次认证票据管理器（防篡改、防重放、防跨用户冒用，并支持回调地址绑定）。"""

    def __init__(
        self,
        *,
        ttl_seconds: int = DEFAULT_AUTH_TICKET_TTL_SECONDS,
        max_entries: int = 2048,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds 必须为正整数")
        if max_entries < 1:
            raise ValueError("max_entries 必须大于等于 1")
        self._ttl_seconds = float(ttl_seconds)
        self._max_entries = max_entries
        self._clock = clock
        self._lock = threading.RLock()
        self._tickets: dict[str, AuthTicketClaims] = {}

    def issue_ticket(
        self,
        open_id: str,
        pending_request_id: str | None = None,
        *,
        ttl_seconds: int | float | None = None,
        pinned_redirect_uri: str = "",
        on_authenticated: Callable[[], None] | None = None,
    ) -> str:
        """签发有效期默认 5 分钟的单人票据，仅在服务端绑定换票成功后的通知。"""
        if not isinstance(open_id, str) or not open_id.strip():
            raise ValueError("open_id 不能为空")
        normalized_open_id = open_id.strip()
        normalized_req_id = pending_request_id.strip() if isinstance(pending_request_id, str) else ""
        effective_ttl = float(self._ttl_seconds if ttl_seconds is None else ttl_seconds)
        if effective_ttl <= 0:
            raise ValueError("ttl_seconds 必须大于 0")

        now = float(self._clock())
        expires_at = now + effective_ttl
        nonce = secrets.token_urlsafe(18)
        claims = AuthTicketClaims(
            open_id=normalized_open_id,
            pending_request_id=normalized_req_id,
            nonce=nonce,
            expires_at=expires_at,
            pinned_redirect_uri=pinned_redirect_uri.strip() if isinstance(pinned_redirect_uri, str) else "",
            on_authenticated=on_authenticated,
        )

        with self._lock:
            self._purge_expired_locked(now)
            while len(self._tickets) >= self._max_entries:
                oldest_nonce = next(iter(self._tickets))
                del self._tickets[oldest_nonce]
            self._tickets[nonce] = claims

        payload_bytes = json.dumps(
            {
                "oid": claims.open_id,
                "req": claims.pending_request_id,
                "jti": claims.nonce,
                "exp": round(claims.expires_at, 3),
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        encoded_payload = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")
        signature = hmac.new(
            _get_ticket_signing_secret(),
            encoded_payload.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        return f"{encoded_payload}.{signature}"

    def pin_redirect_uri(self, ticket: str, redirect_uri: str) -> bool:
        """在 ``GET /api/haier-auth/login`` 阶段将实际请求源派生的 ``redirect_uri`` 固定在内存票据上。"""
        if not isinstance(redirect_uri, str) or not redirect_uri.strip():
            return False
        claims = self.verify_ticket(ticket, consume=False)
        if claims is None:
            return False
        with self._lock:
            current = self._tickets.get(claims.nonce)
            if current is None:
                return False
            self._tickets[claims.nonce] = replace(current, pinned_redirect_uri=redirect_uri.strip())
            return True

    def verify_ticket(self, ticket: str, *, consume: bool = False) -> AuthTicketClaims | None:
        """校验签名票据有效性；当 ``consume=True`` 时原子销毁票据防止二次重放。"""
        if not isinstance(ticket, str) or "." not in ticket:
            return None
        parts = ticket.strip().split(".")
        if len(parts) != 2 or not all(parts):
            return None
        encoded_payload, provided_sig = parts
        expected_sig = hmac.new(
            _get_ticket_signing_secret(),
            encoded_payload.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(provided_sig, expected_sig):
            return None

        padding = "=" * (-len(encoded_payload) % 4)
        try:
            raw_bytes = base64.urlsafe_b64decode((encoded_payload + padding).encode("ascii"))
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except Exception:
            return None

        if not isinstance(parsed, dict):
            return None
        nonce = parsed.get("jti")
        open_id = parsed.get("oid")
        if not isinstance(nonce, str) or not nonce or not isinstance(open_id, str) or not open_id:
            return None

        now = float(self._clock())
        with self._lock:
            self._purge_expired_locked(now)
            stored = self._tickets.get(nonce)
            if stored is None:
                return None
            if stored.open_id != open_id or now >= stored.expires_at:
                self._tickets.pop(nonce, None)
                return None
            if consume:
                self._tickets.pop(nonce, None)
            return stored

    def _purge_expired_locked(self, now: float) -> int:
        expired = [k for k, v in self._tickets.items() if now >= v.expires_at]
        for k in expired:
            self._tickets.pop(k, None)
        return len(expired)

    def clear(self) -> None:
        """清空所有内存态待认证票据。"""
        with self._lock:
            self._tickets.clear()


_TICKET_STORE_LOCK = threading.Lock()
_TICKET_STORE: HaierAuthTicketStore | None = None
_RESUME_HANDLER: Callable[[str, str], Any] | None = None


def get_auth_ticket_store() -> HaierAuthTicketStore:
    """获取进程级单例内存认证票据管理器。"""
    global _TICKET_STORE
    if _TICKET_STORE is None:
        with _TICKET_STORE_LOCK:
            if _TICKET_STORE is None:
                _TICKET_STORE = HaierAuthTicketStore()
    return _TICKET_STORE


def issue_haier_auth_ticket(
    open_id: str,
    pending_request_id: str | None = None,
    *,
    ttl_seconds: int | float | None = None,
    pinned_redirect_uri: str = "",
    on_authenticated: Callable[[], None] | None = None,
) -> str:
    """签发绑定 ``open_id`` 的短期内存签名认证票据。"""
    return get_auth_ticket_store().issue_ticket(
        open_id,
        pending_request_id,
        ttl_seconds=ttl_seconds,
        pinned_redirect_uri=pinned_redirect_uri,
        on_authenticated=on_authenticated,
    )


def verify_haier_auth_ticket(ticket: str, *, consume: bool = False) -> AuthTicketClaims | None:
    """校验（并可选单次销毁）短期内存签名认证票据。"""
    return get_auth_ticket_store().verify_ticket(ticket, consume=consume)


def register_haier_auth_resume_handler(handler: Callable[[str, str], Any] | None) -> None:
    """注册网页/SSO 回调认证成功后的挂起商机查询自动续跑钩子 ``handler(open_id, pending_request_id)``。"""
    global _RESUME_HANDLER
    _RESUME_HANDLER = handler


def is_haier_auth_route_enabled() -> bool:
    """判断是否应在网关上挂载 ``/api/haier-auth/*`` 路由。"""
    from app.haier_crm.provider import get_token_provider

    return get_token_provider().is_configured


def build_haier_auth_login_url(
    open_id: str,
    pending_request_id: str | None = None,
    *,
    public_base_url: str | None = None,
    on_authenticated: Callable[[], None] | None = None,
) -> str | None:
    """构建飞书「🔐 点击进行海尔认证」专属单人认证页面链接（自动将环境变量中的回环地址升级为部署服务 IP）。"""
    if not isinstance(open_id, str) or not open_id.strip():
        return None
    from app.haier_crm.provider import resolve_public_base_url

    base_url = resolve_public_base_url(public_base_url, default_auto=False)
    if not base_url:
        return None
    ticket = issue_haier_auth_ticket(open_id.strip(), pending_request_id, on_authenticated=on_authenticated)
    query = urlencode({"ticket": ticket})
    return f"{base_url.rstrip('/')}/api/haier-auth/login?{query}"


def _first_forwarded_token(header_val: str | None) -> str:
    if not isinstance(header_val, str) or not header_val.strip():
        return ""
    return header_val.split(",", 1)[0].strip()


def derive_request_public_base_url(request: Request) -> str | None:
    """从浏览器实际访问请求的 ``X-Forwarded-Proto`` + ``X-Forwarded-Host`` / ``Host`` 推导网关源地址。

    自动忽略 Starlette ``TestClient`` 的虚拟主机 ``testserver`` 以及回环地址 ``127.0.0.1`` / ``localhost``
    （除非显式开启 ``HAIER_ALLOW_LOOPBACK_PUBLIC_URL=1``），防止反向代理或测试环境中误回退为不可达地址。
    """
    from app.haier_crm.provider import _allow_loopback_public_url, is_loopback_or_wildcard_host

    raw_proto = _first_forwarded_token(request.headers.get("x-forwarded-proto")) or request.url.scheme or "http"
    scheme = raw_proto.lower()
    if scheme not in {"http", "https"}:
        scheme = "http"

    raw_host = (
        _first_forwarded_token(request.headers.get("x-forwarded-host"))
        or _first_forwarded_token(request.headers.get("host"))
        or request.url.netloc
    )
    if not raw_host or any(ch.isspace() or ch in "/\\?#@'\"" for ch in raw_host):
        return None

    try:
        parsed = urlsplit(f"{scheme}://{raw_host}")
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return None

    if not hostname or hostname.lower() == "testserver":
        return None
    if is_loopback_or_wildcard_host(hostname) and not _allow_loopback_public_url():
        return None

    formatted_host = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{formatted_host}"
    return f"{scheme}://{formatted_host}:{port}"


def _wants_json(request: Request) -> bool:
    accept = (request.headers.get("accept") or "").lower()
    content_type = (request.headers.get("content-type") or "").lower()
    return "application/json" in accept or "application/json" in content_type


def _has_explicit_fixed_public_base() -> bool:
    """判断是否配置了「显式具体」的公共基地址（非空、非 ``auto``、非回环/通配主机）。

    用于决定认证链路中 ``redirect_uri`` 是否应固定采用配置值为权威值（不再信任请求头推导）。
    """
    from app.haier_crm.provider import _allow_loopback_public_url, _clean_non_placeholder, is_loopback_or_wildcard_host

    for env_name in ("HAIER_AUTH_PUBLIC_BASE_URL", "HAIER_IAM_REDIRECT_URI"):
        raw = _clean_non_placeholder(os.getenv(env_name))
        if not raw or raw.lower() == "auto":
            continue
        if raw.startswith(("http://", "https://")):
            host = urlsplit(raw).hostname or ""
            if host and is_loopback_or_wildcard_host(host) and not _allow_loopback_public_url():
                continue
        return True
    return False


def _render_html_page(*, title: str, heading: str, body_html: str, status_code: int = 200) -> HTMLResponse:
    """渲染零缓存、自适应飞书移动端/桌面端 Webview 的简体中文安全认证页面。"""
    safe_title = html.escape(title)
    safe_heading = html.escape(heading)
    doc = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1" />
  <meta name="referrer" content="no-referrer" />
  <title>{safe_title}</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif;
      background: #f4f6f9;
      color: #1f2329;
      margin: 0;
      padding: 24px 16px;
    }}
    .card {{
      max-width: 480px;
      margin: 24px auto;
      background: #ffffff;
      border-radius: 12px;
      box-shadow: 0 6px 20px rgba(31, 35, 41, 0.08);
      padding: 24px;
    }}
    h1 {{
      font-size: 18px;
      margin: 0 0 12px 0;
      color: #1456f0;
    }}
    p, li {{
      font-size: 14px;
      line-height: 1.6;
      color: #4e5969;
    }}
    .badge {{
      display: inline-block;
      background: #e8f3ff;
      color: #1456f0;
      font-size: 12px;
      padding: 3px 8px;
      border-radius: 4px;
      margin-bottom: 12px;
    }}
    .error {{ color: #d52b1e; }}
    .ok {{ color: #009a29; }}
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">仅本人可见 · 内存零落盘保护</div>
    <h1>{safe_heading}</h1>
    {body_html}
  </div>
</body>
</html>"""
    return HTMLResponse(content=doc, status_code=status_code, headers=dict(_NO_STORE_HEADERS))


def _format_ttl_duration_zh(ttl_seconds: int) -> str:
    """将凭证剩余存活秒数格式化为可读的中文时长（>= 60 分钟时同时展示小时与分钟）。"""
    if ttl_seconds < 60:
        return f"{ttl_seconds} 秒"
    ttl_minutes = int(ttl_seconds) // 60
    if ttl_minutes >= 60:
        hours = round(ttl_minutes / 60.0, 1)
        hours_str = f"{int(hours)}" if hours == int(hours) else f"{hours:.1f}"
        return f"{hours_str} 小时（{ttl_minutes} 分钟）"
    return f"{ttl_minutes} 分钟"


async def _notify_resume_handler(open_id: str, pending_request_id: str) -> bool:
    handler = _RESUME_HANDLER
    if handler is None or not pending_request_id:
        return False
    try:
        outcome = handler(open_id, pending_request_id)
        if inspect.isawaitable(outcome):
            outcome = await outcome
        return bool(outcome) if outcome is not None else True
    except Exception as exc:
        logger.warning("海尔认证成功后触发挂起查询续跑回调失败 open_id=%s (%s)", open_id, type(exc).__name__)
        return False


router = APIRouter(prefix="/api/haier-auth", tags=["haier-auth"])


@router.get("/login")
async def haier_auth_login(
    request: Request,
    ticket: str = "",
) -> Response:
    """飞书「🔐 点击进行海尔认证」专属入口：绑定请求源 ``redirect_uri`` 并跳转海尔 IAMA 单点登录。"""
    claims = verify_haier_auth_ticket(ticket, consume=False)
    if claims is None:
        msg = "认证链接无效、已过期（有效期 5 分钟）或已被使用，请返回飞书发送 /auth 获取新的海尔认证链接。"
        if _wants_json(request):
            return JSONResponse({"ok": False, "error": msg}, status_code=400, headers=dict(_NO_STORE_HEADERS))
        return _render_html_page(
            title="海尔政企 CRM 安全认证 — 链接已失效",
            heading="⚠️ 认证链接已失效或过期",
            body_html=f'<p class="error">{html.escape(msg)}</p>',
            status_code=400,
        )

    from app.haier_crm.provider import get_token_provider

    provider = get_token_provider()
    # 权威优先：仅当配置了「显式具体」公共基地址（非空、非 auto、非回环）时，一律以其
    # 为准，绝不从请求头 Host / X-Forwarded-Host 推导，避免用户经由 VPN / 反向代理 /
    # 旧书签等入口访问时 redirect_uri 被污染成不可达地址（如 192.0.2.10）。
    # 若配置为 "auto" 或完全未配置，则保留按实际请求源推导的灵活语义。
    effective_redirect_uri = ""
    if _has_explicit_fixed_public_base():
        effective_redirect_uri = provider.resolve_redirect_uri()
    if not effective_redirect_uri:
        request_origin = derive_request_public_base_url(request)
        if request_origin:
            effective_redirect_uri = f"{request_origin}/api/haier-auth/callback"
        else:
            effective_redirect_uri = provider.resolve_redirect_uri()

    if effective_redirect_uri:
        get_auth_ticket_store().pin_redirect_uri(ticket.strip(), effective_redirect_uri)

    oauth_redirect_url = provider.build_iam_authorize_redirect_url(
        ticket=ticket.strip(),
        redirect_uri=effective_redirect_uri or None,
    )
    if oauth_redirect_url:
        return RedirectResponse(url=oauth_redirect_url, status_code=302, headers=dict(_NO_STORE_HEADERS))

    msg = "海尔统一身份认证尚未配置，请联系管理员。"
    if _wants_json(request):
        return JSONResponse({"ok": False, "error": msg}, status_code=503, headers=dict(_NO_STORE_HEADERS))
    return _render_html_page(
        title="海尔政企 CRM 认证暂不可用",
        heading="海尔认证暂不可用",
        body_html=f'<p class="error">{msg}</p>',
        status_code=503,
    )


@router.get("/callback")
async def haier_auth_oauth_callback(
    request: Request,
    state: str = "",
    code: str = "",
    error: str = "",
) -> Response:
    """接收海尔集团统一身份认证（IAMA / OAuth2）授权码回调，使用固定 ``redirect_uri`` 换取凭证并存入内存保险箱。"""
    claims = verify_haier_auth_ticket(state.strip(), consume=True)
    if claims is None:
        msg = "单点登录回调状态票据无效、已过期或已使用，请返回飞书发送 /auth 获取新链接。"
        if _wants_json(request):
            return JSONResponse({"ok": False, "error": msg}, status_code=400, headers=dict(_NO_STORE_HEADERS))
        return _render_html_page(
            title="海尔政企 CRM 单点登录 — 状态校验失败",
            heading="⚠️ 单点登录状态票据已失效",
            body_html=f'<p class="error">{html.escape(msg)}</p>',
            status_code=400,
        )

    # 禁止将明文凭证混入授权码回调，旧卡片与旧网页均无法直接写入登录态。
    direct_token = any(key.lower() in {"access_token", "accesstoken", "token", "haier_sso_token", "bearer_token"} for key in request.query_params)
    if error or not code.strip() or direct_token:
        msg = "海尔企业单点登录未返回有效授权码（code），请返回飞书重新发起认证。"
        if _wants_json(request):
            return JSONResponse({"ok": False, "error": msg}, status_code=400, headers=dict(_NO_STORE_HEADERS))
        return _render_html_page(
            title="海尔政企 CRM 单点登录 — 授权未完成",
            heading="⚠️ 单点登录授权未完成",
            body_html=f'<p class="error">{html.escape(msg)}</p>',
            status_code=400,
        )

    from app.haier_crm.provider import get_token_provider

    provider = get_token_provider()
    # redirect_uri 一致性：优先使用 login 阶段已固定在票据上的值；
    # 其次若配置了显式具体公共基地址则以其为权威值；
    # 最后才回退到请求头推导（与 login 阶段保持同一优先级语义）。
    pinned_redirect = claims.pinned_redirect_uri
    if not pinned_redirect:
        if _has_explicit_fixed_public_base():
            pinned_redirect = provider.resolve_redirect_uri()
        if not pinned_redirect:
            req_origin = derive_request_public_base_url(request)
            if req_origin:
                pinned_redirect = f"{req_origin}/api/haier-auth/callback"
            else:
                pinned_redirect = provider.resolve_redirect_uri()

    # 同步换票在工作线程执行，避免阻塞飞书消息和到期通知。
    secret = await asyncio.to_thread(
        provider.exchange_authorization_code,
        code.strip(),
        open_id=claims.open_id,
        redirect_uri=pinned_redirect or None,
    )

    if secret is None:
        msg = "通过海尔统一身份认证换取政企 CRM 访问凭证失败，请返回飞书发送 /auth 重新登录。"
        if _wants_json(request):
            return JSONResponse({"ok": False, "error": msg}, status_code=502, headers=dict(_NO_STORE_HEADERS))
        return _render_html_page(
            title="海尔政企 CRM 单点登录 — 换票失败",
            heading="⚠️ 单点登录换取凭证失败",
            body_html=f'<p class="error">{html.escape(msg)}</p>',
            status_code=502,
        )

    # 票据已单次消费，且 IAMA 换票成功。通知只调度界面更新，失败不能阻止原问题续跑。
    if claims.on_authenticated is not None:
        try:
            claims.on_authenticated()
        except Exception as exc:
            logger.warning("海尔认证成功后调度登录卡更新失败 (%s)", type(exc).__name__)

    status_info = get_token_vault().get_status(claims.open_id)
    ttl_seconds = int(status_info.get("remaining_seconds") or 0)
    duration_label = _format_ttl_duration_zh(ttl_seconds)
    resumed = await _notify_resume_handler(claims.open_id, claims.pending_request_id)
    next_step = "已继续处理原问题。可关闭此页面，在原会话查看结果。" if resumed else "可关闭此页面，在原会话继续提问。"
    success_text = f"本次登录约 {duration_label} 内有效，仅限本人使用。{next_step}"

    if _wants_json(request):
        return JSONResponse(
            {
                "ok": True,
                "authenticated": True,
                "ttl_seconds": ttl_seconds,
                "resumed_pending_query": resumed,
                "message": success_text,
            },
            status_code=200,
            headers=dict(_NO_STORE_HEADERS),
        )

    return _render_html_page(
        title="海尔政企 CRM 单点登录 — 授权成功",
        heading="✅ 海尔政企 CRM 单点登录成功",
        body_html=f'<p class="ok">{html.escape(success_text)}</p>',
        status_code=200,
    )
