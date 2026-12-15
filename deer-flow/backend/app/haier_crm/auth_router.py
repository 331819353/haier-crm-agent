"""海尔政企 CRM 临时签名票据（Signed Ticket）与私有认证 FastAPI 路由模块。

当配置了海尔集团统一身份认证（``HAIER_IAM_HOST`` / ``HAIER_IAM_CLIENT_ID``）、
``HAIER_AUTH_PUBLIC_BASE_URL``、``HAIER_SERVER_IP`` 或 ``HAIER_SSO_AUTHORIZE_URL`` 时，
网关自动挂载 ``/api/haier-auth/login`` 与 ``/api/haier-auth/callback`` 路由，供飞书卡片中的
「🔐 点击进行海尔认证」按钮打开**仅本人可见**的飞书内置安全网页（Webview）/ 独立浏览器窗口
或自动跳转海尔集团统一身份认证平台（``https://iama.haier.net``）完成单点登录。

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
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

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
    ) -> str:
        """为指定飞书 ``open_id`` 签发短期内存签名票据（默认有效期 5 分钟）。"""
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
) -> str:
    """签发绑定 ``open_id`` 的短期内存签名认证票据。"""
    return get_auth_ticket_store().issue_ticket(
        open_id,
        pending_request_id,
        ttl_seconds=ttl_seconds,
        pinned_redirect_uri=pinned_redirect_uri,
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
    for env_name in (
        "HAIER_IAM_HOST",
        "HAIER_IAM_CLIENT_ID",
        "HAIER_AUTH_PUBLIC_BASE_URL",
        "HAIER_SERVER_IP",
        "HAIER_SSO_AUTHORIZE_URL",
    ):
        if _non_placeholder_env(env_name):
            return True
    flag = os.getenv("HAIER_AUTH_ENABLE_ROUTES", "").strip().lower()
    return flag in {"1", "true", "yes", "on"}


def build_haier_auth_login_url(
    open_id: str,
    pending_request_id: str | None = None,
    *,
    public_base_url: str | None = None,
) -> str | None:
    """构建飞书「🔐 点击进行海尔认证」专属单人认证页面链接（自动将环境变量中的回环地址升级为部署服务 IP）。"""
    if not isinstance(open_id, str) or not open_id.strip():
        return None
    from app.haier_crm.provider import resolve_public_base_url

    base_url = resolve_public_base_url(public_base_url, default_auto=False)
    if not base_url:
        return None
    ticket = issue_haier_auth_ticket(open_id.strip(), pending_request_id)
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

    for env_name in ("HAIER_AUTH_PUBLIC_BASE_URL", "HAIER_IAM_REDIRECT_URI", "HAIER_SSO_REDIRECT_URI"):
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
    ul {{
      padding-left: 20px;
      margin: 12px 0 18px 0;
    }}
    input[type="password"] {{
      width: 100%;
      box-sizing: border-box;
      padding: 12px;
      border: 1px solid #d0d3d6;
      border-radius: 8px;
      font-size: 14px;
      margin-bottom: 16px;
    }}
    button, .sso-link {{
      display: block;
      width: 100%;
      box-sizing: border-box;
      text-align: center;
      padding: 12px 16px;
      border-radius: 8px;
      font-size: 15px;
      font-weight: 600;
      cursor: pointer;
      text-decoration: none;
    }}
    button {{
      background: #1456f0;
      color: #ffffff;
      border: none;
    }}
    .sso-link {{
      background: #eef3fe;
      color: #1456f0;
      margin-bottom: 14px;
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
    ttl_minutes = max(1, int(ttl_seconds) // 60)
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
    mode: str = "",
) -> Response:
    """飞书「🔐 点击进行海尔认证」专属入口：绑定请求源 ``redirect_uri`` 并跳转海尔 IAMA 单点登录。"""
    claims = verify_haier_auth_ticket(ticket, consume=False)
    if claims is None:
        msg = "认证链接无效、已过期（有效期 5 分钟）或已被使用，请返回飞书会话重新点击「🔐 点击进行海尔认证」。"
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
    if mode.strip().lower() != "form" and provider.auth_mode == "sso" and oauth_redirect_url:
        return RedirectResponse(url=oauth_redirect_url, status_code=302, headers=dict(_NO_STORE_HEADERS))

    escaped_ticket = html.escape(ticket.strip(), quote=True)
    sso_button_html = ""
    if oauth_redirect_url:
        safe_oauth_target = html.escape(oauth_redirect_url, quote=True)
        sso_button_html = f'<a class="sso-link" href="{safe_oauth_target}">🌐 通过海尔集团统一身份认证（IAMA）一键登录</a>'

    form_html = f"""
    <p>当前操作严格绑定您的个人飞书账号，群聊其他成员完全不可见：</p>
    <ul>
      <li><strong>零持久化承诺</strong>：您的海尔单点登录 Bearer Token 仅存放于服务端运行内存（随有效期届满或发送 <code>/logout</code> 立即物理擦除），绝不写入磁盘、数据库、Cookie、日志或大模型上下文。</li>
      <li><strong>权限严格隔离</strong>：同一话题多人协同研判时，仅您本人的发言可使用该凭证查询政企 CRM 台账。</li>
    </ul>
    {sso_button_html}
    <form method="post" action="/api/haier-auth/callback" autocomplete="off">
      <input type="hidden" name="ticket" value="{escaped_ticket}" />
      <input
        type="password"
        name="token"
        required
        maxlength="4096"
        autocomplete="new-password"
        placeholder="请粘贴海尔政企 CRM 单点登录 Bearer Token（输入自动掩码）"
      />
      <button type="submit">🔐 安全提交并激活个人凭证</button>
    </form>
    """
    return _render_html_page(
        title="海尔政企 CRM 专属安全认证",
        heading="🔐 海尔政企 CRM 单点登录安全认证",
        body_html=form_html,
        status_code=200,
    )


@router.post("/callback")
async def haier_auth_post_callback(request: Request) -> Response:
    """接收私有认证页面提交的加密掩码 Token，消费一次性签名票据并写入内存保险箱。"""
    content_type = (request.headers.get("content-type") or "").lower()
    ticket = ""
    raw_token = ""

    raw_body = await request.body()
    if "application/json" in content_type:
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception:
            payload = {}
        if isinstance(payload, dict):
            ticket = str(payload.get("ticket") or "")
            raw_token = str(payload.get("token") or payload.get("haier_sso_token") or "")
    else:
        parsed_form = parse_qs(raw_body.decode("utf-8", errors="replace"), keep_blank_values=True)
        ticket = (parsed_form.get("ticket") or [""])[0]
        raw_token = (parsed_form.get("token") or parsed_form.get("haier_sso_token") or [""])[0]

    claims = verify_haier_auth_ticket(ticket, consume=True)
    if claims is None:
        msg = "认证票据无效、已过期或已使用，请返回飞书重新点击「🔐 点击进行海尔认证」。"
        if _wants_json(request):
            return JSONResponse({"ok": False, "error": msg}, status_code=400, headers=dict(_NO_STORE_HEADERS))
        return _render_html_page(
            title="海尔政企 CRM 安全认证 — 票据失效",
            heading="⚠️ 认证票据已失效",
            body_html=f'<p class="error">{html.escape(msg)}</p>',
            status_code=400,
        )

    try:
        meta = get_token_vault().put(claims.open_id, raw_token)
    except ValueError:
        msg = "提交的海尔单点登录 Token 为空、格式非法或已过期，请返回飞书重新发起认证。"
        if _wants_json(request):
            return JSONResponse({"ok": False, "error": msg}, status_code=400, headers=dict(_NO_STORE_HEADERS))
        return _render_html_page(
            title="海尔政企 CRM 安全认证 — 凭证无效",
            heading="⚠️ 凭证校验未通过",
            body_html=f'<p class="error">{html.escape(msg)}</p>',
            status_code=400,
        )

    resumed = await _notify_resume_handler(claims.open_id, claims.pending_request_id)
    duration_label = _format_ttl_duration_zh(meta.ttl_seconds)
    success_text = (
        f"海尔政企 CRM 个人凭证已安全注入进程内存（有效时长约 {duration_label}，仅您本人可用）。"
        + ("系统正在自动继续执行您刚才发起的商机分析，请关闭本窗口返回飞书查看报告。" if resumed else "请关闭本窗口返回飞书会话继续查询商机。")
    )

    if _wants_json(request):
        return JSONResponse(
            {
                "ok": True,
                "authenticated": True,
                "ttl_seconds": meta.ttl_seconds,
                "resumed_pending_query": resumed,
                "message": success_text,
            },
            status_code=200,
            headers=dict(_NO_STORE_HEADERS),
        )

    return _render_html_page(
        title="海尔政企 CRM 安全认证 — 认证成功",
        heading="✅ 海尔政企 CRM 认证成功",
        body_html=f'<p class="ok">{html.escape(success_text)}</p>',
        status_code=200,
    )


@router.get("/callback")
async def haier_auth_oauth_callback(
    request: Request,
    state: str = "",
    ticket: str = "",
    code: str = "",
    access_token: str = "",
    error: str = "",
) -> Response:
    """接收海尔集团统一身份认证（IAMA / OAuth2）授权码回调，使用固定 ``redirect_uri`` 换取凭证并存入内存保险箱。"""
    effective_ticket = (state or ticket).strip()
    claims = verify_haier_auth_ticket(effective_ticket, consume=True)
    if claims is None:
        msg = "单点登录回调状态票据无效、已过期或已使用，请返回飞书重新点击「🔐 点击进行海尔认证」。"
        if _wants_json(request):
            return JSONResponse({"ok": False, "error": msg}, status_code=400, headers=dict(_NO_STORE_HEADERS))
        return _render_html_page(
            title="海尔政企 CRM 单点登录 — 状态校验失败",
            heading="⚠️ 单点登录状态票据已失效",
            body_html=f'<p class="error">{html.escape(msg)}</p>',
            status_code=400,
        )

    if error or (not code.strip() and not access_token.strip()):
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

    secret = None
    if code.strip():
        # 将同步 OAuth2 授权码换票卸载至工作线程池，避免 10+ 用户同时回调时阻塞主事件循环
        secret = await asyncio.to_thread(
            provider.exchange_authorization_code,
            code.strip(),
            open_id=claims.open_id,
            redirect_uri=pinned_redirect or None,
        )
    elif access_token.strip():
        try:
            vault = get_token_vault()
            vault.put(
                claims.open_id,
                access_token.strip(),
                ttl_seconds=vault.default_ttl_seconds,
                ignore_jwt_exp=True,
            )
            secret = vault.get_secret(claims.open_id)
        except ValueError:
            secret = None

    if secret is None:
        msg = "通过海尔统一身份认证换取政企 CRM 访问凭证失败，请稍后重试或使用飞书仅本人可见密码卡片直接提交。"
        if _wants_json(request):
            return JSONResponse({"ok": False, "error": msg}, status_code=502, headers=dict(_NO_STORE_HEADERS))
        return _render_html_page(
            title="海尔政企 CRM 单点登录 — 换票失败",
            heading="⚠️ 单点登录换取凭证失败",
            body_html=f'<p class="error">{html.escape(msg)}</p>',
            status_code=502,
        )

    status_info = get_token_vault().get_status(claims.open_id)
    ttl_seconds = int(status_info.get("remaining_seconds") or 0)
    duration_label = _format_ttl_duration_zh(ttl_seconds)
    resumed = await _notify_resume_handler(claims.open_id, claims.pending_request_id)
    success_text = (
        f"海尔企业统一身份认证成功！个人凭证已安全注入进程内存（有效时长约 {duration_label}，仅您本人可用）。"
        + ("系统已自动恢复您的商机分析任务，请关闭本窗口返回飞书查看报告。" if resumed else "请关闭本窗口返回飞书会话继续发起商机分析。")
    )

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
