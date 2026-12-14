"""海尔政企 CRM 双模可插拔认证凭证提供器（飞书安全卡片模式 + 海尔集团统一身份认证 IAMA/SSO 模式）。

原生支持海尔集团统一身份认证平台（``HAIER_IAM_HOST=https://iama.haier.net``）：
1. 当配置了 ``HAIER_IAM_HOST`` 与 ``HAIER_IAM_CLIENT_ID`` 时，除非 ``HAIER_AUTH_MODE`` 显式指定为
   ``card``，系统自动启用 ``sso`` 企业单点登录模式。
2. 自动派生经线上实测验证的海尔 IAMA 统一登录页路径（默认 ``/#/login``，即
   ``https://iama.haier.net/?response_type=code&client_id=...&redirect_uri=...&state=...#/login``）
   与授权码换票接口（默认 ``/api/oauth/token/code``，携带 ``Application-Key: <client_id>``），
   同时兼容通过 ``HAIER_IAM_AUTHORIZE_PATH`` / ``HAIER_SSO_AUTHORIZE_URL`` 与
   ``HAIER_IAM_TOKEN_PATH`` / ``HAIER_SSO_TOKEN_URL`` 显式覆盖。
3. 换票响应同时支持顶层 ``body["access_token"]`` 与海尔 IAMA 嵌套信封 ``body["data"]["access_token"]``，
   并兼容 JSON 载荷、表单载荷（form-urlencoded）与 HTTP Basic Auth 自动降级重试。
"""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Callable
from typing import Any
from urllib.parse import urlencode, urlparse, urlunparse

import httpx

from app.haier_crm.auth_router import build_haier_auth_login_url, issue_haier_auth_ticket
from app.haier_crm.secret import SecretToken
from app.haier_crm.vault import InMemoryTokenVault, get_token_vault

logger = logging.getLogger(__name__)

# 经海尔集团统一身份认证中心（https://iama.haier.net）实测确认的默认端点路径：
# - 前端 HashRouter 登录入口读取 location.search 中的 response_type/client_id/redirect_uri/state 并路由至 #/login
# - 后端授权码换取 Token 接口为 POST /api/oauth/token/code（JSON 请求体 + Application-Key 请求头）
DEFAULT_HAIER_IAM_AUTHORIZE_PATH = "/#/login"
DEFAULT_HAIER_IAM_TOKEN_PATH = "/api/oauth/token/code"
DEFAULT_LOCAL_GATEWAY_BASE_URL = "http://127.0.0.1:8001"


def _clean_non_placeholder(value: str | None) -> str:
    if not isinstance(value, str):
        return ""
    stripped = value.strip()
    if stripped.startswith("<") and stripped.endswith(">"):
        return ""
    return stripped


def _join_host_and_path(host: str, path: str) -> str:
    clean_host = host.strip().rstrip("/")
    clean_path = path.strip()
    if not clean_path:
        return clean_host
    if clean_path.startswith(("http://", "https://")):
        return clean_path
    if not clean_path.startswith("/"):
        clean_path = f"/{clean_path}"
    return f"{clean_host}{clean_path}"


def _extract_access_token_from_body(body: Any) -> str | None:
    """从标准 OAuth2 顶层字段或海尔 IAMA ``{"resultCode": "0", "data": {"access_token": ...}}`` 嵌套信封提取凭证。"""
    if not isinstance(body, dict):
        return None

    direct = body.get("access_token") or body.get("accessToken")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()

    for container_key in ("data", "result"):
        nested = body.get(container_key)
        if isinstance(nested, dict):
            nested_tok = nested.get("access_token") or nested.get("accessToken") or nested.get("token")
            if isinstance(nested_tok, str) and nested_tok.strip():
                return nested_tok.strip()
        elif isinstance(nested, str) and nested.strip() and str(body.get("resultCode", "")) in {"0", "200"}:
            return nested.strip()

    return None


class HaierTokenProvider:
    """基于 :class:`InMemoryTokenVault` 的双模海尔政企 CRM 凭证提供器（原生适配海尔 IAMA）。"""

    def __init__(
        self,
        *,
        vault: InMemoryTokenVault | None = None,
        auth_mode: str | None = None,
        iam_host: str | None = None,
        authorize_path: str | None = None,
        token_path: str | None = None,
        exchange_url: str | None = None,
        token_url: str | None = None,
        authorize_url: str | None = None,
        redirect_uri: str | None = None,
        public_base_url: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        exchange_fn: Callable[[str], str | None] | None = None,
        code_exchange_fn: Callable[[str, str], str | None] | None = None,
    ) -> None:
        self._vault = vault
        self._explicit_auth_mode = auth_mode.strip().lower() if isinstance(auth_mode, str) and auth_mode.strip() else None
        self._iam_host = iam_host
        self._authorize_path = authorize_path
        self._token_path = token_path
        self._exchange_url = exchange_url
        self._token_url = token_url
        self._authorize_url = authorize_url
        self._redirect_uri = redirect_uri
        self._public_base_url = public_base_url
        self._client_id = client_id
        self._client_secret = client_secret
        self._exchange_fn = exchange_fn
        self._code_exchange_fn = code_exchange_fn

    @property
    def vault(self) -> InMemoryTokenVault:
        """返回关联的内存凭证保险箱实例。"""
        return self._vault if self._vault is not None else get_token_vault()

    @property
    def iam_host(self) -> str:
        """返回海尔统一身份认证主机地址（如 ``https://iama.haier.net``）。"""
        raw = self._iam_host if self._iam_host is not None else os.getenv("HAIER_IAM_HOST", "")
        return _clean_non_placeholder(raw).rstrip("/")

    @property
    def client_id(self) -> str:
        """返回海尔 IAM / SSO 客户端标识（优先 ``HAIER_IAM_CLIENT_ID``，回退 ``HAIER_SSO_CLIENT_ID``）。"""
        if self._client_id is not None and _clean_non_placeholder(self._client_id):
            return _clean_non_placeholder(self._client_id)
        return (
            _clean_non_placeholder(os.getenv("HAIER_IAM_CLIENT_ID"))
            or _clean_non_placeholder(os.getenv("HAIER_SSO_CLIENT_ID"))
        )

    @property
    def client_secret(self) -> str:
        """返回海尔 IAM / SSO 客户端密钥（优先 ``HAIER_IAM_CLIENT_SECRET``，回退 ``HAIER_SSO_CLIENT_SECRET``）。"""
        if self._client_secret is not None and _clean_non_placeholder(self._client_secret):
            return _clean_non_placeholder(self._client_secret)
        return (
            _clean_non_placeholder(os.getenv("HAIER_IAM_CLIENT_SECRET"))
            or _clean_non_placeholder(os.getenv("HAIER_SSO_CLIENT_SECRET"))
        )

    @property
    def auth_mode(self) -> str:
        """返回当前生效的认证模式（``card`` 或 ``sso``）。

        当配置了 ``HAIER_IAM_HOST`` 与 ``HAIER_IAM_CLIENT_ID`` 且未显式将 ``HAIER_AUTH_MODE``
        强制设为 ``card`` 时，自动启用 ``sso`` 模式。
        """
        if self._explicit_auth_mode:
            return "sso" if self._explicit_auth_mode == "sso" else "card"
        env_mode = os.getenv("HAIER_AUTH_MODE", "").strip().lower()
        if env_mode:
            return "sso" if env_mode == "sso" else "card"
        if self.iam_host and self.client_id:
            return "sso"
        return "card"

    def resolve_authorize_url(self) -> str:
        """解析企业统一身份认证授权跳转端点（显式 ``HAIER_SSO_AUTHORIZE_URL`` 优先，否则由 ``HAIER_IAM_HOST`` 派生）。"""
        explicit = _clean_non_placeholder(self._authorize_url) or _clean_non_placeholder(os.getenv("HAIER_SSO_AUTHORIZE_URL"))
        if explicit:
            return explicit
        host = self.iam_host
        if not host:
            return ""
        path = (
            _clean_non_placeholder(self._authorize_path)
            or _clean_non_placeholder(os.getenv("HAIER_IAM_AUTHORIZE_PATH"))
            or DEFAULT_HAIER_IAM_AUTHORIZE_PATH
        )
        return _join_host_and_path(host, path)

    def resolve_token_url(self) -> str:
        """解析授权码换票端点（显式 ``HAIER_SSO_TOKEN_URL`` 优先，否则由 ``HAIER_IAM_HOST`` 派生 ``/api/oauth/token/code``）。"""
        explicit = (
            _clean_non_placeholder(self._token_url)
            or _clean_non_placeholder(os.getenv("HAIER_SSO_TOKEN_URL"))
            or _clean_non_placeholder(self._exchange_url)
            or _clean_non_placeholder(os.getenv("HAIER_SSO_TOKEN_EXCHANGE_URL"))
        )
        if explicit:
            return explicit
        host = self.iam_host
        if not host:
            return ""
        path = (
            _clean_non_placeholder(self._token_path)
            or _clean_non_placeholder(os.getenv("HAIER_IAM_TOKEN_PATH"))
            or DEFAULT_HAIER_IAM_TOKEN_PATH
        )
        return _join_host_and_path(host, path)

    def resolve_redirect_uri(self) -> str:
        """解析 OAuth2 授权回调地址 ``redirect_uri``。"""
        explicit = (
            _clean_non_placeholder(self._redirect_uri)
            or _clean_non_placeholder(os.getenv("HAIER_IAM_REDIRECT_URI"))
            or _clean_non_placeholder(os.getenv("HAIER_SSO_REDIRECT_URI"))
        )
        if explicit:
            return explicit
        public_base = _clean_non_placeholder(
            self._public_base_url if self._public_base_url is not None else os.getenv("HAIER_AUTH_PUBLIC_BASE_URL", "")
        )
        if public_base:
            return f"{public_base.rstrip('/')}/api/haier-auth/callback"
        if self.iam_host:
            return f"{DEFAULT_LOCAL_GATEWAY_BASE_URL}/api/haier-auth/callback"
        return ""

    def build_iam_authorize_redirect_url(self, *, ticket: str) -> str | None:
        """使用已签发的短期内存签名票据 ``ticket`` 构建跳转海尔 IAMA / OAuth2 的完整授权 URL。"""
        authorize_url = self.resolve_authorize_url()
        if not authorize_url:
            return None

        params: dict[str, str] = {
            "response_type": "code",
            "state": ticket,
        }
        cid = self.client_id
        redirect_uri = self.resolve_redirect_uri()
        if cid:
            params["client_id"] = cid
        if redirect_uri:
            params["redirect_uri"] = redirect_uri

        parsed = urlparse(authorize_url)
        existing_query = f"{parsed.query}&" if parsed.query else ""
        updated = parsed._replace(query=f"{existing_query}{urlencode(params)}")
        return urlunparse(updated)

    def try_silent_exchange(self, open_id: str) -> SecretToken | None:
        """优先读取内存已有凭证；若未命中且处于 ``sso`` 模式且配置了静默换票端点，则尝试静默换票。

        在默认 ``card`` 模式下，仅返回内存保险箱中已有的有效凭证，否则返回 ``None``。
        """
        if not isinstance(open_id, str) or not open_id.strip():
            return None
        normalized_open_id = open_id.strip()

        existing = self.vault.get_secret(normalized_open_id)
        if existing is not None:
            return existing

        if self.auth_mode != "sso":
            return None

        if self._exchange_fn is not None:
            try:
                exchanged = self._exchange_fn(normalized_open_id)
                if isinstance(exchanged, str) and exchanged.strip():
                    self.vault.put(normalized_open_id, exchanged)
                    return self.vault.get_secret(normalized_open_id)
            except Exception as exc:
                logger.warning("海尔自定义静默换票钩子执行失败 open_id=%s (%s)", normalized_open_id, type(exc).__name__)
            return None

        exchange_url = _clean_non_placeholder(self._exchange_url) or _clean_non_placeholder(
            os.getenv("HAIER_SSO_TOKEN_EXCHANGE_URL")
        )
        if not exchange_url:
            return None

        cid = self.client_id
        csecret = self.client_secret

        form_payload: dict[str, str] = {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": normalized_open_id,
            "subject_token_type": "urn:feishu:params:oauth:token-type:open_id",
        }
        if cid:
            form_payload["client_id"] = cid
        if csecret:
            form_payload["client_secret"] = csecret

        headers: dict[str, str] = {"Accept": "application/json"}
        if cid:
            headers["Application-Key"] = cid

        try:
            with httpx.Client(timeout=5.0, trust_env=False) as client:
                response = client.post(exchange_url, data=form_payload, headers=headers)
                if response.status_code == 401 and cid and csecret:
                    basic_payload = {k: v for k, v in form_payload.items() if k not in {"client_id", "client_secret"}}
                    response = client.post(exchange_url, data=basic_payload, headers=headers, auth=(cid, csecret))
                response.raise_for_status()
                body = response.json()
        except Exception as exc:
            # 严禁记录任何响应体、请求体或客户端密钥。
            logger.warning("海尔企业 SSO 静默换票失败 open_id=%s (%s)", normalized_open_id, type(exc).__name__)
            return None

        access_token = _extract_access_token_from_body(body)
        if not access_token:
            return None

        try:
            self.vault.put(normalized_open_id, access_token)
        except ValueError as exc:
            logger.warning("海尔企业 SSO 静默换票返回凭证校验未通过 open_id=%s (%s)", normalized_open_id, exc)
            return None
        return self.vault.get_secret(normalized_open_id)

    def get_sso_authorize_url(
        self,
        open_id: str,
        pending_request_id: str | None = None,
    ) -> str | None:
        """构建飞书「🔐 点击进行海尔认证」按钮跳转链接（短期内存签名票据保护）。

        - 若配置了 ``HAIER_AUTH_PUBLIC_BASE_URL``：返回网关 ``/api/haier-auth/login?ticket=...``
          私有认证入口（在 ``sso`` 模式下自动 302 跳转至海尔 IAMA 单点登录页，或展示私有密码认证页）。
        - 否则在 ``sso`` 模式（含配置 ``HAIER_IAM_HOST`` + ``HAIER_IAM_CLIENT_ID`` 自动激活）下：
          直接返回携带 ``client_id``、``response_type=code``、``state=<ticket>`` 与 ``redirect_uri``
          的海尔 IAMA / 企业 OAuth2 授权链接。
        - 均未配置时返回 ``None``。
        """
        if not isinstance(open_id, str) or not open_id.strip():
            return None
        normalized_open_id = open_id.strip()

        public_base = _clean_non_placeholder(
            self._public_base_url
            if self._public_base_url is not None
            else os.getenv("HAIER_AUTH_PUBLIC_BASE_URL", "")
        )
        if public_base:
            return build_haier_auth_login_url(
                normalized_open_id,
                pending_request_id,
                public_base_url=public_base,
            )

        if self.auth_mode != "sso":
            return None

        if not self.resolve_authorize_url():
            return None

        signed_ticket = issue_haier_auth_ticket(normalized_open_id, pending_request_id)
        return self.build_iam_authorize_redirect_url(ticket=signed_ticket)

    def exchange_authorization_code(
        self,
        code: str,
        *,
        open_id: str,
    ) -> SecretToken | None:
        """使用海尔 IAMA / OAuth2 授权码（``code``）换取个人访问凭证并写入内存保险箱。

        同时兼容：
        1. 海尔集团统一身份认证 ``/api/oauth/token/code``（JSON 请求体 + ``Application-Key`` 头，
           返回 ``{"resultCode": "0", "data": {"access_token": ...}}`` 或 ``{"access_token": ...}``）。
        2. 标准 OAuth2 ``/oauth/token``（表单请求体 ``grant_type=authorization_code``，以及在返回
           HTTP 401 时自动切换至 HTTP Basic Auth ``(client_id, client_secret)`` 重试）。
        """
        if not isinstance(code, str) or not code.strip():
            return None
        if not isinstance(open_id, str) or not open_id.strip():
            return None
        normalized_open_id = open_id.strip()
        normalized_code = code.strip()

        if self._code_exchange_fn is not None:
            try:
                exchanged = self._code_exchange_fn(normalized_code, normalized_open_id)
                if isinstance(exchanged, str) and exchanged.strip():
                    self.vault.put(normalized_open_id, exchanged)
                    return self.vault.get_secret(normalized_open_id)
            except Exception as exc:
                logger.warning("海尔自定义授权码换票钩子失败 open_id=%s (%s)", normalized_open_id, type(exc).__name__)
            return None

        token_endpoint = self.resolve_token_url()
        if not token_endpoint:
            return None

        cid = self.client_id
        csecret = self.client_secret
        redirect_uri = self.resolve_redirect_uri()

        payload: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": normalized_code,
        }
        if redirect_uri:
            payload["redirect_uri"] = redirect_uri
        if cid:
            payload["client_id"] = cid
        if csecret:
            payload["client_secret"] = csecret

        headers: dict[str, str] = {"Accept": "application/json"}
        if cid:
            headers["Application-Key"] = cid

        is_haier_iama_code_api = token_endpoint.rstrip("/").endswith("/oauth/token/code")

        try:
            with httpx.Client(timeout=8.0, trust_env=False) as client:
                if is_haier_iama_code_api:
                    response = client.post(token_endpoint, json=payload, headers=headers)
                    if response.status_code in {401, 415} and cid and csecret:
                        basic_form = {k: v for k, v in payload.items() if k not in {"client_id", "client_secret"}}
                        response = client.post(token_endpoint, data=basic_form, headers=headers, auth=(cid, csecret))
                    elif response.status_code >= 400:
                        response = client.post(token_endpoint, data=payload, headers=headers)
                else:
                    response = client.post(token_endpoint, data=payload, headers=headers)
                    if response.status_code == 401 and cid and csecret:
                        basic_form = {k: v for k, v in payload.items() if k not in {"client_id", "client_secret"}}
                        response = client.post(token_endpoint, data=basic_form, headers=headers, auth=(cid, csecret))
                    elif response.status_code in {415, 500}:
                        response = client.post(token_endpoint, json=payload, headers=headers)

                response.raise_for_status()
                body = response.json()
        except Exception as exc:
            logger.warning("海尔企业 IAM/SSO 授权码换票失败 open_id=%s (%s)", normalized_open_id, type(exc).__name__)
            return None

        access_token = _extract_access_token_from_body(body)
        if not access_token:
            return None

        try:
            self.vault.put(normalized_open_id, access_token)
        except ValueError as exc:
            logger.warning("海尔企业 IAM/SSO 授权码返回凭证无效 open_id=%s (%s)", normalized_open_id, exc)
            return None
        return self.vault.get_secret(normalized_open_id)

    def revoke_token(self, open_id: str) -> bool:
        """从内存中立即销毁指定飞书用户的海尔凭证。"""
        return self.vault.revoke(open_id)


_PROVIDER_LOCK = threading.Lock()
_TOKEN_PROVIDER: HaierTokenProvider | None = None


def get_token_provider() -> HaierTokenProvider:
    """获取进程级单例 ``HaierTokenProvider`` 实例。"""
    global _TOKEN_PROVIDER
    if _TOKEN_PROVIDER is None:
        with _PROVIDER_LOCK:
            if _TOKEN_PROVIDER is None:
                _TOKEN_PROVIDER = HaierTokenProvider()
    return _TOKEN_PROVIDER
