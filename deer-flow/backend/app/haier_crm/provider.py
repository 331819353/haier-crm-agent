"""海尔政企 CRM 双模可插拔认证凭证提供器与部署服务器 IP 自适应解析模块。

原生支持海尔集团统一身份认证平台（``HAIER_IAM_HOST=https://iama.haier.net``）与多机部署场景：
1. 自动识别部署服务器真实网卡局域网/内网/公网 IPv4 地址（:func:`detect_deployment_host_ip`），
   严格过滤回环地址（``127.0.0.0/8``）、链路本地地址（``169.254.0.0/16``）、代理/TUN 虚拟假地址段
   （``198.18.0.0/15``）以及 ``utun*``/``tun*``/``docker*``/``bridge*``/``veth*`` 等虚拟网卡，
   彻底杜绝群聊或话题提问时单点登录误跳转至 ``127.0.0.1`` 或不可达虚拟网卡 IP。
2. 对历史未跟踪的 ``.env`` 文件具备向后自愈能力：即使服务器已有 ``.env`` 仍残留
   ``HAIER_AUTH_PUBLIC_BASE_URL=http://127.0.0.1:8001``，只要未显式开启
   ``HAIER_ALLOW_LOOPBACK_PUBLIC_URL=1``，系统会自动将其中的回环主机升级为当前部署服务器真实 IP。
3. 支持 ``HAIER_SERVER_IP`` 快捷配置及请求头 ``Host`` / ``X-Forwarded-Host`` 动态固定 ``redirect_uri``，
   确保授权跳转与 ``/api/oauth/token/code`` 换票使用完全一致的回调地址。
"""

from __future__ import annotations

import http.cookiejar
import ipaddress
import logging
import os
import re
import socket
import subprocess
import threading
from collections.abc import Callable
from typing import Any
from urllib.parse import urlencode, urlparse, urlunparse

import httpx

from app.haier_crm.auth_router import (
    build_haier_auth_login_url,
    get_auth_ticket_store,
    issue_haier_auth_ticket,
)
from app.haier_crm.secret import SecretToken
from app.haier_crm.vault import InMemoryTokenVault, get_token_vault

logger = logging.getLogger(__name__)

# 经海尔集团统一身份认证中心（https://iama.haier.net）实测确认的默认端点路径：
DEFAULT_HAIER_IAM_AUTHORIZE_PATH = "/#/login"
DEFAULT_HAIER_IAM_TOKEN_PATH = "/api/oauth/token/code"
DEFAULT_GATEWAY_PORT = 8001

# RFC 2544 基准测试网段（常被 Clash / Surge / sing-box 等透明代理 TUN 网卡用作 Fake-IP 段，外部不可达）
_BENCHMARK_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")

# 明确排除的虚拟网卡、隧道网卡、容器网桥与系统内部点对点接口前缀
_IGNORED_INTERFACE_PREFIXES: tuple[str, ...] = (
    "lo",
    "utun",
    "tun",
    "tap",
    "docker",
    "br-",
    "bridge",
    "veth",
    "virbr",
    "vmnet",
    "vmenet",
    "vboxnet",
    "awdl",
    "llw",
    "anpi",
    "gif",
    "stf",
    "ap",
    "cni",
    "flannel",
    "calico",
    "kube",
    "tailscale",
    "wg",
    "zt",
)

_LOOPBACK_HOSTNAMES: frozenset[str] = frozenset(
    {
        "127.0.0.1",
        "localhost",
        "0.0.0.0",
        "::1",
        "[::1]",
    }
)

_OAUTH_HTTP_LIMITS = httpx.Limits(
    max_connections=32,
    max_keepalive_connections=16,
    keepalive_expiry=30.0,
)
_OAUTH_HTTP_CLIENT_LOCK = threading.Lock()
_OAUTH_HTTP_CLIENT: httpx.Client | None = None


def _get_shared_oauth_http_client() -> httpx.Client:
    """获取进程级线程安全无状态 OAuth2 换票长连接客户端（拒绝响应 Cookie 驻留，杜绝跨用户状态共享）。"""
    global _OAUTH_HTTP_CLIENT
    client = _OAUTH_HTTP_CLIENT
    if client is not None and not client.is_closed:
        return client
    with _OAUTH_HTTP_CLIENT_LOCK:
        if _OAUTH_HTTP_CLIENT is None or _OAUTH_HTTP_CLIENT.is_closed:
            jar = http.cookiejar.CookieJar(policy=http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
            _OAUTH_HTTP_CLIENT = httpx.Client(
                timeout=httpx.Timeout(connect=5.0, read=8.0, write=5.0, pool=10.0),
                trust_env=False,
                follow_redirects=False,
                limits=_OAUTH_HTTP_LIMITS,
                cookies=jar,
            )
        return _OAUTH_HTTP_CLIENT


def _clean_non_placeholder(value: str | None) -> str:
    if not isinstance(value, str):
        return ""
    stripped = value.strip()
    if stripped.startswith("<") and stripped.endswith(">"):
        return ""
    return stripped


def _allow_loopback_public_url() -> bool:
    """判断是否显式允许使用 ``127.0.0.1`` / ``localhost`` 作为对外认证回调基地址。"""
    flag = os.getenv("HAIER_ALLOW_LOOPBACK_PUBLIC_URL", "").strip().lower()
    return flag in {"1", "true", "yes", "on"}


def _default_gateway_port() -> int:
    raw = os.getenv("GATEWAY_PORT", "").strip()
    if raw.isdigit():
        port = int(raw)
        if 1 <= port <= 65535:
            return port
    return DEFAULT_GATEWAY_PORT


def is_loopback_or_wildcard_host(hostname: str | None) -> bool:
    """判断主机名是否为回环地址或全零监听地址（如 ``127.0.0.1``、``localhost``、``0.0.0.0``、``::1``）。"""
    if not isinstance(hostname, str) or not hostname.strip():
        return True
    cleaned = hostname.strip().strip("[]").lower()
    if cleaned in _LOOPBACK_HOSTNAMES:
        return True
    try:
        addr = ipaddress.ip_address(cleaned)
        return bool(addr.is_loopback or addr.is_unspecified)
    except ValueError:
        return False


def is_usable_deployment_ipv4(ip_str: str) -> bool:
    """校验 IPv4 字符串是否可作为部署服务器对外访问地址（拒绝回环、链路本地及 198.18.0.0/15 虚拟代理地址）。"""
    if not isinstance(ip_str, str) or not ip_str.strip():
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if not isinstance(addr, ipaddress.IPv4Address):
        return False
    if (
        addr.is_loopback
        or addr.is_unspecified
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
    ):
        return False
    if addr in _BENCHMARK_FAKE_IP_NET:
        return False
    # 过滤常见 /24 虚拟网桥网关占位地址（末段为 .0 或 .255）
    octets = ip_str.strip().split(".")
    if len(octets) == 4 and octets[3] in {"0", "255"}:
        return False
    return True


def _is_ignored_interface(iface_name: str) -> bool:
    lowered = iface_name.strip().lower()
    if not lowered:
        return True
    return any(lowered.startswith(prefix) for prefix in _IGNORED_INTERFACE_PREFIXES)


def _interface_priority_rank(iface_name: str, *, default_route_iface: str | None) -> int:
    """计算物理/服务器网卡优先级（越小越优先）。"""
    cleaned = iface_name.strip()
    lowered = cleaned.lower()
    if default_route_iface and cleaned == default_route_iface and not _is_ignored_interface(cleaned):
        return 0
    if lowered in {"eth0", "en0", "en1", "bond0"}:
        return 1
    if lowered.startswith(("eth", "ens", "eno", "enp", "em", "bond")):
        return 2
    if lowered.startswith("en"):
        return 3
    if lowered.startswith(("wlan", "wlp")):
        return 4
    return 5


def _parse_linux_ip_addr_output(output: str) -> list[tuple[str, str, bool]]:
    """解析 Linux ``ip -4 -o addr show up`` 输出为 ``[(网卡名, IPv4, 是否激活), ...]``。"""
    results: list[tuple[str, str, bool]] = []
    # 示例行：2: eth0    inet 10.138.20.55/24 brd 10.138.20.255 scope global eth0\ ...
    pattern = re.compile(r"^\s*\d+:\s+([^\s:@]+)(?:@[^\s]+)?\s+inet\s+(\d+\.\d+\.\d+\.\d+)(?:/\d+)?\b")
    for line in output.splitlines():
        match = pattern.match(line)
        if match:
            iface, ip_val = match.group(1), match.group(2)
            results.append((iface, ip_val, True))
    return results


def _parse_ifconfig_output(output: str) -> list[tuple[str, str, bool]]:
    """解析 macOS / BSD / Linux ``ifconfig`` 输出为 ``[(网卡名, IPv4, 是否激活), ...]``。"""
    results: list[tuple[str, str, bool]] = []
    header_re = re.compile(r"^([A-Za-z0-9_.-]+):\s+flags=\d+<([^>]*)>")
    linux_header_re = re.compile(r"^([A-Za-z0-9_.-]+)\s+Link encap:")
    inet_re = re.compile(r"\binet\s+(?:addr:)?(\d+\.\d+\.\d+\.\d+)\b")
    status_re = re.compile(r"^\s*status:\s*(\S+)", re.IGNORECASE)

    current_iface: str | None = None
    has_up_flag = True
    explicit_status: str | None = None
    current_ips: list[str] = []

    def _flush() -> None:
        if not current_iface or not current_ips:
            return
        is_active = has_up_flag and (explicit_status is None or explicit_status == "active")
        for ip_item in current_ips:
            results.append((current_iface, ip_item, is_active))

    for raw_line in output.splitlines():
        hdr = header_re.match(raw_line)
        if hdr:
            _flush()
            current_iface = hdr.group(1)
            flags_tokens = {tok.strip().upper() for tok in hdr.group(2).split(",") if tok.strip()}
            has_up_flag = "UP" in flags_tokens
            explicit_status = None
            current_ips = []
            continue

        lhdr = linux_header_re.match(raw_line)
        if lhdr:
            _flush()
            current_iface = lhdr.group(1)
            has_up_flag = True
            explicit_status = None
            current_ips = []
            continue

        if not raw_line.strip():
            _flush()
            current_iface = None
            current_ips = []
            continue

        if current_iface is None:
            continue

        st_match = status_re.match(raw_line)
        if st_match:
            explicit_status = st_match.group(1).strip().lower()
            continue

        if "UP" in raw_line and "RUNNING" in raw_line and "MTU" in raw_line.upper():
            has_up_flag = True

        for ip_match in inet_re.finditer(raw_line):
            current_ips.append(ip_match.group(1))

    _flush()
    return results


def _detect_default_route_interface() -> str | None:
    """探测操作系统默认路由绑定的物理出口网卡名称（自动跳过 ``utun*``/``tun*`` 隧道网卡）。"""
    # 1. Linux: ip -4 route show default
    for cmd in (
        ["ip", "-4", "route", "show", "default"],
        ["/sbin/ip", "-4", "route", "show", "default"],
        ["/usr/sbin/ip", "-4", "route", "show", "default"],
    ):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1.5, check=False)
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode == 0 and proc.stdout:
            for dev_match in re.finditer(r"\bdev\s+([^\s]+)", proc.stdout):
                candidate = dev_match.group(1).strip()
                if not _is_ignored_interface(candidate):
                    return candidate

    # 2. macOS / BSD: route -n get default（以及内网网段路由兜底，防止全局 VPN 抢占 default 到 utun）
    for route_target in ("default", "10.0.0.1", "192.168.1.1"):
        for route_bin in ("route", "/sbin/route"):
            try:
                proc = subprocess.run(
                    [route_bin, "-n", "get", route_target],
                    capture_output=True,
                    text=True,
                    timeout=1.5,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            if proc.returncode == 0 and proc.stdout:
                m = re.search(r"^\s*interface:\s*(\S+)", proc.stdout, re.MULTILINE)
                if m:
                    candidate = m.group(1).strip()
                    if not _is_ignored_interface(candidate):
                        return candidate
            break
    return None


def _collect_os_interface_ipv4s() -> list[tuple[str, str, bool]]:
    """枚举本机所有网卡的 IPv4 地址列表 ``[(网卡名, IPv4, 是否激活), ...]``。"""
    collected: list[tuple[str, str, bool]] = []

    for ip_cmd in (
        ["ip", "-4", "-o", "addr", "show", "up"],
        ["/sbin/ip", "-4", "-o", "addr", "show", "up"],
        ["/usr/sbin/ip", "-4", "-o", "addr", "show", "up"],
    ):
        try:
            proc = subprocess.run(ip_cmd, capture_output=True, text=True, timeout=2.0, check=False)
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode == 0 and proc.stdout.strip():
            collected.extend(_parse_linux_ip_addr_output(proc.stdout))
            break

    if not collected:
        for ifc_cmd in (["ifconfig"], ["/sbin/ifconfig"], ["/usr/sbin/ifconfig"]):
            try:
                proc = subprocess.run(ifc_cmd, capture_output=True, text=True, timeout=2.0, check=False)
            except (OSError, subprocess.SubprocessError):
                continue
            if proc.returncode == 0 and proc.stdout.strip():
                collected.extend(_parse_ifconfig_output(proc.stdout))
                break

    return collected


def _select_best_deployment_ip(
    candidates: list[tuple[str, str, bool]],
    *,
    default_route_iface: str | None = None,
) -> str | None:
    """从网卡候选集中筛选最佳部署服务 IPv4（严格排除回环、虚拟网卡与 198.18.0.0/15 代理网段）。"""
    scored: list[tuple[int, int, str]] = []
    for idx, (iface, ip_val, is_active) in enumerate(candidates):
        if not is_active:
            continue
        if _is_ignored_interface(iface):
            continue
        if not is_usable_deployment_ipv4(ip_val):
            continue
        rank = _interface_priority_rank(iface, default_route_iface=default_route_iface)
        scored.append((rank, idx, ip_val.strip()))

    if not scored:
        return None
    scored.sort(key=lambda item: (item[0], item[1]))
    return scored[0][2]


def detect_deployment_host_ip() -> str:
    """自动检测当前部署服务器的真实可达 IP（或 ``HAIER_SERVER_IP`` 显式指定的主机地址）。

    检测顺序：
    1. 优先读取环境变量 ``HAIER_SERVER_IP``（非空、非占位符且非回环地址时直接采用）。
    2. 枚举操作系统真实物理/服务器网卡（``ip -4 -o addr`` / ``ifconfig``）并结合默认路由出口网卡，
       严格剔除 ``lo*``/``utun*``/``tun*``/``docker*``/``bridge*`` 等虚拟接口及 ``198.18.0.0/15`` 代理假 IP。
    3. 若命令不可用，尝试通过针对内网网段的无发包 UDP 套接字探测本机出口地址（同样严格校验 ``is_usable_deployment_ipv4``）。
    4. 仅在机器完全不存在任何可用非回环网卡时兜底返回 ``"127.0.0.1"``。
    """
    configured_host = _clean_non_placeholder(os.getenv("HAIER_SERVER_IP"))
    if configured_host:
        if "://" in configured_host:
            parsed_cfg = urlparse(configured_host)
            configured_host = parsed_cfg.hostname or ""
        if configured_host and (not is_loopback_or_wildcard_host(configured_host) or _allow_loopback_public_url()):
            return configured_host

    default_iface = _detect_default_route_interface()
    candidates = _collect_os_interface_ipv4s()
    selected = _select_best_deployment_ip(candidates, default_route_iface=default_iface)
    if selected:
        return selected

    for probe_target in ("10.255.255.255", "192.168.255.255", "172.16.255.255"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect((probe_target, 80))
                local_ip = sock.getsockname()[0]
                if is_usable_deployment_ipv4(local_ip):
                    return local_ip
        except OSError:
            continue

    return "127.0.0.1"


def rewrite_loopback_url_for_deployment(raw_url: str, *, host_ip: str | None = None) -> str:
    """当环境变量中的 URL 主机为 ``127.0.0.1`` / ``localhost`` / ``0.0.0.0`` 时自动替换为部署服务真实 IP。"""
    cleaned = _clean_non_placeholder(raw_url)
    if not cleaned:
        return ""
    if _allow_loopback_public_url():
        return cleaned.rstrip("/") if cleaned.count("/") <= 2 else cleaned

    parsed = urlparse(cleaned)
    if not parsed.scheme or not is_loopback_or_wildcard_host(parsed.hostname):
        return cleaned.rstrip("/") if not parsed.path or parsed.path == "/" else cleaned

    resolved_ip = host_ip or detect_deployment_host_ip()
    port = parsed.port or _default_gateway_port()
    formatted_host = f"[{resolved_ip}]" if ":" in resolved_ip and not resolved_ip.startswith("[") else resolved_ip
    if (parsed.scheme == "http" and port == 80) or (parsed.scheme == "https" and port == 443):
        netloc = formatted_host
    else:
        netloc = f"{formatted_host}:{port}"

    rebuilt = urlunparse(parsed._replace(netloc=netloc))
    return rebuilt.rstrip("/") if not parsed.path or parsed.path == "/" else rebuilt


def resolve_public_base_url(
    explicit_public_base_url: str | None = None,
    *,
    default_auto: bool = False,
) -> str:
    """解析网关对外公共基地址（如 ``http://192.0.2.10:8001``）。

    - 若调用方通过 Python 参数显式传入非空 *explicit_public_base_url*：除 ``"auto"`` 外原样尊重该显式值，
      以保证单元测试夹具的确定性。
    - 若从环境变量 ``HAIER_AUTH_PUBLIC_BASE_URL`` / ``HAIER_SERVER_IP`` 解析：
      * 配置为 ``"auto"``，或配置了旧版回环地址（如 ``http://127.0.0.1:8001``）且未开启
        ``HAIER_ALLOW_LOOPBACK_PUBLIC_URL=1`` 时，自动升级为 ``http://<部署服务IP>:<GATEWAY_PORT>``；
      * 若 ``HAIER_AUTH_PUBLIC_BASE_URL`` 未设置但设置了 ``HAIER_SERVER_IP`` 或 ``default_auto=True``，
        同样自动构建 ``http://<部署服务IP>:<GATEWAY_PORT>``。
    """
    port = _default_gateway_port()

    if explicit_public_base_url is not None:
        cleaned_explicit = _clean_non_placeholder(explicit_public_base_url)
        if not cleaned_explicit:
            return ""
        if cleaned_explicit.lower() == "auto":
            host_ip = detect_deployment_host_ip()
            return f"http://{host_ip}:{port}"
        return cleaned_explicit.rstrip("/")

    raw_env = _clean_non_placeholder(os.getenv("HAIER_AUTH_PUBLIC_BASE_URL"))
    if raw_env:
        if raw_env.lower() == "auto":
            host_ip = detect_deployment_host_ip()
            return f"http://{host_ip}:{port}"
        return rewrite_loopback_url_for_deployment(raw_env).rstrip("/")

    server_ip_env = _clean_non_placeholder(os.getenv("HAIER_SERVER_IP"))
    if server_ip_env:
        if server_ip_env.startswith(("http://", "https://")):
            return rewrite_loopback_url_for_deployment(server_ip_env).rstrip("/")
        host_ip = detect_deployment_host_ip()
        return f"http://{host_ip}:{port}"

    if default_auto:
        if _allow_loopback_public_url():
            return f"http://127.0.0.1:{port}"
        host_ip = detect_deployment_host_ip()
        return f"http://{host_ip}:{port}"

    return ""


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
    """基于 :class:`InMemoryTokenVault` 的双模海尔政企 CRM 凭证提供器（原生适配海尔 IAMA 与多机部署 IP 识别）。"""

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
        """返回当前生效的认证模式（``card`` 或 ``sso``）。"""
        if self._explicit_auth_mode:
            return "sso" if self._explicit_auth_mode == "sso" else "card"
        env_mode = os.getenv("HAIER_AUTH_MODE", "").strip().lower()
        if env_mode:
            return "sso" if env_mode == "sso" else "card"
        if self.iam_host and self.client_id:
            return "sso"
        return "card"

    def has_explicit_non_loopback_redirect_uri(self) -> bool:
        """判断是否已显式配置了非回环的固定 ``redirect_uri``。"""
        if self._redirect_uri is not None and _clean_non_placeholder(self._redirect_uri):
            return True
        for env_key in ("HAIER_IAM_REDIRECT_URI", "HAIER_SSO_REDIRECT_URI"):
            raw = _clean_non_placeholder(os.getenv(env_key))
            if raw and not is_loopback_or_wildcard_host(urlparse(raw).hostname):
                return True
        return False

    def resolve_authorize_url(self) -> str:
        """解析企业统一身份认证授权跳转端点。"""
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
        """解析授权码换票端点。"""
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
        """解析 OAuth2 授权回调地址 ``redirect_uri``（自动将环境变量中的回环地址升级为部署服务器真实 IP）。"""
        if self._redirect_uri is not None and _clean_non_placeholder(self._redirect_uri):
            explicit_kw = _clean_non_placeholder(self._redirect_uri)
            if explicit_kw.lower() == "auto":
                base = resolve_public_base_url("auto")
                return f"{base}/api/haier-auth/callback"
            return explicit_kw

        env_redirect = _clean_non_placeholder(os.getenv("HAIER_IAM_REDIRECT_URI")) or _clean_non_placeholder(
            os.getenv("HAIER_SSO_REDIRECT_URI")
        )
        if env_redirect:
            if env_redirect.lower() == "auto":
                base = resolve_public_base_url("auto")
                return f"{base}/api/haier-auth/callback"
            return rewrite_loopback_url_for_deployment(env_redirect)

        public_base = resolve_public_base_url(self._public_base_url, default_auto=bool(self.iam_host))
        if public_base:
            return f"{public_base.rstrip('/')}/api/haier-auth/callback"
        return ""

    def build_iam_authorize_redirect_url(
        self,
        *,
        ticket: str,
        redirect_uri: str | None = None,
    ) -> str | None:
        """使用短期内存签名票据 ``ticket`` 构建跳转海尔 IAMA / OAuth2 的完整授权 URL。"""
        authorize_url = self.resolve_authorize_url()
        if not authorize_url:
            return None

        params: dict[str, str] = {
            "response_type": "code",
            "state": ticket,
        }
        cid = self.client_id
        effective_redirect = _clean_non_placeholder(redirect_uri) or self.resolve_redirect_uri()
        if cid:
            params["client_id"] = cid
        if effective_redirect:
            params["redirect_uri"] = effective_redirect

        parsed = urlparse(authorize_url)
        existing_query = f"{parsed.query}&" if parsed.query else ""
        updated = parsed._replace(query=f"{existing_query}{urlencode(params)}")
        return urlunparse(updated)

    def has_silent_exchange_capability(self) -> bool:
        """判断当前是否配置了可发起外部静默换票的钩子或端点（供异步快速路径判断是否需切换工作线程）。"""
        if self.auth_mode != "sso":
            return False
        if self._exchange_fn is not None:
            return True
        exchange_url = _clean_non_placeholder(self._exchange_url) or _clean_non_placeholder(
            os.getenv("HAIER_SSO_TOKEN_EXCHANGE_URL")
        )
        return bool(exchange_url)

    def try_silent_exchange(self, open_id: str) -> SecretToken | None:
        """优先读取内存已有凭证；若未命中且处于 ``sso`` 模式且配置了静默换票端点，则尝试静默换票。"""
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
                    self.vault.put(
                        normalized_open_id,
                        exchanged,
                        ttl_seconds=self.vault.default_ttl_seconds,
                        ignore_jwt_exp=True,
                    )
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
            client = _get_shared_oauth_http_client()
            response = client.post(exchange_url, data=form_payload, headers=headers, timeout=5.0)
            if response.status_code == 401 and cid and csecret:
                basic_payload = {k: v for k, v in form_payload.items() if k not in {"client_id", "client_secret"}}
                response = client.post(
                    exchange_url,
                    data=basic_payload,
                    headers=headers,
                    auth=(cid, csecret),
                    timeout=5.0,
                )
            response.raise_for_status()
            body = response.json()
        except Exception as exc:
            logger.warning("海尔企业 SSO 静默换票失败 open_id=%s (%s)", normalized_open_id, type(exc).__name__)
            return None

        access_token = _extract_access_token_from_body(body)
        if not access_token:
            return None

        try:
            self.vault.put(
                normalized_open_id,
                access_token,
                ttl_seconds=self.vault.default_ttl_seconds,
                ignore_jwt_exp=True,
            )
        except ValueError as exc:
            logger.warning("海尔企业 SSO 静默换票返回凭证校验未通过 open_id=%s (%s)", normalized_open_id, exc)
            return None
        return self.vault.get_secret(normalized_open_id)

    def get_sso_authorize_url(
        self,
        open_id: str,
        pending_request_id: str | None = None,
    ) -> str | None:
        """构建飞书「🔐 点击进行海尔认证」按钮跳转链接（自动解析部署服务器 IP，拒绝回环 ``127.0.0.1``）。"""
        if not isinstance(open_id, str) or not open_id.strip():
            return None
        normalized_open_id = open_id.strip()

        public_base = resolve_public_base_url(self._public_base_url, default_auto=False)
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

        effective_redirect = self.resolve_redirect_uri()
        signed_ticket = issue_haier_auth_ticket(normalized_open_id, pending_request_id)
        if effective_redirect:
            get_auth_ticket_store().pin_redirect_uri(signed_ticket, effective_redirect)
        return self.build_iam_authorize_redirect_url(
            ticket=signed_ticket,
            redirect_uri=effective_redirect or None,
        )

    def exchange_authorization_code(
        self,
        code: str,
        *,
        open_id: str,
        redirect_uri: str | None = None,
    ) -> SecretToken | None:
        """使用海尔 IAMA / OAuth2 授权码（``code``）换取个人访问凭证并写入内存保险箱。

        若传入票据绑定的 *redirect_uri*（由用户浏览器实际访问的网关 Host 派生并固定），
        优先使用该精确 *redirect_uri* 发起换票，保证与授权请求阶段 100% 一致。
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
                    self.vault.put(
                        normalized_open_id,
                        exchanged,
                        ttl_seconds=self.vault.default_ttl_seconds,
                        ignore_jwt_exp=True,
                    )
                    return self.vault.get_secret(normalized_open_id)
            except Exception as exc:
                logger.warning("海尔自定义授权码换票钩子失败 open_id=%s (%s)", normalized_open_id, type(exc).__name__)
            return None

        token_endpoint = self.resolve_token_url()
        if not token_endpoint:
            return None

        cid = self.client_id
        csecret = self.client_secret
        effective_redirect = _clean_non_placeholder(redirect_uri) or self.resolve_redirect_uri()

        payload: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": normalized_code,
        }
        if effective_redirect:
            payload["redirect_uri"] = effective_redirect
        if cid:
            payload["client_id"] = cid
        if csecret:
            payload["client_secret"] = csecret

        headers: dict[str, str] = {"Accept": "application/json"}
        if cid:
            headers["Application-Key"] = cid

        is_haier_iama_code_api = token_endpoint.rstrip("/").endswith("/oauth/token/code")

        try:
            client = _get_shared_oauth_http_client()
            if is_haier_iama_code_api:
                response = client.post(token_endpoint, json=payload, headers=headers, timeout=8.0)
                if response.status_code in {401, 415} and cid and csecret:
                    basic_form = {k: v for k, v in payload.items() if k not in {"client_id", "client_secret"}}
                    response = client.post(
                        token_endpoint,
                        data=basic_form,
                        headers=headers,
                        auth=(cid, csecret),
                        timeout=8.0,
                    )
                elif response.status_code >= 400:
                    response = client.post(token_endpoint, data=payload, headers=headers, timeout=8.0)
            else:
                response = client.post(token_endpoint, data=payload, headers=headers, timeout=8.0)
                if response.status_code == 401 and cid and csecret:
                    basic_form = {k: v for k, v in payload.items() if k not in {"client_id", "client_secret"}}
                    response = client.post(
                        token_endpoint,
                        data=basic_form,
                        headers=headers,
                        auth=(cid, csecret),
                        timeout=8.0,
                    )
                elif response.status_code in {415, 500}:
                    response = client.post(token_endpoint, json=payload, headers=headers, timeout=8.0)

            response.raise_for_status()
            body = response.json()
        except Exception as exc:
            logger.warning("海尔企业 IAM/SSO 授权码换票失败 open_id=%s (%s)", normalized_open_id, type(exc).__name__)
            return None

        access_token = _extract_access_token_from_body(body)
        if not access_token:
            return None

        try:
            self.vault.put(
                normalized_open_id,
                access_token,
                ttl_seconds=self.vault.default_ttl_seconds,
                ignore_jwt_exp=True,
            )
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
