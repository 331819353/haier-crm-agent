"""中国大陆境内公开情报直连检索（``web_search``）与网页正文抓取（``web_fetch``）工具模块。

专为中国大陆服务器部署环境与《战略用户商机智能分析》（``SKILL.md``）五维外部公开情报核验设计：
1. **中国大陆网络直连（默认 ``trust_env=False``）**：绕过本机海外透明代理环境变量，直连中国大陆境内搜索引擎
   （360搜索 ``www.so.com``、必应中国国内版 ``cn.bing.com``、百度搜索 ``www.baidu.com`` 及可选博查国内搜索
   ``api.bochaai.com``），在无海外代理的内网/云服务器环境下稳定运行，彻底替代海外 ``DuckDuckGo`` 与 ``r.jina.ai``。
2. **海外及非大陆站点硬性过滤**：自动剔除 ``wikipedia.org``、``reddit.com``、``bloomberg.com``、``nytimes.com``、
   ``youtube.com``、``x.com``、``r.jina.ai``、``duckduckgo.com`` 等海外域名以及 ``.tw``/``.hk``/``.mo``/``.jp``/
   ``.kr``/``.sg``/``.uk``/``.us`` 等非中国大陆顶级域名与非 ``.cn`` 的外国 ``.gov``/``.mil``/``.edu`` 站点。
3. **国内权威信源加权与口径元数据标注**：依据 ``references/search-keywords.md`` 可信度规则，对 ``.gov.cn``、
   中国政府采购网（``ccgp.gov.cn``）、中国招标投标公共服务平台（``cebpubservice.com``）、巨潮资讯网
   （``cninfo.com.cn``）、沪深北交易所、新华网、人民网等权威渠道优先排序，并附带 ``source_name``（具体中文渠道名）
   与 ``credibility_hint``（``高`` / ``中``），辅助大模型生成规范的 ``> **口径说明：**`` 引用块。
4. **防 SSRF 与中文编码自适应网页抓取**：阻止访问内网/回环/云元数据 IP 及 ``*.haier.net`` 内部系统域名，
   并在每一跳重定向复核海外与内网策略；原生识别 ``UTF-8`` 与 ``GB18030`` / ``GBK`` / ``GB2312`` 编码，
   彻底消除国内政企门户与招投标网站乱码问题。
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import copy
import http.cookiejar
import ipaddress
import json
import logging
import os
import re
import socket
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

import httpx
from bs4 import BeautifulSoup
from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field

from app.haier_crm.live_log import emit_live_log, sanitize_live_log_message

logger = logging.getLogger(__name__)

DEFAULT_CN_SEARCH_MAX_RESULTS = 8
DEFAULT_CN_SEARCH_TIMEOUT_SECONDS = 5.0
DEFAULT_CN_FETCH_TIMEOUT_SECONDS = 8.0
DEFAULT_CN_FETCH_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB 响应体上限
DEFAULT_CN_FETCH_MAX_CHARS = 8000
MAX_REDIRECT_HOPS = 4
ZERO_HIT_ANTI_LOOP_GUIDANCE = (
    "当前关键词未命中境内公开结果，请勿对相近空词反复循环检索，直接基于其他维度或如实标注公开渠道暂无确切披露"
)

_IDNA_DOT_MAP = str.maketrans("\u3002\uff0e\uff61", "...")

_BROWSER_HEADERS: dict[str, str] = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "zh-CN,zh;q=0.9",
}

# 硬性屏蔽的海外网站及搜索引擎自身跳转域名集合
OVERSEAS_BLOCKED_DOMAINS: frozenset[str] = frozenset(
    {
        "wikipedia.org",
        "wiktionary.org",
        "wikidata.org",
        "wikimedia.org",
        "reddit.com",
        "redd.it",
        "quora.com",
        "medium.com",
        "substack.com",
        "youtube.com",
        "youtu.be",
        "twitter.com",
        "x.com",
        "t.co",
        "facebook.com",
        "fb.com",
        "instagram.com",
        "threads.net",
        "linkedin.com",
        "pinterest.com",
        "tiktok.com",
        "telegram.org",
        "t.me",
        "discord.com",
        "whatsapp.com",
        "google.com",
        "googleapis.com",
        "googleusercontent.com",
        "blogspot.com",
        "duckduckgo.com",
        "jina.ai",
        "yahoo.com",
        "bing.com",
        "msn.com",
        "archive.org",
        "bloomberg.com",
        "reuters.com",
        "nytimes.com",
        "wsj.com",
        "ft.com",
        "economist.com",
        "bbc.com",
        "bbc.co.uk",
        "cnn.com",
        "cnbc.com",
        "forbes.com",
        "techcrunch.com",
        "theverge.com",
        "apnews.com",
        "theguardian.com",
        "washingtonpost.com",
        "nikkei.com",
        "scmp.com",
        "dw.com",
        "rfi.fr",
        "voanews.com",
    }
)

# 硬性屏蔽的非中国大陆国家与地区顶级域名后缀
OVERSEAS_BLOCKED_TLD_SUFFIXES: tuple[str, ...] = (
    ".tw",
    ".hk",
    ".mo",
    ".jp",
    ".kr",
    ".sg",
    ".my",
    ".th",
    ".vn",
    ".ph",
    ".id",
    ".in",
    ".uk",
    ".de",
    ".fr",
    ".it",
    ".es",
    ".nl",
    ".ch",
    ".se",
    ".no",
    ".fi",
    ".dk",
    ".pl",
    ".eu",
    ".ru",
    ".ua",
    ".us",
    ".ca",
    ".au",
    ".nz",
    ".br",
    ".mx",
    ".za",
    ".il",
    ".ae",
)

# 禁止通过公开网页抓取工具探测的海尔内部域名后缀（内部数据必须走受个人凭证保护的 opportunity_mcp_query）
_INTERNAL_RESTRICTED_DOMAINS: tuple[str, ...] = (
    "haier.net",
    "localhost",
    "metadata.google.internal",
)

_BENCHMARK_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")
_CGNAT_METADATA_NET = ipaddress.ip_network("100.64.0.0/10")

# 国内权威域名精确识别与加权规则：(域名后缀, 中文渠道名, 可信度评级, 权重分)
_AUTHORITY_SOURCE_RULES: tuple[tuple[str, str, str, int], ...] = (
    ("ccgp.gov.cn", "中国政府采购网", "高", 62),
    ("cebpubservice.com", "中国招标投标公共服务平台", "高", 62),
    ("ggzy.gov.cn", "全国公共资源交易平台", "高", 60),
    ("cninfo.com.cn", "巨潮资讯网（上市公司官方披露）", "高", 60),
    ("sse.com.cn", "上海证券交易所官网", "高", 60),
    ("szse.cn", "深圳证券交易所官网", "高", 60),
    ("bse.cn", "北京证券交易所官网", "高", 60),
    ("www.gov.cn", "中国政府网", "高", 58),
    ("ndrc.gov.cn", "国家发展和改革委员会官网", "高", 58),
    ("miit.gov.cn", "工业和信息化部官网", "高", 58),
    ("sasac.gov.cn", "国务院国资委官网", "高", 58),
    ("mof.gov.cn", "财政部官网", "高", 58),
    ("moe.gov.cn", "教育部官网", "高", 58),
    ("nhc.gov.cn", "国家卫生健康委员会官网", "高", 58),
    ("nea.gov.cn", "国家能源局官网", "高", 58),
    ("mot.gov.cn", "交通运输部官网", "高", 58),
    ("mohurd.gov.cn", "住房和城乡建设部官网", "高", 58),
    (".gov.cn", "中国政府网/地方政府官网", "高", 55),
    ("xinhuanet.com", "新华网", "高", 52),
    ("news.cn", "新华网", "高", 52),
    ("people.com.cn", "人民网", "高", 52),
    ("cctv.com", "央视网", "高", 50),
    ("cnr.cn", "央广网", "高", 50),
    ("ce.cn", "中国经济网", "高", 50),
    ("chinanews.com.cn", "中国新闻网", "高", 50),
    ("chinadaily.com.cn", "中国日报网", "高", 48),
    ("stdaily.com", "中国科技网（科技日报）", "高", 48),
    ("sgcc.com.cn", "国家电网官方网站", "高", 50),
    ("haier.com", "海尔集团官方网站", "高", 48),
    (".edu.cn", "国内高校官方网站", "高", 46),
    ("stcn.com", "证券时报网", "中", 36),
    ("cnstock.com", "中国证券网（上海证券报）", "中", 36),
    ("cs.com.cn", "中证网（中国证券报）", "中", 36),
    ("zqrb.cn", "证券日报网", "中", 35),
    ("yicai.com", "第一财经", "中", 34),
    ("cls.cn", "财联社", "中", 34),
    ("thepaper.cn", "澎湃新闻", "中", 33),
    ("caixin.com", "财新网", "中", 33),
    ("21jingji.com", "21世纪经济报道", "中", 33),
    ("eeo.com.cn", "经济观察网", "中", 32),
    ("nbd.com.cn", "每日经济新闻", "中", 32),
    ("eastmoney.com", "东方财富网", "中", 30),
    ("sina.com.cn", "新浪财经/新浪网", "中", 28),
    ("10jqka.com.cn", "同花顺财经", "中", 28),
    ("caijing.com.cn", "财经网", "中", 28),
    ("jiemian.com", "界面新闻", "中", 28),
    ("bjnews.com.cn", "新京报网", "中", 28),
    ("chinabidding.com", "中国采购与招标网", "中", 28),
    ("chinabidding.cn", "中国采购与招标网", "中", 28),
    ("okcis.cn", "招标采购导航网", "中", 27),
    ("bidnews.cn", "全国招标信息网", "中", 26),
    ("qianlima.com", "千里马招标网", "中", 25),
    ("zgdlzb.org.cn", "中国电力招标网", "中", 25),
    ("dlztb.com", "电力招投标网", "中", 24),
    ("baike.baidu.com", "百度百科", "中", 22),
    ("qq.com", "腾讯新闻", "中", 22),
    ("163.com", "网易新闻", "中", 22),
    ("sohu.com", "搜狐资讯", "中", 20),
    ("ifeng.com", "凤凰网资讯", "中", 20),
    ("36kr.com", "36氪", "中", 20),
    ("chinaz.com", "站长之家产业资讯", "中", 18),
)

SearchProviderOverride = Callable[[str, int], list[dict[str, Any]]]
_SEARCH_PROVIDER_OVERRIDE: SearchProviderOverride | None = None

# ============================================================================
# 高并发基础设施：双层无死锁专用线程池 + 线程安全无状态 HTTP 连接池 + 瞬时同词检索合并（Singleflight）
# ============================================================================
# 外层工具调度池（承载 10+ 并发用户的并行 web_search / web_fetch 调用，隔离主事件循环与飞书卡片线程）
_CN_WEB_TOOL_WORKERS = max(32, min(int(os.getenv("HAIER_CN_WEB_TOOL_WORKERS", "36") or "36"), 128))
_CN_WEB_TOOL_EXECUTOR = ThreadPoolExecutor(
    max_workers=_CN_WEB_TOOL_WORKERS,
    thread_name_prefix="haier-cn-tool",
)
# 内层多搜索引擎扇出子线程池（独立于外层池，彻底杜绝外层占满等待内层导致的线程池饥饿死锁，消除每次检索新建线程开销）
_CN_SEARCH_ENGINE_WORKERS = max(72, _CN_WEB_TOOL_WORKERS * 3)
_CN_SEARCH_ENGINE_EXECUTOR = ThreadPoolExecutor(
    max_workers=_CN_SEARCH_ENGINE_WORKERS,
    thread_name_prefix="haier-cn-engine",
)

_CN_HTTP_POOL_LIMITS = httpx.Limits(
    max_connections=160,
    max_keepalive_connections=64,
    keepalive_expiry=30.0,
)
_CN_SHARED_CLIENTS_LOCK = threading.Lock()
_CN_SHARED_CLIENTS: dict[tuple[bool, bool], httpx.Client] = {}

_CN_SEARCH_CACHE_TTL_SECONDS = 30.0
_CN_SEARCH_CACHE_MAX_ENTRIES = 256


@dataclass
class _InFlightCnSearch:
    event: threading.Event = field(default_factory=threading.Event)
    payload: dict[str, Any] | None = None
    top_domains: str = ""
    top_sources: list[str] = field(default_factory=list)
    overseas_blocked: int = 0
    error: BaseException | None = None


_CN_SEARCH_COALESCE_LOCK = threading.Lock()
_CN_SEARCH_CACHE: OrderedDict[tuple[str, int, bool], tuple[float, dict[str, Any], str, list[str], int]] = OrderedDict()
_CN_SEARCH_INFLIGHT: dict[tuple[str, int, bool], _InFlightCnSearch] = {}


def _build_stateless_cookie_jar() -> http.cookiejar.CookieJar:
    """构建拒绝落盘与驻留响应 Set-Cookie 的无状态 CookieJar，防止长连接池内存增长或跨请求串扰。"""
    policy = http.cookiejar.DefaultCookiePolicy(allowed_domains=[])
    return http.cookiejar.CookieJar(policy=policy)


def _get_shared_cn_http_client(*, follow_redirects: bool) -> httpx.Client:
    """获取按 (trust_env, follow_redirects) 复用的线程安全长连接 httpx.Client。"""
    key = (should_use_env_proxy_for_cn_web(), follow_redirects)
    client = _CN_SHARED_CLIENTS.get(key)
    if client is not None and not client.is_closed:
        return client
    with _CN_SHARED_CLIENTS_LOCK:
        client = _CN_SHARED_CLIENTS.get(key)
        if client is None or client.is_closed:
            client = httpx.Client(
                timeout=httpx.Timeout(connect=5.0, read=DEFAULT_CN_FETCH_TIMEOUT_SECONDS, write=5.0, pool=15.0),
                trust_env=key[0],
                follow_redirects=follow_redirects,
                headers=_BROWSER_HEADERS,
                limits=_CN_HTTP_POOL_LIMITS,
                cookies=_build_stateless_cookie_jar(),
            )
            _CN_SHARED_CLIENTS[key] = client
        return client


def clear_cn_search_cache() -> None:
    """清空短时公开检索缓存（供测试或运维重置使用）。"""
    with _CN_SEARCH_COALESCE_LOCK:
        _CN_SEARCH_CACHE.clear()


def set_cn_search_provider_override(fn: SearchProviderOverride | None) -> None:
    """供单元测试注入确定性候选检索结果（生产环境保持 ``None``）。"""
    global _SEARCH_PROVIDER_OVERRIDE
    _SEARCH_PROVIDER_OVERRIDE = fn
    clear_cn_search_cache()


def should_use_env_proxy_for_cn_web() -> bool:
    """判断是否使用系统环境变量代理（默认 ``False`` 直连中国大陆网络）。"""
    flag = os.getenv("HAIER_CN_WEB_USE_ENV_PROXY", "").strip().lower()
    return flag in {"1", "true", "yes", "on"}


def normalize_hostname(url_or_host: str) -> str:
    """从 URL 或主机字符串提取规范化的小写域名。"""
    if not isinstance(url_or_host, str) or not url_or_host.strip():
        return ""
    raw = url_or_host.strip()
    if "://" in raw:
        try:
            host = urlparse(raw).hostname or ""
        except ValueError:
            return ""
    else:
        host = raw.split("/", 1)[0].split(":", 1)[0]
    return host.translate(_IDNA_DOT_MAP).strip().strip("[]").rstrip(".").lower()


def is_overseas_or_blocked_domain(url_or_host: str) -> bool:
    """判断给定 URL 或域名是否属于被硬性拦截的海外网站或非中国大陆地区域名。"""
    host = normalize_hostname(url_or_host)
    if not host:
        return True

    for blocked in OVERSEAS_BLOCKED_DOMAINS:
        if host == blocked or host.endswith(f".{blocked}"):
            return True

    # 屏蔽 google.* / yahoo.* / bbc.* 等多国后缀变体（例如 google.com.hk、google.co.jp、bbc.co.uk）
    if re.search(r"(?:^|\.)(?:google|yahoo|bbc|duckduckgo|wikipedia|wikimedia|reddit|nytimes|bloomberg)\.", host):
        return True

    for suffix in OVERSEAS_BLOCKED_TLD_SUFFIXES:
        if host.endswith(suffix):
            return True

    # 外国政府/军方/高校顶级域名（非 .gov.cn / .edu.cn / .mil.cn）一律拦截
    if host.endswith((".gov", ".mil", ".edu")):
        return True

    return False


def is_internal_restricted_domain(url_or_host: str) -> bool:
    """判断域名是否为禁止公开抓取器触达的内网或海尔内部域名（如 ``*.haier.net``）。"""
    host = normalize_hostname(url_or_host)
    if not host:
        return True
    for restricted in _INTERNAL_RESTRICTED_DOMAINS:
        if host == restricted or host.endswith(f".{restricted}"):
            return True
    if host.endswith((".local", ".internal", ".lan", ".intra", ".corp")):
        return True
    return False


def is_private_or_ssrf_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_tun_fake_ip_for_domain: bool = False,
) -> bool:
    """判断 IP 地址是否属于回环、内网、链路本地、云元数据或保留地址段。

    当客户端本机启用了透明网关 Fake-IP DNS（如 macOS ``utun`` 返回 ``198.18.0.0/15``）时：
    - 若用户直接请求字面量 ``http://198.18.x.x/...``（``allow_tun_fake_ip_for_domain=False``），一律拒绝；
    - 若为通过了非内部域名校验（排除 ``*.haier.net``/``localhost``）与非海外域名校验的中国大陆公开域名，
      允许透明网关 ``198.18.0.0/15`` 虚拟解析结果通过，同时继续严格拦截一切 ``127.0.0.0/8``、``10.0.0.0/8``、
      ``172.16.0.0/12``、``192.168.0.0/16``、``169.254.0.0/16`` 与 ``100.64.0.0/10`` 内网/元数据重绑定。
    """
    if isinstance(addr, ipaddress.IPv6Address):
        mapped = addr.ipv4_mapped or addr.sixtofour
        if mapped is not None:
            return is_private_or_ssrf_ip(mapped, allow_tun_fake_ip_for_domain=allow_tun_fake_ip_for_domain)
    if isinstance(addr, ipaddress.IPv4Address) and addr in _BENCHMARK_FAKE_IP_NET:
        return not allow_tun_fake_ip_for_domain
    if (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_METADATA_NET:
        return True
    return False


def _default_dns_resolver(hostname: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    resolved: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    try:
        infos = socket.getaddrinfo(hostname, None)
    except (socket.gaierror, UnicodeError, OSError):
        return resolved
    for info in infos:
        raw_ip = info[4][0]
        try:
            resolved.append(ipaddress.ip_address(raw_ip))
        except ValueError:
            continue
    return resolved


def validate_cn_public_fetch_target(
    url: str,
    *,
    resolver: Callable[[str], list[ipaddress.IPv4Address | ipaddress.IPv6Address]] | None = None,
) -> str | None:
    """校验待抓取的网页 URL 是否符合中国大陆境内公开网站合规策略与防 SSRF 安全要求。

    若校验通过返回 ``None``；若被拦截则返回简体中文错误提示字符串。
    """
    if not isinstance(url, str) or not url.strip():
        return "错误：网页地址不能为空，请传入完整的 http:// 或 https:// 网址。"

    cleaned = url.strip()
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return "错误：网页地址格式非法，无法解析。"

    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return "错误：仅支持抓取 http:// 或 https:// 协议的公开网页。"
    if parsed.username is not None or parsed.password is not None:
        return "错误：禁止抓取包含内嵌账号密码信息的网址。"

    host = normalize_hostname(cleaned)
    if not host:
        return "错误：无法解析目标网站域名。"

    if is_internal_restricted_domain(host):
        return f"错误：已按防内网探测（SSRF）安全策略拦截内部或本地域名访问（{host}）。海尔内部商机数据请仅通过 opportunity_mcp_query 工具获取。"

    if is_overseas_or_blocked_domain(host):
        return f"错误：已按合规策略拦截海外网站访问（{host}），请仅抓取中国大陆境内公开权威网站。"

    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if is_private_or_ssrf_ip(literal_ip):
            return f"错误：已按防 SSRF 安全策略拒绝访问内网、回环或保留 IP 地址（{literal_ip}）。"
        return None

    dns_fn = resolver or _default_dns_resolver
    addrs = dns_fn(host)
    if not addrs:
        return f"错误：无法解析目标网站域名（{host}）的公网地址。"
    for addr in addrs:
        if is_private_or_ssrf_ip(addr, allow_tun_fake_ip_for_domain=True):
            return f"错误：已按防 SSRF 安全策略拒绝连接解析至内网或保留地址的域名（{host} -> {addr}）。"
    return None


def classify_cn_source(url: str, title: str = "") -> tuple[str, str, int]:
    """根据域名与标题识别国内中文渠道名、可信度参考评级（``高`` / ``中``）及权威度排序加分。"""
    host = normalize_hostname(url)
    if not host:
        return ("未知渠道", "中", 0)

    for suffix, source_name, credibility, boost in _AUTHORITY_SOURCE_RULES:
        if suffix.startswith("."):
            if host.endswith(suffix) or host == suffix.lstrip("."):
                # 若标题提取出了明确的政府部门/厅局名称，进一步细化渠道名
                if suffix == ".gov.cn" and title:
                    gov_match = re.search(r"([\u4e00-\u9fa5]{2,14}(?:人民政府|发改委|发展和改革委员会|工信厅|工业和信息化局|卫健委|教育局|财政厅|财政局|国资委|数据局|公共资源交易中心))", title)
                    if gov_match:
                        return (f"{gov_match.group(1)}官网（{host}）", "高", boost)
                return (source_name, credibility, boost)
        elif host == suffix or host.endswith(f".{suffix}"):
            return (source_name, credibility, boost)

    if any(kw in host for kw in ("ggzy", "zfcg")):
        return (f"国内政府采购与公共资源平台（{host}）", "高", 48)

    if host.endswith((".com.cn", ".org.cn", ".net.cn", ".ac.cn", ".cn")):
        return (f"国内公开网站（{host}）", "中", 18)

    return (f"国内网络公开资讯（{host}）", "中", 12)


def _clean_whitespace(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def _short_url(raw_url: str, *, max_chars: int = 110) -> str:
    return sanitize_live_log_message(raw_url, max_chars=max_chars)


def _unwrap_so_redirect_url(href: str, data_mdurl: str | None) -> str:
    """提取 360 搜索结果中的真实目标网页地址。"""
    if isinstance(data_mdurl, str) and data_mdurl.strip().startswith(("http://", "https://")):
        return data_mdurl.strip()
    if not isinstance(href, str) or not href.strip():
        return ""
    cleaned = href.strip()
    if "so.com/link" in cleaned and "?" in cleaned:
        qs = parse_qs(urlparse(cleaned).query)
        target = (qs.get("url") or qs.get("u") or [""])[0]
        if target.startswith(("http://", "https://")):
            return target
        return ""
    if cleaned.startswith(("http://", "https://")) and "so.com/" not in cleaned:
        return cleaned
    return ""


def _search_360_so(query: str, max_items: int, *, timeout: float) -> list[dict[str, Any]]:
    """通过 360 搜索国内版（``https://www.so.com/s``）直连检索国内公开网页。"""
    results: list[dict[str, Any]] = []
    t0 = time.perf_counter()
    endpoint = "https://www.so.com/s"
    params = {"q": query}
    req_url = _short_url(str(httpx.URL(endpoint, params=params)))
    try:
        client = _get_shared_cn_http_client(follow_redirects=True)
        resp = client.get(endpoint, params=params, headers=_BROWSER_HEADERS, timeout=timeout)
        resp.raise_for_status()
        # 若触发反爬校验页则立即安静跳过，绝不绕过或重试验证码
        if "验证码" in resp.text[:1500] and "res-list" not in resp.text:
            ms = int(round((time.perf_counter() - t0) * 1000))
            emit_live_log("cn_search", f"请求 360搜索 GET {req_url} -> HTTP {resp.status_code} 触发验证页跳过 原始命中=0条 ({ms}ms)")
            return []
    except Exception as exc:
        ms = int(round((time.perf_counter() - t0) * 1000))
        status_desc = f"HTTP {exc.response.status_code}" if isinstance(exc, httpx.HTTPStatusError) else type(exc).__name__
        emit_live_log("cn_search", f"请求 360搜索 GET {req_url} -> {status_desc} ({ms}ms)")
        raise

    soup = BeautifulSoup(resp.text, "html.parser")
    for li in soup.select("li.res-list"):
        a_tag = li.select_one("h3 a")
        if a_tag is None:
            continue
        real_url = _unwrap_so_redirect_url(str(a_tag.get("href") or ""), a_tag.get("data-mdurl"))
        if not real_url:
            continue
        title = _clean_whitespace(a_tag.get_text(" ", strip=True))
        if not title:
            continue
        desc_node = li.select_one(".res-desc, .res-rich, p.res-desc, .cont")
        if desc_node is not None:
            snippet = _clean_whitespace(desc_node.get_text(" ", strip=True))
        else:
            raw_li_text = _clean_whitespace(li.get_text(" ", strip=True))
            snippet = raw_li_text.replace(title, "", 1).strip(" -·")
        results.append(
            {
                "title": title,
                "url": real_url,
                "content": snippet[:360],
                "engine": "360搜索",
            }
        )
        if len(results) >= max_items:
            break
    ms = int(round((time.perf_counter() - t0) * 1000))
    emit_live_log("cn_search", f"请求 360搜索 GET {req_url} -> HTTP {resp.status_code} 原始命中={len(results)}条 ({ms}ms)")
    return results


def _search_bing_cn(query: str, max_items: int, *, timeout: float) -> list[dict[str, Any]]:
    """通过必应中国国内版（``https://cn.bing.com/search``）直连检索中文网页。"""
    results: list[dict[str, Any]] = []
    t0 = time.perf_counter()
    endpoint = "https://cn.bing.com/search"
    params = {
        "q": query,
        "ensearch": "0",
        "cc": "CN",
        "mkt": "zh-CN",
        "setlang": "zh-hans",
    }
    req_url = _short_url(str(httpx.URL(endpoint, params=params)))
    headers = {
        **_BROWSER_HEADERS,
        "Cookie": "SRCHHPGUSR=SRCHLANG=zh-Hans; _EDGE_S=mkt=zh-cn",
    }
    try:
        client = _get_shared_cn_http_client(follow_redirects=True)
        resp = client.get(endpoint, params=params, headers=headers, timeout=timeout)
        resp.raise_for_status()
    except Exception as exc:
        ms = int(round((time.perf_counter() - t0) * 1000))
        status_desc = f"HTTP {exc.response.status_code}" if isinstance(exc, httpx.HTTPStatusError) else type(exc).__name__
        emit_live_log("cn_search", f"请求 必应中国 GET {req_url} -> {status_desc} ({ms}ms)")
        raise

    soup = BeautifulSoup(resp.text, "html.parser")
    for li in soup.select("li.b_algo"):
        a_tag = li.select_one("h2 a")
        if a_tag is None:
            continue
        href = str(a_tag.get("href") or "").strip()
        if not href.startswith(("http://", "https://")):
            continue
        title = _clean_whitespace(a_tag.get_text(" ", strip=True))
        if not title:
            continue
        p_tag = li.select_one(".b_caption p") or li.select_one("p")
        snippet = _clean_whitespace(p_tag.get_text(" ", strip=True)) if p_tag else ""
        snippet = re.sub(r"\s*…\s*阅读更多$", "…", snippet)
        results.append(
            {
                "title": title,
                "url": href,
                "content": snippet[:360],
                "engine": "必应中国",
            }
        )
        if len(results) >= max_items:
            break
    ms = int(round((time.perf_counter() - t0) * 1000))
    emit_live_log("cn_search", f"请求 必应中国 GET {req_url} -> HTTP {resp.status_code} 原始命中={len(results)}条 ({ms}ms)")
    return results


def _search_baidu_cn(query: str, max_items: int, *, timeout: float) -> list[dict[str, Any]]:
    """通过百度搜索（``https://www.baidu.com/s``）直连检索中文网页；若遇安全验证页则立即跳过。"""
    results: list[dict[str, Any]] = []
    t0 = time.perf_counter()
    endpoint = "https://www.baidu.com/s"
    params = {"wd": query, "rn": str(max(10, max_items)), "ie": "utf-8"}
    req_url = _short_url(str(httpx.URL(endpoint, params=params)))
    try:
        client = _get_shared_cn_http_client(follow_redirects=True)
        resp = client.get(endpoint, params=params, headers=_BROWSER_HEADERS, timeout=timeout)
        resp.raise_for_status()
        final_host = normalize_hostname(str(resp.url))
        if any(gate in str(resp.url) or gate in final_host for gate in ("seccaptcha", "wappass.baidu.com", "bioc-static")):
            ms = int(round((time.perf_counter() - t0) * 1000))
            emit_live_log("cn_search", f"请求 百度搜索 GET {req_url} -> HTTP {resp.status_code} 触发安全验证页跳过 原始命中=0条 ({ms}ms)")
            return []

        soup = BeautifulSoup(resp.text, "html.parser")
        unresolved_links: list[tuple[int, str]] = []
        for item in soup.select("div.result, div.c-container"):
            a_tag = item.select_one("h3 a")
            if a_tag is None:
                continue
            title = _clean_whitespace(a_tag.get_text(" ", strip=True))
            if not title:
                continue
            direct_mu = str(item.get("mu") or "").strip()
            href = str(a_tag.get("href") or "").strip()
            desc_el = item.select_one(".c-abstract, .content-right_8Zs40, span.content-right_8Zs40")
            snippet = _clean_whitespace(desc_el.get_text(" ", strip=True)) if desc_el else ""

            if direct_mu.startswith(("http://", "https://")):
                results.append({"title": title, "url": direct_mu, "content": snippet[:360], "engine": "百度搜索"})
            elif href.startswith(("http://", "https://")) and "baidu.com/link" in href and len(unresolved_links) < 5:
                idx = len(results)
                results.append({"title": title, "url": "", "content": snippet[:360], "engine": "百度搜索"})
                unresolved_links.append((idx, href))
            if len(results) >= max_items:
                break

        hop_client = _get_shared_cn_http_client(follow_redirects=False)
        for idx, link_url in unresolved_links:
            try:
                hop = hop_client.get(link_url, headers=_BROWSER_HEADERS, timeout=2.5)
                loc = (hop.headers.get("location") or "").strip()
                if loc.startswith(("http://", "https://")):
                    results[idx]["url"] = loc
            except Exception:
                continue
    except Exception as exc:
        ms = int(round((time.perf_counter() - t0) * 1000))
        status_desc = f"HTTP {exc.response.status_code}" if isinstance(exc, httpx.HTTPStatusError) else type(exc).__name__
        emit_live_log("cn_search", f"请求 百度搜索 GET {req_url} -> {status_desc} ({ms}ms)")
        raise

    valid_results = [r for r in results if r.get("url")]
    ms = int(round((time.perf_counter() - t0) * 1000))
    emit_live_log("cn_search", f"请求 百度搜索 GET {req_url} -> HTTP {resp.status_code} 原始命中={len(valid_results)}条 ({ms}ms)")
    return valid_results


def _search_bocha_cn(query: str, max_items: int, *, api_key: str, timeout: float) -> list[dict[str, Any]]:
    """可选：当配置 ``BOCHA_API_KEY`` 时调用博查国内 AI 搜索接口（``https://api.bochaai.com/v1/web-search``）。"""
    t0 = time.perf_counter()
    endpoint = "https://api.bochaai.com/v1/web-search"
    try:
        client = _get_shared_cn_http_client(follow_redirects=True)
        resp = client.post(
            endpoint,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={"query": query, "summary": True, "count": max(8, max_items)},
            timeout=timeout,
        )
        resp.raise_for_status()
        body = resp.json()
    except Exception as exc:
        ms = int(round((time.perf_counter() - t0) * 1000))
        status_desc = f"HTTP {exc.response.status_code}" if isinstance(exc, httpx.HTTPStatusError) else type(exc).__name__
        emit_live_log("cn_search", f"请求 博查国内搜索 POST {endpoint} -> {status_desc} ({ms}ms)")
        raise

    web_pages = (((body.get("data") or {}).get("webPages") or {}).get("value")) if isinstance(body, dict) else None
    if not isinstance(web_pages, list):
        ms = int(round((time.perf_counter() - t0) * 1000))
        emit_live_log("cn_search", f"请求 博查国内搜索 POST {endpoint} -> HTTP {resp.status_code} 原始命中=0条 ({ms}ms)")
        return []
    items: list[dict[str, Any]] = []
    for entry in web_pages:
        if not isinstance(entry, dict):
            continue
        url = str(entry.get("url") or "").strip()
        title = _clean_whitespace(str(entry.get("name") or ""))
        snippet = _clean_whitespace(str(entry.get("summary") or entry.get("snippet") or ""))
        if url.startswith(("http://", "https://")) and title:
            items.append({"title": title, "url": url, "content": snippet[:400], "engine": "博查国内搜索"})
    ms = int(round((time.perf_counter() - t0) * 1000))
    emit_live_log("cn_search", f"请求 博查国内搜索 POST {endpoint} -> HTTP {resp.status_code} 原始命中={len(items)}条 ({ms}ms)")
    return items


def _filter_and_rank_cn_results_with_stats(
    raw_results: list[dict[str, Any]],
    *,
    max_results: int = DEFAULT_CN_SEARCH_MAX_RESULTS,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """过滤海外/内网受限域名，去重排序并返回 ``(排序结果列表, 过滤统计字典)``。"""
    deduped: list[tuple[int, int, dict[str, Any]]] = []
    seen_urls: set[str] = set()
    overseas_blocked = 0
    internal_blocked = 0
    duplicate_skipped = 0

    for idx, item in enumerate(raw_results):
        if not isinstance(item, dict):
            continue
        raw_url = str(item.get("url") or item.get("href") or item.get("link") or "").strip()
        if not raw_url.startswith(("http://", "https://")):
            continue
        try:
            parsed = urlparse(raw_url)
        except ValueError:
            continue
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            continue

        host = normalize_hostname(raw_url)
        if not host:
            continue
        if is_internal_restricted_domain(host):
            internal_blocked += 1
            continue
        if is_overseas_or_blocked_domain(host):
            overseas_blocked += 1
            continue

        try:
            ip_lit = ipaddress.ip_address(host)
            if is_private_or_ssrf_ip(ip_lit):
                internal_blocked += 1
                continue
        except ValueError:
            pass

        canonical_url = raw_url.split("#", 1)[0].rstrip("/")
        if canonical_url in seen_urls:
            duplicate_skipped += 1
            continue
        seen_urls.add(canonical_url)

        title = _clean_whitespace(str(item.get("title") or ""))[:140]
        snippet = _clean_whitespace(str(item.get("content") or item.get("snippet") or item.get("body") or ""))[:280]
        engine = str(item.get("engine") or "国内搜索引擎")
        source_name, credibility_hint, boost_score = classify_cn_source(raw_url, title)

        enriched = {
            "title": title or host,
            "url": raw_url,
            "domain": host,
            "source_name": source_name,
            "credibility_hint": credibility_hint,
            "engine": engine,
            "content": snippet,
        }
        deduped.append((boost_score, -idx, enriched))

    deduped.sort(key=lambda entry: (entry[0], entry[1]), reverse=True)
    limit = max(1, min(int(max_results or DEFAULT_CN_SEARCH_MAX_RESULTS), 20))
    ranked = [entry[2] for entry in deduped[:limit]]
    stats = {
        "raw_total": len(raw_results),
        "overseas_blocked": overseas_blocked,
        "internal_blocked": internal_blocked,
        "duplicate_skipped": duplicate_skipped,
        "kept": len(ranked),
    }
    return ranked, stats


def filter_and_rank_cn_results(
    raw_results: list[dict[str, Any]],
    *,
    max_results: int = DEFAULT_CN_SEARCH_MAX_RESULTS,
) -> list[dict[str, Any]]:
    """过滤海外/内网受限域名，去重并按中国大陆权威渠道优先级排序与标注口径元数据。"""
    ranked, _ = _filter_and_rank_cn_results_with_stats(raw_results, max_results=max_results)
    return ranked


def search_cn_web(
    query: str,
    *,
    max_results: int = DEFAULT_CN_SEARCH_MAX_RESULTS,
    timeout: float = DEFAULT_CN_SEARCH_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """执行中国大陆境内多引擎并发检索，返回带渠道名与可信度评级的结构化字典。"""
    cleaned_query = _clean_whitespace(query)
    if not cleaned_query:
        return {"query": "", "region": "CN-Mainland", "total_results": 0, "results": [], "error": "检索关键词不能为空"}

    limit = max(1, min(int(max_results or DEFAULT_CN_SEARCH_MAX_RESULTS), 20))
    per_engine_cap = max(10, limit + 4)

    if _SEARCH_PROVIDER_OVERRIDE is not None:
        t0 = time.perf_counter()
        raw_candidates = _SEARCH_PROVIDER_OVERRIDE(cleaned_query, per_engine_cap)
        ms = int(round((time.perf_counter() - t0) * 1000))
        emit_live_log(
            "cn_search",
            f"请求 注入检索源 GET query={cleaned_query!r} -> HTTP 200 原始命中={len(raw_candidates)}条 ({ms}ms)",
        )
        ranked, stats = _filter_and_rank_cn_results_with_stats(raw_candidates, max_results=limit)
        top_domains = ", ".join(list(dict.fromkeys(r["domain"] for r in ranked))[:6])
        top_sources = list(dict.fromkeys(str(r.get("source_name") or r["domain"]) for r in ranked))[:6]
        emit_live_log(
            "cn_search",
            f"过滤完成 -> 保留境内={len(ranked)}条 拦截海外={stats['overseas_blocked']}条 域名=[{top_domains}]",
            meta={
                "kind": "cn_search_summary",
                "query": cleaned_query,
                "kept_count": len(ranked),
                "sources": top_sources,
            },
        )
        override_payload: dict[str, Any] = {
            "query": cleaned_query,
            "region": "CN-Mainland",
            "total_results": len(ranked),
            "results": ranked,
        }
        if not ranked:
            override_payload["guidance"] = ZERO_HIT_ANTI_LOOP_GUIDANCE
        return override_payload

    bocha_key = os.getenv("BOCHA_API_KEY", "").strip()
    has_bocha = bool(bocha_key and not (bocha_key.startswith("<") and bocha_key.endswith(">")))
    cache_key = (cleaned_query, limit, has_bocha)

    # 高并发短时缓存与 Singleflight 同词合并：避免 10 人同时研判同一客户时向外部搜索引擎瞬时重复发射数十次同词请求
    now_mono = time.monotonic()
    inflight_entry: _InFlightCnSearch | None = None
    is_leader = False
    with _CN_SEARCH_COALESCE_LOCK:
        cached = _CN_SEARCH_CACHE.get(cache_key)
        if cached is not None:
            expires_at, cached_payload, cached_domains, cached_sources, cached_overseas = cached
            if expires_at > now_mono:
                _CN_SEARCH_CACHE.move_to_end(cache_key)
                kept_cnt = int(cached_payload.get("total_results") or 0)
                emit_live_log(
                    "cn_search",
                    f"并发高速缓存命中 query={cleaned_query!r} -> 保留境内={kept_cnt}条 域名=[{cached_domains}] (0ms)",
                    meta={
                        "kind": "cn_search_summary",
                        "query": cleaned_query,
                        "kept_count": kept_cnt,
                        "sources": list(cached_sources),
                    },
                )
                return copy.deepcopy(cached_payload)
            _CN_SEARCH_CACHE.pop(cache_key, None)

        inflight_entry = _CN_SEARCH_INFLIGHT.get(cache_key)
        if inflight_entry is None:
            inflight_entry = _InFlightCnSearch()
            _CN_SEARCH_INFLIGHT[cache_key] = inflight_entry
            is_leader = True

    if not is_leader:
        assert inflight_entry is not None
        wait_t0 = time.perf_counter()
        if inflight_entry.event.wait(timeout=max(timeout + 2.0, 7.0)) and inflight_entry.payload is not None:
            wait_ms = int(round((time.perf_counter() - wait_t0) * 1000))
            kept_cnt = int(inflight_entry.payload.get("total_results") or 0)
            emit_live_log(
                "cn_search",
                f"并发同词检索合并命中 query={cleaned_query!r} -> 保留境内={kept_cnt}条 拦截海外={inflight_entry.overseas_blocked}条 域名=[{inflight_entry.top_domains}] ({wait_ms}ms)",
                meta={
                    "kind": "cn_search_summary",
                    "query": cleaned_query,
                    "kept_count": kept_cnt,
                    "sources": list(inflight_entry.top_sources),
                },
            )
            return copy.deepcopy(inflight_entry.payload)

    try:
        tasks: list[tuple[str, Callable[[], list[dict[str, Any]]]]] = []
        if has_bocha:
            tasks.append(("博查国内搜索", lambda: _search_bocha_cn(cleaned_query, per_engine_cap, api_key=bocha_key, timeout=timeout)))

        tasks.extend(
            [
                ("360搜索", lambda: _search_360_so(cleaned_query, per_engine_cap, timeout=min(timeout, 5.0))),
                ("必应中国", lambda: _search_bing_cn(cleaned_query, per_engine_cap, timeout=min(timeout, 5.0))),
                ("百度搜索", lambda: _search_baidu_cn(cleaned_query, per_engine_cap, timeout=min(timeout, 4.5))),
            ]
        )

        combined_raw: list[dict[str, Any]] = []
        errors: list[str] = []

        # 复用全局长生命周期搜索引擎子线程池（并使用 copy_context().run 继承当前会话 thread_id ContextVar）
        future_to_name = {
            _CN_SEARCH_ENGINE_EXECUTOR.submit(contextvars.copy_context().run, fn): name
            for name, fn in tasks
        }
        for fut in as_completed(future_to_name):
            eng_name = future_to_name[fut]
            try:
                engine_items = fut.result()
                if engine_items:
                    combined_raw.extend(engine_items)
            except Exception as exc:
                errors.append(f"{eng_name}:{type(exc).__name__}")
                logger.debug("国内搜索引擎 %s 检索异常 (%s)", eng_name, type(exc).__name__)

        ranked, stats = _filter_and_rank_cn_results_with_stats(combined_raw, max_results=limit)
        top_domains = ", ".join(list(dict.fromkeys(r["domain"] for r in ranked))[:6])
        top_sources = list(dict.fromkeys(str(r.get("source_name") or r["domain"]) for r in ranked))[:6]
        emit_live_log(
            "cn_search",
            f"过滤完成 -> 保留境内={len(ranked)}条 拦截海外={stats['overseas_blocked']}条 域名=[{top_domains}]",
            meta={
                "kind": "cn_search_summary",
                "query": cleaned_query,
                "kept_count": len(ranked),
                "sources": top_sources,
            },
        )
        payload: dict[str, Any] = {
            "query": cleaned_query,
            "region": "CN-Mainland",
            "total_results": len(ranked),
            "results": ranked,
        }
        if not ranked:
            payload["guidance"] = ZERO_HIT_ANTI_LOOP_GUIDANCE
        all_engines_failed = bool(not ranked and errors and len(errors) == len(tasks))
        if all_engines_failed:
            payload["error"] = f"国内搜索引擎连接异常（{', '.join(errors)}），请稍后重试。"

        if is_leader and inflight_entry is not None:
            inflight_entry.payload = copy.deepcopy(payload)
            inflight_entry.top_domains = top_domains
            inflight_entry.top_sources = list(top_sources)
            inflight_entry.overseas_blocked = int(stats["overseas_blocked"])
            if not all_engines_failed:
                with _CN_SEARCH_COALESCE_LOCK:
                    _CN_SEARCH_CACHE[cache_key] = (
                        time.monotonic() + _CN_SEARCH_CACHE_TTL_SECONDS,
                        copy.deepcopy(payload),
                        top_domains,
                        list(top_sources),
                        int(stats["overseas_blocked"]),
                    )
                    while len(_CN_SEARCH_CACHE) > _CN_SEARCH_CACHE_MAX_ENTRIES:
                        _CN_SEARCH_CACHE.popitem(last=False)
        return payload
    finally:
        if is_leader and inflight_entry is not None:
            with _CN_SEARCH_COALESCE_LOCK:
                _CN_SEARCH_INFLIGHT.pop(cache_key, None)
            inflight_entry.event.set()


_META_CHARSET_RE = re.compile(
    rb"""<meta[^>]+charset\s*=\s*["']?\s*([A-Za-z0-9_-]+)""",
    re.IGNORECASE,
)
_HEADER_CHARSET_RE = re.compile(r"charset\s*=\s*[\"']?([A-Za-z0-9_-]+)", re.IGNORECASE)


def _normalize_chinese_codec(raw_charset: str | None) -> str | None:
    if not raw_charset:
        return None
    lowered = raw_charset.strip().strip("\"'").lower()
    if not lowered:
        return None
    # GB18030 完整向下兼容 GB2312 与 GBK，可避免生僻汉字政企名称解码报错
    if lowered in {"gb2312", "gbk", "gb18030", "gb_2312-80", "chinese", "csiso58gb231280", "x-gbk"}:
        return "gb18030"
    if lowered in {"utf8", "utf-8"}:
        return "utf-8"
    if lowered in {"iso-8859-1", "latin1", "latin-1"}:
        # 国内旧版政企门户常误报默认 ISO-8859-1，交由后续 UTF-8 / GB18030 严格探测
        return None
    return lowered


def _decode_cn_html_bytes_with_charset(raw_bytes: bytes, content_type_header: str = "") -> tuple[str, str]:
    """解码国内网站网页字节流并同时返回 ``(解码文本, 实际命中字符集大写名称)``。"""
    if not raw_bytes:
        return ("", "UTF-8")
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return (raw_bytes.decode("utf-8-sig", errors="replace"), "UTF-8-BOM")

    head_slice = raw_bytes[:6144]
    meta_match = _META_CHARSET_RE.search(head_slice)
    meta_codec = _normalize_chinese_codec(meta_match.group(1).decode("ascii", errors="ignore")) if meta_match else None

    hdr_match = _HEADER_CHARSET_RE.search(content_type_header or "")
    header_codec = _normalize_chinese_codec(hdr_match.group(1)) if hdr_match else None

    # 网页内嵌 <meta charset> 在国内政府/企业门户上比服务器默认响应头更准确，优先尝试严格解码
    candidate_codecs: list[str] = []
    for c in (meta_codec, header_codec, "utf-8", "gb18030"):
        if c and c not in candidate_codecs:
            candidate_codecs.append(c)

    for codec in candidate_codecs:
        try:
            return (raw_bytes.decode(codec, errors="strict"), codec.upper())
        except (UnicodeDecodeError, LookupError):
            continue

    return (raw_bytes.decode("gb18030", errors="replace"), "GB18030")


def decode_cn_html_bytes(raw_bytes: bytes, content_type_header: str = "") -> str:
    """智能识别并解码国内网站 ``UTF-8`` 与 ``GB18030``/``GBK``/``GB2312`` 网页字节流，消除中文乱码。"""
    decoded, _ = _decode_cn_html_bytes_with_charset(raw_bytes, content_type_header)
    return decoded


def extract_clean_cn_article(html_text: str, *, url: str, max_chars: int = DEFAULT_CN_FETCH_MAX_CHARS) -> str:
    """从解码后的国内网页 HTML 提取标题、来源说明与结构化正文文本。"""
    soup = BeautifulSoup(html_text or "", "html.parser")
    title = _clean_whitespace(soup.title.get_text(" ", strip=True)) if soup.title else ""

    for tag in soup(["script", "style", "noscript", "svg", "iframe", "canvas", "form", "footer", "nav"]):
        tag.decompose()

    main_container = (
        soup.select_one("article")
        or soup.select_one("main")
        or soup.select_one("#zoom, #UCAP-CONTENT, .TRS_Editor, .article-content, .artibody, .post_body, .content, #content")
        or soup.body
        or soup
    )

    lines: list[str] = []
    for line in main_container.get_text("\n", strip=True).splitlines():
        cleaned = _clean_whitespace(line)
        if cleaned and (len(cleaned) >= 2):
            if not lines or lines[-1] != cleaned:
                lines.append(cleaned)

    body_text = "\n".join(lines)
    if len(body_text) > max_chars:
        body_text = body_text[:max_chars].rstrip() + "\n...(正文已按长度上限截断)"

    source_name, credibility_hint, _ = classify_cn_source(url, title)
    header = (
        f"【国内公开网页正文提取 | 来源渠道：{source_name} | 可信度参考：{credibility_hint}】\n"
        f"- 网页标题：{title or '(未标注标题)'}\n"
        f"- 原始链接：{url}\n\n"
    )
    return header + (body_text or "(页面未提取到有效文本正文)")


def fetch_cn_webpage(
    url: str,
    *,
    timeout: float = DEFAULT_CN_FETCH_TIMEOUT_SECONDS,
    max_chars: int = DEFAULT_CN_FETCH_MAX_CHARS,
    max_bytes: int = DEFAULT_CN_FETCH_MAX_BYTES,
    resolver: Callable[[str], list[ipaddress.IPv4Address | ipaddress.IPv6Address]] | None = None,
    transport: httpx.BaseTransport | None = None,
) -> str:
    """直连抓取中国大陆境内公开权威网页正文（内置海外站点拦截、每一跳防 SSRF 校验与 GB18030 解码）。"""
    t0 = time.perf_counter()
    initial_err = validate_cn_public_fetch_target(url, resolver=resolver)
    if initial_err is not None:
        ms = int(round((time.perf_counter() - t0) * 1000))
        emit_live_log(
            "cn_fetch",
            f"GET {_short_url(url or '')} -> 安全策略拦截: {sanitize_live_log_message(initial_err, max_chars=140)} ({ms}ms)",
        )
        return initial_err

    current_url = url.strip()
    resp_status: int | None = None
    resp_ct = ""
    raw_bytes = b""

    @contextlib.contextmanager
    def _borrow_fetch_client():
        if transport is not None:
            with httpx.Client(
                timeout=timeout,
                trust_env=should_use_env_proxy_for_cn_web(),
                follow_redirects=False,
                headers=_BROWSER_HEADERS,
                transport=transport,
            ) as isolated_client:
                yield isolated_client
        else:
            yield _get_shared_cn_http_client(follow_redirects=False)

    try:
        with _borrow_fetch_client() as client:
            for hop_idx in range(MAX_REDIRECT_HOPS + 1):
                if hop_idx > 0:
                    hop_err = validate_cn_public_fetch_target(current_url, resolver=resolver)
                    if hop_err is not None:
                        ms = int(round((time.perf_counter() - t0) * 1000))
                        emit_live_log(
                            "cn_fetch",
                            f"GET {_short_url(current_url)} -> 重定向目标拦截: {sanitize_live_log_message(hop_err, max_chars=140)} ({ms}ms)",
                        )
                        return hop_err

                with client.stream("GET", current_url, headers=_BROWSER_HEADERS, timeout=timeout) as stream_resp:
                    if stream_resp.status_code in {301, 302, 303, 307, 308}:
                        loc = (stream_resp.headers.get("location") or "").strip()
                        ms = int(round((time.perf_counter() - t0) * 1000))
                        if not loc:
                            emit_live_log(
                                "cn_fetch",
                                f"GET {_short_url(current_url)} -> HTTP {stream_resp.status_code} 缺失Location头 ({ms}ms)",
                            )
                            return f"错误：目标网页重定向缺失 Location 地址（HTTP {stream_resp.status_code}）。"
                        next_url = urljoin(current_url, loc)
                        emit_live_log(
                            "cn_fetch",
                            f"GET {_short_url(current_url)} -> HTTP {stream_resp.status_code} 重定向至 {_short_url(next_url)} ({ms}ms)",
                        )
                        current_url = next_url
                        continue

                    if stream_resp.status_code >= 400:
                        ms = int(round((time.perf_counter() - t0) * 1000))
                        emit_live_log(
                            "cn_fetch",
                            f"GET {_short_url(current_url)} -> HTTP {stream_resp.status_code} 失败 ({ms}ms)",
                        )
                        return f"错误：抓取国内网页失败（HTTP {stream_resp.status_code}，地址：{current_url}）。"

                    content_type = (stream_resp.headers.get("content-type") or "").lower()
                    if any(binary_ct in content_type for binary_ct in ("application/pdf", "image/", "video/", "audio/", "application/octet-stream", "application/zip")):
                        ms = int(round((time.perf_counter() - t0) * 1000))
                        emit_live_log(
                            "cn_fetch",
                            f"GET {_short_url(current_url)} -> HTTP {stream_resp.status_code} 跳过二进制类型({content_type}) ({ms}ms)",
                        )
                        return f"错误：目标链接为二进制或附件资源（{content_type}），仅支持提取 HTML/文本公开网页。"

                    chunks: list[bytes] = []
                    total_read = 0
                    for chunk in stream_resp.iter_bytes():
                        chunks.append(chunk)
                        total_read += len(chunk)
                        if total_read >= max_bytes:
                            break
                    raw_bytes = b"".join(chunks)[:max_bytes]
                    resp_ct = stream_resp.headers.get("content-type") or ""
                    resp_status = stream_resp.status_code
                    break
            else:
                ms = int(round((time.perf_counter() - t0) * 1000))
                emit_live_log("cn_fetch", f"GET {_short_url(current_url)} -> 重定向超上限({MAX_REDIRECT_HOPS}跳) ({ms}ms)")
                return "错误：目标网页重定向次数过多，已中止抓取。"

            if resp_status is None:
                return "错误：未能获取目标网页响应。"
    except Exception as exc:
        ms = int(round((time.perf_counter() - t0) * 1000))
        emit_live_log(
            "cn_fetch",
            f"GET {_short_url(current_url)} -> 异常 {type(exc).__name__}: {sanitize_live_log_message(exc, max_chars=100)} ({ms}ms)",
        )
        return f"错误：连接国内目标网页失败（{type(exc).__name__}），请尝试检索其他国内公开权威来源。"

    decoded_html, detected_charset = _decode_cn_html_bytes_with_charset(raw_bytes, resp_ct)
    article = extract_clean_cn_article(decoded_html, url=current_url, max_chars=max_chars)
    soup_for_meta = BeautifulSoup((decoded_html or "")[:8192], "html.parser")
    page_title = _clean_whitespace(soup_for_meta.title.get_text(" ", strip=True)) if soup_for_meta.title else ""
    src_name, cred_hint, _ = classify_cn_source(current_url, page_title)
    ms = int(round((time.perf_counter() - t0) * 1000))
    emit_live_log(
        "cn_fetch",
        f"GET {_short_url(current_url)} -> HTTP {resp_status} 编码={detected_charset} 原始={len(raw_bytes)}B 提取正文={len(article)}字符 ({ms}ms)",
        meta={
            "url": current_url,
            "ok": True,
            "source_name": src_name,
            "credibility": cred_hint,
            "title": page_title,
        },
    )
    return article


class CnWebSearchInput(BaseModel):
    """中国大陆境内公开情报检索工具 ``web_search`` 入参模型。"""

    query: str = Field(
        description="简体中文检索关键词（按客户全称/简称 + 政策/重点项目/任免/招标公告/中标/战略合作等五维关键词组合）",
    )
    max_results: int = Field(
        default=DEFAULT_CN_SEARCH_MAX_RESULTS,
        ge=1,
        le=20,
        description="返回的最大结果条数（默认 8 条）",
    )


class CnWebFetchInput(BaseModel):
    """中国大陆境内公开网页正文提取工具 ``web_fetch`` 入参模型。"""

    url: str = Field(
        description="需提取正文的中国大陆境内公开网页完整 http(s):// 链接（严禁传入海外网站或内网地址）",
    )


def _resolve_configured_max_results(requested: int) -> int:
    try:
        from deerflow.config import get_app_config

        cfg = get_app_config().get_tool_config("web_search")
        if cfg is not None and isinstance(cfg.model_extra, dict):
            cfg_max = cfg.model_extra.get("max_results")
            if isinstance(cfg_max, int) and requested == DEFAULT_CN_SEARCH_MAX_RESULTS:
                return cfg_max
    except Exception:
        pass
    return requested


def _resolve_configured_fetch_options() -> tuple[float, int]:
    timeout = DEFAULT_CN_FETCH_TIMEOUT_SECONDS
    max_chars = DEFAULT_CN_FETCH_MAX_CHARS
    try:
        from deerflow.config import get_app_config

        cfg = get_app_config().get_tool_config("web_fetch")
        if cfg is not None and isinstance(cfg.model_extra, dict):
            t_val = cfg.model_extra.get("timeout")
            if isinstance(t_val, (int, float)) and t_val > 0:
                timeout = float(t_val)
            c_val = cfg.model_extra.get("max_chars")
            if isinstance(c_val, int) and c_val >= 500:
                max_chars = c_val
    except Exception:
        pass
    return timeout, max_chars


async def _run_in_cn_web_executor(fn: Callable[..., Any], *args: Any) -> Any:
    """在专用公开检索线程池中运行同步函数，并完整继承调用协程的 ContextVar（如 thread_id）。"""
    loop = asyncio.get_running_loop()
    ctx = contextvars.copy_context()
    return await loop.run_in_executor(_CN_WEB_TOOL_EXECUTOR, ctx.run, fn, *args)


def _cn_web_search_sync(query: str, max_results: int = DEFAULT_CN_SEARCH_MAX_RESULTS) -> str:
    effective_max = _resolve_configured_max_results(max_results)
    payload = search_cn_web(query, max_results=effective_max)
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


async def _cn_web_search_async(query: str, max_results: int = DEFAULT_CN_SEARCH_MAX_RESULTS) -> str:
    return await _run_in_cn_web_executor(_cn_web_search_sync, query, max_results)


def _cn_web_fetch_sync(url: str) -> str:
    timeout, max_chars = _resolve_configured_fetch_options()
    return fetch_cn_webpage(url, timeout=timeout, max_chars=max_chars)


async def _cn_web_fetch_async(url: str) -> str:
    return await _run_in_cn_web_executor(_cn_web_fetch_sync, url)


cn_web_search_tool = StructuredTool.from_function(
    func=_cn_web_search_sync,
    coroutine=_cn_web_search_async,
    name="web_search",
    description=(
        "检索中国大陆境内公开权威网站情报（直连国内搜索引擎，自动屏蔽海外网站并优先排序政府官网 .gov.cn、"
        "中国政府采购网、中国招标投标公共服务平台、巨潮资讯网、新华网、人民网及国内主流财经行业媒体）。"
        "请使用简体中文关键词组合检索战略客户的政策动态、业务规划、主要领导任免、招投标标讯与竞争合作信息；"
        "返回结果附带 source_name（具体中文渠道名）与 credibility_hint（高/中），可直接用于撰写报告「口径说明」。"
    ),
    args_schema=CnWebSearchInput,
)

cn_web_fetch_tool = StructuredTool.from_function(
    func=_cn_web_fetch_sync,
    coroutine=_cn_web_fetch_async,
    name="web_fetch",
    description=(
        "直连读取中国大陆境内公开权威网站网页正文（自动兼容 UTF-8 与 GB18030/GBK/GB2312 中文编码，"
        "已屏蔽海外网站与内网地址）。请仅传入 web_search 返回的国内公开网页完整 http(s):// 链接以提取政策、标讯或公告原文。"
    ),
    args_schema=CnWebFetchInput,
)
