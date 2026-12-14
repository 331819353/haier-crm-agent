"""海尔政企 CRM 飞书通道安全护栏、Card Schema 2.0 专属认证卡片与研判报告渲染辅助模块。

在飞书接入边界严格落实《战略用户商机智能分析》（`strategic-opportunity-analysis/SKILL.md` v1.3.0）全部红线：
1. 零持久化单点登录凭证（Zero-Persistence Token）：
   - 通道启动即挂载全局日志脱敏过滤器（`install_log_redaction`）。
   - 聊天框明文防呆守卫（`PlaintextTokenGuard`）：在进入日志、会话存储或大模型前拦截明文 JWT / Bearer，提醒用户立即撤回并推送加密认证卡。
   - 按发言人（`sender_open_id`）独立鉴权门禁，底层对接 `app.haier_crm` 内存凭证库 `InMemoryTokenVault`。
   - 飞书卡片 2.0 密码掩码表单（`input_type="password"`，`form_action_type="submit"`）与 `[🔐 点击进行海尔认证]` 专属认证按钮：
     群聊优先通过 `/open-apis/ephemeral/v1/send` 发送“仅对你可见”临时卡片，提交后立即调用 `/open-apis/ephemeral/v1/delete` 销毁；
     若话题群不支持临时卡片，自动向当前用户私聊推送专属认证卡片并在群话题内附带 `[🔐 点击进行海尔认证（仅本人可见）]` 按钮（任何人点击均仅向点击者本人推送专属认证卡），认证完成后自动恢复 `PendingQueryStore` 中挂起的商机分析请求。
2. 本地上传文件严格屏蔽（`LocalFileShield`，`SKILL.md` 数据规则第 5 条）：
   - 一律拦截 `file` / `image` / `media` / `audio` / `sticker` / `folder` 消息及纯附件富文本 `post`，直接回复合规提示卡片，绝不下载任何字节流落盘。
   - 对图文混排 `post` 消息自动剥离内嵌 `img` / `file` / `media` 节点与顶层 `files` 附件，仅提取干净查询文本送入 DeerFlow。
3. 纯「一话题一会话」（Topic-per-Session）与报告卡片润色：
   - 每一个飞书话题对应一个独立商机分析会话，每个用户均可创建新话题发起新会话，同一话题下支持多用户协同交互（个人凭证严格按发言人隔离且仅本人可见），不再支持通过指令或按钮新建/重置会话。
   - 群聊（`chat_type != "p2p"`）强制校验 `@机器人` 提及（忽略 `@所有人` 广播）。
   - 命中高危信号（`竞品已锁单` / `关键决策人离职` / `预算取消` / `高危`）时自动将报告卡片头部切换为红色警示模板（`template="red"`）。
   - 超 24KB 长报告多卡片分片时保护 `> **口径说明：**` 引用块完整不断裂，并在末尾附带 `[🔐 点击进行海尔认证（仅本人可见）]` 与 `[🔒 注销凭证]` 按钮。
"""

from __future__ import annotations

import inspect
import json
import logging
import re
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

from app.channels.commands import strip_leading_mentions

logger = logging.getLogger(__name__)

# 兜底明文凭证正则（仅当 app.haier_crm 模块尚未加载时作为双保险使用）
_FALLBACK_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b")
_FALLBACK_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{16,}")

BLOCKED_FEISHU_MESSAGE_TYPES: frozenset[str] = frozenset(
    {
        "file",
        "image",
        "media",
        "audio",
        "sticker",
        "folder",
    }
)

BLOCKED_POST_ELEMENT_TAGS: frozenset[str] = frozenset(
    {
        "img",
        "image",
        "file",
        "media",
        "audio",
        "video",
        "sticker",
        "folder",
        "emotion_img",
    }
)

# 高危风险信号识别正则（严格遵循 SKILL.md 第五章第 3 条：触发高危信号时强制在报告顶部高亮提醒）
_NEGATED_HIGH_RISK_RE = re.compile(
    r"(?:无|未发现|未见|未触发|不存在|暂无|未出现|非)\s*(?:任何\s*)?"
    r"(?:高危信号|高危预警|高危风险|高危|竞品已锁单|关键决策人离职|核心决策人离职|预算取消)"
)
_POSITIVE_HIGH_RISK_RE = re.compile(
    r"(?:竞品已锁单|关键决策人离职|核心决策人离职|主要领导被查|关键决策人被查|预算取消|预算已取消|项目已取消|高危信号|高危预警|触发高危|🚨\s*高危|【高危】|\[高危\]|高危)"
)

_KOUJING_MARKER = "口径说明"

# 卡片 2.0 表单回调兼容的凭证字段名列表
TOKEN_FORM_FIELD_NAMES: tuple[str, ...] = (
    "haier_sso_token",
    "haier_bearer_token",
    "token",
    "bearer_token",
)


# ---------------------------------------------------------------------------
# 动态对接 app.haier_crm 共享契约（天然支持 pytest monkeypatch 替换）
# ---------------------------------------------------------------------------


def _load_haier_crm_module() -> Any | None:
    try:
        import app.haier_crm as haier_crm_mod

        return haier_crm_mod
    except ImportError:
        return None


def haier_install_log_redaction() -> None:
    """在根日志器、飞书 SDK 日志器与 HTTP 传输日志器上挂载敏感凭证脱敏过滤器。"""
    mod = _load_haier_crm_module()
    if mod is not None and hasattr(mod, "install_log_redaction"):
        mod.install_log_redaction()


def haier_contains_plaintext_token(text: str) -> bool:
    """检测聊天文本中是否包含疑似 Bearer Token 或三段式 JWT 明文（全程零日志记录原文）。"""
    if not isinstance(text, str) or not text:
        return False
    mod = _load_haier_crm_module()
    if mod is not None and hasattr(mod, "contains_plaintext_token"):
        return bool(mod.contains_plaintext_token(text))
    return bool(_FALLBACK_JWT_RE.search(text) or _FALLBACK_BEARER_RE.search(text))


def haier_redact_sensitive_text(text: str) -> str:
    """对任意工作日志摘要、工具参数或异常文本执行全量敏感凭证脱敏（零明文外泄）。"""
    if not isinstance(text, str) or not text:
        return ""
    scrubbed = text
    mod = _load_haier_crm_module()
    if mod is not None and hasattr(mod, "redact_sensitive_text"):
        try:
            scrubbed = str(mod.redact_sensitive_text(scrubbed))
        except Exception:
            pass
    scrubbed = _FALLBACK_JWT_RE.sub("[REDACTED_HAIER_TOKEN]", scrubbed)
    scrubbed = _FALLBACK_BEARER_RE.sub("Bearer [REDACTED_HAIER_TOKEN]", scrubbed)
    return scrubbed


def haier_get_token_vault() -> Any | None:
    """获取进程级内存凭证库 `InMemoryTokenVault` 单例。"""
    mod = _load_haier_crm_module()
    if mod is not None and hasattr(mod, "get_token_vault"):
        return mod.get_token_vault()
    return None


def haier_get_pending_query_store() -> Any | None:
    """获取未认证挂起请求队列 `PendingQueryStore` 单例。"""
    mod = _load_haier_crm_module()
    if mod is not None and hasattr(mod, "get_pending_query_store"):
        return mod.get_pending_query_store()
    return None


def haier_get_token_provider() -> Any | None:
    """获取双模可插拔 `HaierTokenProvider` 单例。"""
    mod = _load_haier_crm_module()
    if mod is not None and hasattr(mod, "get_token_provider"):
        return mod.get_token_provider()
    return None


def haier_get_live_log_bus() -> Any | None:
    """获取进程内按 `thread_id` 隔离的真实执行日志总线 `ThreadExecutionLogBus` 单例。"""
    try:
        from app.haier_crm.live_log import get_live_log_bus

        return get_live_log_bus()
    except ImportError:
        mod = _load_haier_crm_module()
        if mod is not None and hasattr(mod, "get_live_log_bus"):
            return mod.get_live_log_bus()
        return None


def haier_register_auth_resume_handler(handler: Callable[[str, str], Any] | None) -> None:
    """向 `app.haier_crm.auth_router` 注册网页/SSO 认证完成后的挂起商机查询自动续跑钩子。"""
    try:
        import app.haier_crm.auth_router as auth_router_mod

        auth_router_mod.register_haier_auth_resume_handler(handler)
    except ImportError:
        mod = _load_haier_crm_module()
        if mod is not None and hasattr(mod, "register_haier_auth_resume_handler"):
            mod.register_haier_auth_resume_handler(handler)


def haier_unregister_auth_resume_handler(expected_handler: Callable[[str, str], Any] | None) -> None:
    """当通道停止且当前全局钩子仍属于本通道实例时安全解绑续跑回调。"""
    if expected_handler is None:
        return
    try:
        import app.haier_crm.auth_router as auth_router_mod

        if getattr(auth_router_mod, "_RESUME_HANDLER", None) is expected_handler:
            auth_router_mod.register_haier_auth_resume_handler(None)
    except ImportError:
        pass


async def haier_ensure_valid_token(open_id: str) -> Any | None:
    """读取指定飞书 `open_id` 的内存态 `SecretToken`；若未命中则先尝试企业 SSO 静默换票。"""
    if not isinstance(open_id, str) or not open_id.strip():
        return None
    vault = haier_get_token_vault()
    if vault is None:
        return None

    secret = vault.get_secret(open_id)
    if secret is not None:
        return secret

    provider = haier_get_token_provider()
    if provider is not None and hasattr(provider, "try_silent_exchange"):
        try:
            exchanged = provider.try_silent_exchange(open_id)
            if inspect.isawaitable(exchanged):
                exchanged = await exchanged
        except Exception:
            logger.warning("[Feishu][HaierAuth] 企业单点登录静默换票失败: open_id=%s", open_id)
            exchanged = None
        if exchanged is not None:
            current = vault.get_secret(open_id)
            if current is None and hasattr(exchanged, "get_secret_value"):
                try:
                    vault.put(open_id, exchanged.get_secret_value())
                except ValueError:
                    return None
                return vault.get_secret(open_id) or exchanged
            return current or exchanged

    return None


async def haier_get_sso_authorize_url(open_id: str, pending_request_id: str | None) -> str | None:
    """从 `HaierTokenProvider` 获取个人专属单点登录或签名票据网页认证链接（若已配置）。"""
    provider = haier_get_token_provider()
    if provider is None:
        return None
    for method_name in ("get_sso_authorize_url", "get_web_auth_url", "build_auth_login_url"):
        method = getattr(provider, method_name, None)
        if not callable(method):
            continue
        try:
            url = method(open_id, pending_request_id)
            if inspect.isawaitable(url):
                url = await url
        except TypeError:
            try:
                url = method(open_id)
                if inspect.isawaitable(url):
                    url = await url
            except Exception:
                continue
        except Exception:
            logger.debug("[Feishu][HaierAuth] 获取企业认证跳转链接失败: open_id=%s", open_id)
            continue
        if isinstance(url, str) and url.strip():
            return url.strip()
    return None


# ---------------------------------------------------------------------------
# 飞书回调事件幂等去重器
# ---------------------------------------------------------------------------


class FeishuEventDeduplicator:
    """线程安全的飞书 `header.event_id` 内存幂等去重缓存，防止超时重推导致重复执行。"""

    def __init__(self, *, max_entries: int = 4096, ttl_seconds: float = 600.0) -> None:
        self._max_entries = max_entries
        self._ttl_seconds = ttl_seconds
        self._seen: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def is_duplicate_or_record(self, event_id: Any) -> bool:
        """若 `event_id` 在有效期内已处理则返回 `True`，否则登记并返回 `False`。"""
        if not isinstance(event_id, str):
            return False
        cleaned = event_id.strip()
        if not cleaned:
            return False
        now = time.monotonic()
        with self._lock:
            cutoff = now - self._ttl_seconds
            while self._seen:
                oldest_key, oldest_ts = next(iter(self._seen.items()))
                if oldest_ts >= cutoff:
                    break
                self._seen.pop(oldest_key, None)
            if cleaned in self._seen:
                return True
            if len(self._seen) >= self._max_entries:
                self._seen.popitem(last=False)
            self._seen[cleaned] = now
            return False


# ---------------------------------------------------------------------------
# 群聊 `@机器人` 精确校验与占位符清理
# ---------------------------------------------------------------------------


def _extract_mention_open_id(mention: Any) -> str | None:
    if isinstance(mention, dict):
        id_obj = mention.get("id")
        if isinstance(id_obj, dict):
            for key in ("open_id", "user_id", "union_id"):
                val = id_obj.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()
        for key in ("open_id", "user_id"):
            val = mention.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return None

    id_obj = getattr(mention, "id", None)
    if id_obj is not None:
        for attr in ("open_id", "user_id", "union_id"):
            val = getattr(id_obj, attr, None)
            if isinstance(val, str) and val.strip():
                return val.strip()
    for attr in ("open_id", "user_id"):
        val = getattr(mention, attr, None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _extract_mention_key(mention: Any) -> str | None:
    val = mention.get("key") if isinstance(mention, dict) else getattr(mention, "key", None)
    if isinstance(val, str) and val.strip():
        return val.strip()
    return None


def _iter_post_at_elements(content_dict: dict[str, Any]) -> list[dict[str, Any]]:
    raw_content = content_dict.get("content")
    if not isinstance(raw_content, list):
        return []
    at_elements: list[dict[str, Any]] = []
    for paragraph in raw_content:
        if not isinstance(paragraph, list):
            continue
        for elem in paragraph:
            if isinstance(elem, dict) and elem.get("tag") == "at":
                at_elements.append(elem)
    return at_elements


def is_bot_mentioned_in_group(
    message: Any,
    content_dict: dict[str, Any] | None,
    *,
    bot_open_id: str | None,
) -> bool:
    """校验群聊消息是否明确 `@` 了当前机器人（拒绝 `@所有人` 群广播触发）。"""
    content_dict = content_dict if isinstance(content_dict, dict) else {}
    raw_mentions = getattr(message, "mentions", None)
    mentions = list(raw_mentions) if isinstance(raw_mentions, (list, tuple)) else []
    post_ats = _iter_post_at_elements(content_dict)

    normalized_bot_id = bot_open_id.strip() if isinstance(bot_open_id, str) and bot_open_id.strip() else None

    if normalized_bot_id:
        for mention in mentions:
            m_key = _extract_mention_key(mention)
            if m_key == "@_all":
                continue
            m_open_id = _extract_mention_open_id(mention)
            if m_open_id == normalized_bot_id:
                return True
        for elem in post_ats:
            uid = elem.get("user_id") or elem.get("open_id")
            if isinstance(uid, str) and uid.strip() == normalized_bot_id:
                return True
        return False

    # 离线测试未注入 bot_open_id 时的安全兜底校验
    for mention in mentions:
        m_key = _extract_mention_key(mention)
        m_open_id = _extract_mention_open_id(mention)
        if m_key == "@_all" or m_open_id == "all":
            continue
        if m_key or m_open_id:
            return True

    for elem in post_ats:
        uid = elem.get("user_id") or elem.get("text")
        if isinstance(uid, str) and uid.strip() and uid.strip() not in {"all", "@_all"}:
            return True

    raw_text = content_dict.get("text")
    if isinstance(raw_text, str):
        stripped = raw_text.lstrip()
        if stripped.startswith("@_user_") or stripped.lower().startswith("@bot"):
            return True

    return False


def strip_bot_mentions(text: str, message: Any, *, bot_open_id: str | None) -> str:
    """移除群消息中的机器人 `@_user_N` 提及占位符，保留纯净商机查询或指令文本。"""
    if not text:
        return ""
    raw_mentions = getattr(message, "mentions", None)
    mentions = list(raw_mentions) if isinstance(raw_mentions, (list, tuple)) else []
    normalized_bot_id = bot_open_id.strip() if isinstance(bot_open_id, str) and bot_open_id.strip() else None

    keys_to_strip: list[str] = []
    if normalized_bot_id and mentions:
        for mention in mentions:
            if _extract_mention_open_id(mention) == normalized_bot_id:
                key = _extract_mention_key(mention)
                if key:
                    keys_to_strip.append(key)

    cleaned = text
    if keys_to_strip:
        for key in keys_to_strip:
            cleaned = re.sub(rf"(?<!\S){re.escape(key)}(?!\S)\s*", "", cleaned)
        return cleaned.strip()

    return strip_leading_mentions(cleaned.strip()).strip()


# ---------------------------------------------------------------------------
# 本地上传文件屏蔽护栏（LocalFileShield，SKILL.md 数据规则第 5 条）
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SanitizedFeishuPayload:
    """飞书入站消息经 `LocalFileShield` 净化后的结构化结果。"""

    blocked_attachment_only: bool
    clean_text: str
    stripped_attachment_count: int = 0


def inspect_and_sanitize_feishu_content(
    message: Any,
    content_dict: dict[str, Any],
    *,
    post_link_renderer: Callable[[dict[str, Any]], str],
    post_mention_renderer: Callable[[dict[str, Any]], str],
    post_code_renderer: Callable[[dict[str, Any]], str],
) -> SanitizedFeishuPayload:
    """在飞书入站侧落实数据源屏蔽规则：拦截纯附件消息，剥离富文本内嵌图片与文件。"""
    raw_msg_type = getattr(message, "message_type", None)
    if not isinstance(raw_msg_type, str) or not raw_msg_type.strip():
        raw_msg_type = getattr(message, "msg_type", None)
    msg_type_str = raw_msg_type.strip().lower() if isinstance(raw_msg_type, str) and raw_msg_type.strip() else ""

    if msg_type_str in BLOCKED_FEISHU_MESSAGE_TYPES:
        return SanitizedFeishuPayload(blocked_attachment_only=True, clean_text="", stripped_attachment_count=1)

    if not isinstance(content_dict, dict):
        return SanitizedFeishuPayload(blocked_attachment_only=False, clean_text="", stripped_attachment_count=0)

    # 即使消息未显式携带 message_type，只要负载仅含媒体 key 也一律拦截
    has_media_key = any(
        isinstance(content_dict.get(k), str) and bool(content_dict.get(k).strip())
        for k in ("file_key", "image_key", "media_key", "sticker_key")
    )
    if has_media_key and "text" not in content_dict and "content" not in content_dict:
        return SanitizedFeishuPayload(blocked_attachment_only=True, clean_text="", stripped_attachment_count=1)

    stripped_count = 0
    top_level_files = content_dict.get("files")
    if isinstance(top_level_files, list):
        for item in top_level_files:
            if isinstance(item, dict) and (item.get("file_key") or item.get("image_key") or item.get("is_folder")):
                stripped_count += 1

    if "text" in content_dict and isinstance(content_dict["text"], str):
        raw_text = content_dict["text"]
        if stripped_count > 0:
            raw_text = re.sub(r"\[(?:file|image)\]", "", raw_text)
        clean_text = raw_text.strip()
        if stripped_count > 0 and not strip_leading_mentions(clean_text).strip():
            return SanitizedFeishuPayload(
                blocked_attachment_only=True,
                clean_text="",
                stripped_attachment_count=stripped_count,
            )
        return SanitizedFeishuPayload(
            blocked_attachment_only=False,
            clean_text=clean_text,
            stripped_attachment_count=stripped_count,
        )

    if "content" in content_dict and isinstance(content_dict["content"], list):
        text_paragraphs: list[str] = []
        title = content_dict.get("title")
        if isinstance(title, str) and title.strip():
            text_paragraphs.append(title.strip())

        for paragraph in content_dict["content"]:
            if not isinstance(paragraph, list):
                continue
            paragraph_parts: list[str] = []
            for element in paragraph:
                if not isinstance(element, dict):
                    continue
                tag = str(element.get("tag") or "").lower()
                if tag in BLOCKED_POST_ELEMENT_TAGS or "image_key" in element or "file_key" in element or "media_key" in element:
                    stripped_count += 1
                    continue
                if tag == "text":
                    val = element.get("text", "")
                    if isinstance(val, str) and val:
                        paragraph_parts.append(val)
                elif tag == "at":
                    mention_val = post_mention_renderer(element)
                    if mention_val:
                        paragraph_parts.append(mention_val)
                elif tag == "a":
                    link_val = post_link_renderer(element)
                    if link_val:
                        paragraph_parts.append(link_val)
                elif tag == "code_block":
                    code_val = post_code_renderer(element)
                    if code_val:
                        if paragraph_parts:
                            text_paragraphs.append(" ".join(paragraph_parts))
                            paragraph_parts.clear()
                        text_paragraphs.append(code_val)
            if paragraph_parts:
                text_paragraphs.append(" ".join(paragraph_parts))

        clean_text = "\n\n".join(text_paragraphs).strip()
        if stripped_count > 0 and not strip_leading_mentions(clean_text).strip():
            return SanitizedFeishuPayload(
                blocked_attachment_only=True,
                clean_text="",
                stripped_attachment_count=stripped_count,
            )
        return SanitizedFeishuPayload(
            blocked_attachment_only=False,
            clean_text=clean_text,
            stripped_attachment_count=stripped_count,
        )

    if stripped_count > 0:
        return SanitizedFeishuPayload(blocked_attachment_only=True, clean_text="", stripped_attachment_count=stripped_count)
    return SanitizedFeishuPayload(blocked_attachment_only=False, clean_text="", stripped_attachment_count=0)


# ---------------------------------------------------------------------------
# Card Schema 2.0 专属认证卡片、合规提示卡片与指令状态卡片构建器
# ---------------------------------------------------------------------------


def parse_callback_mapping(raw: Any) -> dict[str, Any]:
    """将卡片交互回调中的 `action.value` 或 `action.form_value` 统一解析为字典。"""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return {}
    return {}


def extract_submitted_token_from_form(form_value: dict[str, Any], action_value: dict[str, Any] | None = None) -> str:
    """从卡片 2.0 `form_value` 表单数据中提取用户提交的单点登录凭证（绝不打印日志）。"""
    if isinstance(form_value, dict):
        for field_name in TOKEN_FORM_FIELD_NAMES:
            candidate = form_value.get(field_name)
            if isinstance(candidate, str):
                return candidate
        if len(form_value) == 1:
            only_val = next(iter(form_value.values()))
            if isinstance(only_val, str):
                return only_val
    if isinstance(action_value, dict):
        for field_name in TOKEN_FORM_FIELD_NAMES:
            candidate = action_value.get(field_name)
            if isinstance(candidate, str):
                return candidate
    return ""


def build_haier_auth_card_v2(
    *,
    pending_request_id: str | None,
    chat_id: str,
    chat_type: str | None,
    is_ephemeral: bool,
    sso_authorize_url: str | None = None,
    reason: str = "missing",
) -> dict[str, Any]:
    """构建飞书 Card Schema 2.0 海尔单点登录专属认证卡片（仅本人可见临时卡或私聊卡）。"""
    if reason == "expired":
        lead_tip = "⚠️ **您的海尔政企 CRM 登录凭证已过期或失效**，请重新完成个人认证。"
    elif reason == "plaintext_blocked":
        lead_tip = "🛡️ **严禁在聊天框直接粘贴明文凭证**。请仅通过下方加密认证卡片安全提交。"
    elif reason == "manual_refresh":
        lead_tip = "🔄 **海尔政企 CRM 个人单点登录凭证绑定与更新（仅您本人可见）**。"
    else:
        lead_tip = "🔐 **当前商机研判需调用政企CRM-MCP内部台账，请先完成个人认证（仅您本人可见）**。"

    visibility_badge = "当前为群聊**“仅对你可见”**专属临时认证卡片，提交后将自动销毁不留痕。" if is_ephemeral else "当前为**仅您本人可见**的专属认证卡片，提交后表单将立即原地擦除。"
    intro_md = (
        f"{lead_tip}\n\n"
        f"- **隐私保护**：{visibility_badge}\n"
        "- **零持久化承诺**：凭证**仅保存在进程运行内存中**（随过期时间或 `/logout` 立即物理擦除），"
        "严禁也不会写入任何磁盘文件、数据库、日志或大模型上下文。\n"
        "- **权限隔离**：群聊多人同话题协同追问时，严格使用每位发言人各自绑定的个人凭证。"
    )

    body_elements: list[dict[str, Any]] = [
        {
            "tag": "markdown",
            "content": intro_md,
        }
    ]

    if isinstance(sso_authorize_url, str) and sso_authorize_url.strip():
        body_elements.append(
            {
                "tag": "button",
                "name": "haier_sso_oauth_btn",
                "type": "primary",
                "text": {"tag": "plain_text", "content": "🔐 点击进行海尔认证"},
                "behaviors": [
                    {
                        "type": "open_url",
                        "default_url": sso_authorize_url.strip(),
                    }
                ],
            }
        )

    submit_payload = {
        "action": "submit_haier_token",
        "pending_request_id": pending_request_id or "",
        "is_ephemeral": bool(is_ephemeral),
        "chat_id": chat_id,
        "chat_type": chat_type or "p2p",
    }

    body_elements.append(
        {
            "tag": "form",
            "name": "haier_crm_auth_form",
            "elements": [
                {
                    "tag": "input",
                    "name": "haier_sso_token",
                    "input_type": "password",
                    "show_icon": True,
                    "required": True,
                    "placeholder": {
                        "tag": "plain_text",
                        "content": "请粘贴海尔政企CRM单点登录 Bearer Token（输入自动掩码）",
                    },
                },
                {
                    "tag": "button",
                    "name": "submit_auth_btn",
                    "type": "primary",
                    "form_action_type": "submit",
                    "text": {
                        "tag": "plain_text",
                        "content": "安全注入并继续分析" if pending_request_id else "安全注入凭证",
                    },
                    "value": submit_payload,
                    "behaviors": [
                        {
                            "type": "callback",
                            "value": submit_payload,
                        }
                    ],
                },
            ],
        }
    )

    return {
        "schema": "2.0",
        "config": {
            "wide_screen_mode": True,
            "update_multi": True,
        },
        "header": {
            "template": "wathet",
            "title": {
                "tag": "plain_text",
                "content": "🔐 海尔政企 CRM 单点登录专属认证（仅本人可见）",
            },
        },
        "body": {
            "elements": body_elements,
        },
    }


def build_haier_auth_success_card_v2(*, ttl_minutes: int, chat_id: str, resumed_query: bool) -> dict[str, Any]:
    """认证提交成功后原地替换私聊表单的脱敏状态卡片（彻底移除输入框）。"""
    resume_line = "\n- 🚀 已自动恢复您刚才挂起的战略商机分析请求，请稍候查看研判报告。" if resumed_query else "\n- 现在可直接输入 **商机ID** 或 **客户名称** 发起战略商机分析。"
    logout_payload = {
        "action": "logout_haier_token",
        "chat_id": chat_id,
    }
    return {
        "schema": "2.0",
        "config": {
            "wide_screen_mode": True,
            "update_multi": True,
        },
        "header": {
            "template": "green",
            "title": {
                "tag": "plain_text",
                "content": "✅ 海尔政企 CRM 凭证已安全激活",
            },
        },
        "body": {
            "elements": [
                {
                    "tag": "markdown",
                    "content": (
                        f"- **存储状态**：仅运行内存态保存（零落盘、零日志留痕），预计剩余有效时长约 **{ttl_minutes} 分钟**。"
                        f"{resume_line}"
                    ),
                },
                {
                    "tag": "button",
                    "name": "logout_haier_btn",
                    "type": "default",
                    "text": {"tag": "plain_text", "content": "🔒 注销凭证"},
                    "value": logout_payload,
                    "behaviors": [
                        {
                            "type": "callback",
                            "value": logout_payload,
                        }
                    ],
                },
            ],
        },
    }


def build_dm_fallback_notice_card(
    *,
    chat_id: str = "",
    chat_type: str | None = "group",
    pending_request_id: str | None = None,
) -> str:
    """话题群不支持群内临时卡片时发送的话题提示卡，附带点击仅本人可见的专属认证触发按钮。"""
    elements: list[dict[str, Any]] = [
        {
            "tag": "markdown",
            "content": (
                "为确保您的海尔单点登录凭证**仅您本人可见**，系统已通过**飞书私聊**向您推送专属加密认证卡片（群内其他成员完全不可见）。\n\n"
                "完成授权提交后，您的商机分析请求将**自动在本话题继续执行**。群内其他成员如需协同追问，也可随时点击下方按钮获取各自的专属认证卡片："
            ),
        },
        {"tag": "hr"},
        {
            "tag": "action",
            "actions": [
                {
                    "tag": "button",
                    "text": {"tag": "plain_text", "content": "🔐 点击进行海尔认证（仅本人可见）"},
                    "type": "primary",
                    "value": {
                        "action": "open_haier_auth",
                        "chat_id": chat_id,
                        "chat_type": chat_type or "group",
                        "pending_request_id": pending_request_id or "",
                    },
                }
            ],
        },
    ]
    card = {
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "wathet",
            "title": {"tag": "plain_text", "content": "🔐 海尔政企 CRM 专属安全认证提示（仅本人可见）"},
        },
        "elements": elements,
    }
    return json.dumps(card, ensure_ascii=False)


def build_plaintext_token_warning_card() -> str:
    """当 `PlaintextTokenGuard` 拦截到聊天消息含明文凭证时返回的红色高优撤回告警卡。"""
    card = {
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "red",
            "title": {"tag": "plain_text", "content": "🚨 敏感凭证安全拦截告警（请立即撤回消息）"},
        },
        "elements": [
            {
                "tag": "markdown",
                "content": (
                    "检测到您在聊天消息中直接发送了疑似 **Bearer / JWT 单点登录明文凭证**！\n\n"
                    "1. **已即时阻断**：该消息已在网关内存层直接丢弃，**未写入任何日志、数据库或大模型上下文**，也不会被采纳为有效登录态。\n"
                    "2. **请立即长按撤回**：为防止凭证保留在飞书聊天记录中泄露，**请立即撤回您刚才发送的消息**。\n"
                    "3. **安全授权方式**：系统已同步向您推送**仅您本人可见的专属加密认证卡片**，请仅在认证卡片内完成授权。"
                ),
            }
        ],
    }
    return json.dumps(card, ensure_ascii=False)


def build_file_shield_card() -> str:
    """《战略用户商机智能分析》数据规则第 5 条（数据源屏蔽）合规拦截提示卡。"""
    card = {
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "orange",
            "title": {"tag": "plain_text", "content": "🛡️ 数据源合规屏蔽提示（本地上传文件已忽略）"},
        },
        "elements": [
            {
                "tag": "markdown",
                "content": (
                    "根据《战略用户商机智能分析》数据合规规则（**数据源屏蔽**）：\n\n"
                    "- 分析过程中**一律屏蔽并忽略用户在会话中本地上传的文件、图片或音视频附件**（系统绝不下载或读取任何本地附件）。\n"
                    "- 研判事实依据严格限定为两类：**海尔政企CRM-MCP 内部商机台账** + **网络公开情报**。\n\n"
                    "👉 请直接发送文字输入 **商机ID** 或 **客户名称**（群聊中请 `@机器人`）发起分析。"
                ),
            }
        ],
    }
    return json.dumps(card, ensure_ascii=False)


def build_logout_card(*, revoked: bool) -> str:
    """`/logout`（`退出登录` / `注销凭证`）执行结果确认卡。"""
    status_md = (
        "✅ **您的海尔政企 CRM 内存态单点登录凭证已立即物理擦除**。\n\n后续如需查询内部商机台账，可发送 `/auth` 或点击专属认证按钮重新授权。"
        if revoked
        else "ℹ️ **当前内存中没有您的活跃海尔政企 CRM 凭证**（无需重复注销）。\n\n如需绑定凭证，请发送 `/auth`。"
    )
    card = {
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "grey" if not revoked else "green",
            "title": {"tag": "plain_text", "content": "🔒 海尔政企 CRM 凭证注销结果"},
        },
        "elements": [
            {"tag": "markdown", "content": status_md},
        ],
    }
    return json.dumps(card, ensure_ascii=False)


TOPIC_PER_SESSION_GUIDANCE_TEXT = (
    "💡 当前采用「一话题一会话」模式，已不再支持通过指令新建会话。"
    "请直接创建新话题并 @机器人（或发送新的顶层消息自动开启新话题）来发起新的商机分析会话；"
    "同一话题下支持多人协同追问。"
)


def build_topic_per_session_guidance_card() -> str:
    """当用户输入 `/new`、`/reset` 或 `新建会话` 时返回的纯「一话题一会话」创建话题引导卡。"""
    card = {
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "wathet",
            "title": {"tag": "plain_text", "content": "💡 当前采用「一话题一会话」模式"},
        },
        "elements": [
            {
                "tag": "markdown",
                "content": TOPIC_PER_SESSION_GUIDANCE_TEXT,
            }
        ],
    }
    return json.dumps(card, ensure_ascii=False)


def build_status_card(
    *,
    vault_status: dict[str, Any] | None,
    thread_id: str | None,
    chat_id: str,
    chat_type: str | None,
    topic_id: str | None,
) -> str:
    """完全脱敏的当前话题会话与个人海尔 CRM 凭证状态卡片（绝不回显任何凭证字符）。"""
    authenticated = bool(vault_status and vault_status.get("authenticated"))
    remaining_sec = int(vault_status.get("remaining_seconds", 0)) if isinstance(vault_status, dict) else 0
    remaining_min = max(1, remaining_sec // 60) if authenticated and remaining_sec > 0 else 0

    auth_line = (
        f"✅ **已认证**（仅运行内存保存，剩余有效约 **{remaining_min} 分钟**）"
        if authenticated
        else "⚪ **未认证**（发送 `/auth` 或点击下方按钮开启仅本人可见的专属认证）"
    )
    mode_line = "纯「一话题一会话」（每个话题为一个独立会话，支持话题内多用户交互、每个用户均可创建新话题，个人凭证严隔离）"
    topic_line = f"`{topic_id}`" if topic_id else "当前顶层新话题"
    thread_line = f"`{thread_id}`" if thread_id else "待首条商机提问时自动绑定当前话题"

    actions: list[dict[str, Any]] = [
        {
            "tag": "button",
            "text": {"tag": "plain_text", "content": "🔐 点击进行海尔认证（仅本人可见）"},
            "type": "primary" if not authenticated else "default",
            "value": {
                "action": "open_haier_auth",
                "chat_id": chat_id,
                "chat_type": chat_type or "p2p",
            },
        },
    ]
    if authenticated:
        actions.append(
            {
                "tag": "button",
                "text": {"tag": "plain_text", "content": "🔒 注销凭证"},
                "type": "default",
                "value": {
                    "action": "logout_haier_token",
                    "chat_id": chat_id,
                    "chat_type": chat_type or "p2p",
                },
            }
        )

    card = {
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "blue",
            "title": {"tag": "plain_text", "content": "📌 战略商机助手话题会话与凭证状态"},
        },
        "elements": [
            {
                "tag": "markdown",
                "content": (
                    f"- **个人 CRM 凭证状态**：{auth_line}\n"
                    f"- **当前飞书话题标识**：{topic_line}\n"
                    f"- **当前话题会话 ID**：{thread_line}\n"
                    f"- **会话隔离模式**：{mode_line}"
                ),
            },
            {"tag": "hr"},
            {"tag": "action", "actions": actions},
        ],
    }
    return json.dumps(card, ensure_ascii=False)


def build_help_card(
    *,
    chat_id: str,
    chat_type: str | None,
    topic_id: str | None,
) -> str:
    """海尔政企战略商机智能分析助手使用指南卡片（纯「一话题一会话」模式）。"""
    card = {
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "blue",
            "title": {"tag": "plain_text", "content": "📖 海尔政企战略商机智能分析助手使用指南"},
        },
        "elements": [
            {
                "tag": "markdown",
                "content": (
                    "**1. 纯「一话题一会话」协作机制**\n"
                    "- **创建话题即新会话**：每一个飞书话题对应一个独立商机分析会话，**每个用户均可随时创建新话题**（话题群直接创建话题并 `@机器人`；普通群或单聊发送新的顶层消息即自动开启新话题）。\n"
                    "  - 示例：`分析商机 SJ2026001`\n"
                    "  - 示例：`分析客户 山东重工集团`\n"
                    "- **话题内多用户交互**：同一个话题下支持多位成员（领导、客户经理）共同交互追问并共享该商机分析上下文；系统已**不再支持通过指令新建或重置会话**，分析新商机请直接创建新话题。\n\n"
                    "**2. 常用指令**\n"
                    "- `/auth`（或 `绑定凭证`、`更新Token`）：弹出仅本人可见的专属加密认证卡片\n"
                    "- `/logout`（或 `注销凭证`、`退出登录`）：立即从运行内存中擦除个人凭证\n"
                    "- `/status`（或 `状态`）：查看个人凭证有效状态（脱敏）与当前话题会话信息\n"
                    "- `/help`（或 `帮助`）：查看本帮助指南\n\n"
                    "**3. 安全与数据口径红线**\n"
                    "- **零落盘凭证与仅本人可见**：个人单点登录凭证仅驻留内存，群聊认证卡片严格仅点击者本人可见，绝不写入磁盘、日志或大模型提示词；严禁在聊天框直接粘贴明文凭证。\n"
                    "- **本地附件屏蔽**：自动忽略会话中本地上传的文件与图片，研判事实仅源自 **政企CRM-MCP** 与 **五维公开网络情报**，各模块均附 `> **口径说明：**`。"
                ),
            },
            {"tag": "hr"},
            {
                "tag": "action",
                "actions": [
                    {
                        "tag": "button",
                        "text": {"tag": "plain_text", "content": "🔐 点击进行海尔认证（仅本人可见）"},
                        "type": "primary",
                        "value": {
                            "action": "open_haier_auth",
                            "chat_id": chat_id,
                            "chat_type": chat_type or "p2p",
                        },
                    },
                ],
            },
        ],
    }
    return json.dumps(card, ensure_ascii=False)


# ---------------------------------------------------------------------------
# 研判报告卡片润色：高危红头检测、`口径说明` 无损分片与底部快捷操作栏
# ---------------------------------------------------------------------------


def has_high_risk_signal(text: str) -> bool:
    """检测报告正文是否命中非否定语义的高危风险信号（依据 `SKILL.md` 第五章第 3 条）。"""
    if not isinstance(text, str) or not text:
        return False
    scrubbed = _NEGATED_HIGH_RISK_RE.sub("", text)
    return bool(_POSITIVE_HIGH_RISK_RE.search(scrubbed))


def _line_bounds(text: str, pos: int) -> tuple[int, int]:
    """返回字符串 `text` 中包含下标 `pos` 所在行的 `(行首下标, 行尾含换行下标)`。"""
    line_start = text.rfind("\n", 0, pos) + 1
    next_nl = text.find("\n", pos)
    line_end = len(text) if next_nl < 0 else next_nl + 1
    return line_start, line_end


def _is_koujing_or_quote_line(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith(">") or _KOUJING_MARKER in stripped


def choose_koujing_safe_split_end(text: str, start: int, fit_end: int, last_newline: int) -> int:
    """在字节预算范围内选取不切断 `> **口径说明：**` 块的换行切分位置，保证多卡片拼接无损还原原文。"""
    if fit_end >= len(text):
        return len(text)
    if last_newline < start:
        return max(fit_end, start + 1)

    default_cut = last_newline + 1
    window = text[start:default_cut]
    if _KOUJING_MARKER not in text[max(0, start) : min(len(text), fit_end + 400)]:
        return default_cut

    min_reasonable_offset = max(1, (default_cut - start) // 3)

    # 1. 优先在窗口后 2/3 区域内的一/二/三级章节标题前切分，使上一章节及其口径说明完整留在同一张卡片
    best_heading_cut = -1
    for match in re.finditer(r"\n(?=#{1,3}\s)", window):
        candidate_offset = match.start() + 1
        if candidate_offset >= min_reasonable_offset:
            best_heading_cut = start + candidate_offset
    if best_heading_cut > start:
        return best_heading_cut

    # 2. 若默认切分点恰好落在连续的引用块或口径说明段落中间，则回退至该引用块起始行之前
    prev_ls, _ = _line_bounds(text, max(start, default_cut - 1))
    next_ls, next_le = _line_bounds(text, default_cut) if default_cut < len(text) else (len(text), len(text))
    prev_line = text[prev_ls:default_cut]
    next_line = text[next_ls:next_le]

    if _is_koujing_or_quote_line(prev_line) and _is_koujing_or_quote_line(next_line):
        cursor = prev_ls
        while cursor > start:
            earlier_ls, _ = _line_bounds(text, cursor - 1)
            if not _is_koujing_or_quote_line(text[earlier_ls:cursor]):
                break
            cursor = earlier_ls
        if cursor - start >= min_reasonable_offset and text[cursor - 1] == "\n":
            return cursor

    return default_cut


def build_haier_final_card_content(
    formatted_markdown: str,
    *,
    is_high_risk: bool,
    include_actions: bool,
    chat_id: str,
    chat_type: str | None = None,
    topic_id: str | None = None,
    show_reauth_button: bool = False,
    execution_trace_summary: str | None = None,
) -> str:
    """构建带高危红色警示头部、可选单行核验耗时摘要与底部快捷操作按钮的最终商机研判报告卡片 JSON。"""
    elements: list[dict[str, Any]] = [
        {
            "tag": "markdown",
            "content": formatted_markdown,
        }
    ]

    if include_actions:
        if isinstance(execution_trace_summary, str) and execution_trace_summary.strip():
            elements.append({"tag": "hr"})
            elements.append(
                {
                    "tag": "markdown",
                    "content": haier_redact_sensitive_text(execution_trace_summary.strip()),
                }
            )
        actions: list[dict[str, Any]] = [
            {
                "tag": "button",
                "text": {"tag": "plain_text", "content": "🔐 点击进行海尔认证（仅本人可见）"},
                "type": "primary" if show_reauth_button else "default",
                "value": {
                    "action": "open_haier_auth",
                    "chat_id": chat_id,
                    "chat_type": chat_type or "p2p",
                },
            },
            {
                "tag": "button",
                "text": {"tag": "plain_text", "content": "🔒 注销凭证"},
                "type": "default",
                "value": {
                    "action": "logout_haier_token",
                    "chat_id": chat_id,
                    "chat_type": chat_type or "p2p",
                },
            },
        ]
        elements.append({"tag": "hr"})
        elements.append({"tag": "action", "actions": actions})

    header_title = (
        "🚨 战略商机智能研判报告（触发高危风险预警）"
        if is_high_risk
        else "📊 海尔政企战略商机智能研判报告"
    )
    card: dict[str, Any] = {
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "red" if is_high_risk else "blue",
            "title": {"tag": "plain_text", "content": header_title},
        },
        "elements": elements,
    }
    return json.dumps(card, ensure_ascii=False)


# ---------------------------------------------------------------------------
# 飞书智能体任务真实运行日志实时流式终端（Real Runtime Log Stream，<= 1 QPS 节流刷新）
# ---------------------------------------------------------------------------

HAIER_ROLLING_WORK_LOG_METADATA_KEY = "haier_rolling_work_log"
HAIER_WORK_LOG_SUMMARY_METADATA_KEY = "haier_work_log_summary"
ROLLING_LOG_MAX_VISIBLE_LINES = 12
ROLLING_LOG_STREAMING_VISIBLE_LINES = 5
ROLLING_LOG_PATCH_MIN_INTERVAL_SECONDS = 1.0

_TOOL_START_MSG_RE = re.compile(r"^调用\s+([A-Za-z0-9_.:-]+)")
_TOOL_END_MSG_RE = re.compile(r"^(?:返回|异常|失败|完成)\s+([A-Za-z0-9_.:-]+)")


def format_wall_clock_hhmmss(dt: datetime | None = None) -> str:
    """返回本地墙钟 `[HH:MM:SS]` 时间戳字符串。"""
    target = dt if dt is not None else datetime.now()
    return target.strftime("[%H:%M:%S]")


def format_elapsed_mmss(elapsed_seconds: float) -> str:
    """将运行耗时秒数格式化为 `[MM:SS]` 字符串。"""
    total_sec = max(0, int(elapsed_seconds))
    minutes, seconds = divmod(total_sec, 60)
    return f"[{minutes:02d}:{seconds:02d}]"


def _sanitize_terminal_line(raw: Any, *, max_chars: int = 180) -> str:
    """对真实终端日志行执行敏感凭证脱敏、单行化及代码块反引号防注入处理。"""
    if raw is None:
        return ""
    text = raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False) if isinstance(raw, (dict, list)) else str(raw)
    text = haier_redact_sensitive_text(text)
    text = text.replace("```", "'''")
    text = re.sub(r"[\r\n\t]+", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    if max_chars > 0 and len(text) > max_chars:
        return text[: max(1, max_chars - 1)].rstrip() + "…"
    return text


def _normalize_tool_args(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, Mapping):
        return dict(raw_args)
    if isinstance(raw_args, str) and raw_args.strip():
        try:
            parsed = json.loads(raw_args)
            if isinstance(parsed, Mapping):
                return dict(parsed)
        except Exception:
            return {}
    return {}


def _format_compact_json_args(raw_args: Any, *, max_chars: int = 150) -> str:
    """将真实工具入参序列化为紧凑单行脱敏 JSON 字符串。"""
    if isinstance(raw_args, Mapping):
        serialized = json.dumps(dict(raw_args), ensure_ascii=False, separators=(",", ":"))
        return _sanitize_terminal_line(serialized, max_chars=max_chars)
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if not stripped:
            return "{}"
        parsed = _normalize_tool_args(stripped)
        if parsed:
            serialized = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
            return _sanitize_terminal_line(serialized, max_chars=max_chars)
        return _sanitize_terminal_line(stripped, max_chars=max_chars)
    if raw_args is None:
        return "{}"
    return _sanitize_terminal_line(raw_args, max_chars=max_chars)


def _flatten_tool_content_text(content: Any) -> str:
    if isinstance(content, str):
        return haier_redact_sensitive_text(content)
    if isinstance(content, list):
        chunks: list[str] = []
        for item in content:
            if isinstance(item, str):
                chunks.append(item)
            elif isinstance(item, Mapping):
                for key in ("text", "content"):
                    val = item.get(key)
                    if isinstance(val, str) and val:
                        chunks.append(val)
                        break
        return haier_redact_sensitive_text("\n".join(chunks))
    if isinstance(content, Mapping):
        return haier_redact_sensitive_text(json.dumps(content, ensure_ascii=False, separators=(",", ":")))
    return haier_redact_sensitive_text(str(content or ""))


def _build_initial_agent_log_line(ts: str | None = None) -> str:
    effective_ts = ts if (isinstance(ts, str) and ts.startswith("[")) else format_wall_clock_hhmmss()
    return f"{effective_ts} [agent] 已接收请求，正在启动会话并连接执行引擎..."


def build_initial_rolling_work_log_text() -> str:
    """构建飞书收到商机提问后首张进度卡片的 `text` 代码块实时运行日志首帧。"""
    first_line = _build_initial_agent_log_line()
    return f"🖥️ **Agent 实时运行日志**\n```text\n{first_line}\n```"


def format_tool_call_start_line(tool_name: str, tool_args: Any = None) -> str | None:
    """从 SSE 工具调用帧构造真实技术调用日志（零预设阶段话术）。"""
    normalized_name = _sanitize_terminal_line(tool_name or "", max_chars=64)
    if not normalized_name or normalized_name == "ask_clarification":
        return None
    compact_args = _format_compact_json_args(tool_args, max_chars=150)
    return f"[tool] 调用 {normalized_name}({compact_args})"


def format_tool_call_end_line(
    tool_name: str,
    tool_content: Any,
    tool_args: Any = None,
    *,
    status: str | None = None,
) -> str | None:
    """从 SSE `ToolMessage` 帧构造包含真实返回字符数与首行摘要的技术返回日志。"""
    del tool_args
    normalized_name = _sanitize_terminal_line(tool_name or "", max_chars=64)
    if not normalized_name or normalized_name == "ask_clarification":
        return None
    raw_text = _flatten_tool_content_text(tool_content)
    char_len = len(raw_text)
    snippet = _sanitize_terminal_line(raw_text, max_chars=110) or "<empty>"
    is_error_status = (status or "").strip().lower() == "error"
    if is_error_status:
        return f"[tool] 异常 {normalized_name} -> status=error {char_len}字符 ({snippet})"
    return f"[tool] 返回 {normalized_name} -> {char_len}字符 ({snippet})"


@dataclass
class HaierRollingWorkLog:
    """单次智能体运行的真实执行日志滚动汇聚器（融合进程内 `LiveLogEvent` 队列与 SSE 工具帧）。"""

    started_at: float = field(default_factory=time.monotonic)
    max_visible_lines: int = ROLLING_LOG_MAX_VISIBLE_LINES
    streaming_visible_lines: int = ROLLING_LOG_STREAMING_VISIBLE_LINES
    entries: list[str] = field(default_factory=lambda: [_build_initial_agent_log_line()])
    step_count: int = 0
    log_count: int = 0
    has_activity: bool = False
    _seen_bus_seqs: set[int] = field(default_factory=set)
    _seen_tool_starts: dict[str, tuple[str, dict[str, Any], bool, int, str]] = field(default_factory=dict)
    _seen_tool_ends: set[str] = field(default_factory=set)
    _chunk_accumulators: dict[tuple[str, int], dict[str, Any]] = field(default_factory=dict)
    _bus_unmatched_starts: dict[str, int] = field(default_factory=dict)
    _bus_unmatched_ends: dict[str, int] = field(default_factory=dict)
    _sse_unmatched_start_indices: dict[str, deque[int]] = field(default_factory=dict)
    _sse_unmatched_end_indices: dict[str, deque[int]] = field(default_factory=dict)

    def elapsed_seconds(self, now: float | None = None) -> float:
        current = time.monotonic() if now is None else now
        return max(0.0, current - self.started_at)

    def ingest_live_log_event(self, event: Any) -> bool:
        """消费来自 `ThreadExecutionLogBus` 的真实运行时日志事件（含 `[llm]`/`[mcp]`/`[cn_search]`/`[cn_fetch]`/`[tool]`）。"""
        if event is None:
            return False

        seq = getattr(event, "seq", None) if not isinstance(event, Mapping) else event.get("seq")
        if isinstance(seq, int):
            if seq in self._seen_bus_seqs:
                return False
            self._seen_bus_seqs.add(seq)

        if isinstance(event, str):
            clean_full = _sanitize_terminal_line(event, max_chars=240)
            if not clean_full:
                return False
            if not clean_full.startswith("["):
                clean_full = f"{format_wall_clock_hhmmss()} {clean_full}"
            self.entries.append(clean_full)
            self.log_count += 1
            self.has_activity = True
            return True

        ts = getattr(event, "timestamp", None) if not isinstance(event, Mapping) else event.get("timestamp")
        tag = getattr(event, "tag", None) if not isinstance(event, Mapping) else event.get("tag")
        msg = getattr(event, "message", None) if not isinstance(event, Mapping) else event.get("message")
        formatted = getattr(event, "formatted", None) if not isinstance(event, Mapping) else event.get("formatted")

        ts_str = _sanitize_terminal_line(ts, max_chars=16) if isinstance(ts, str) and ts.strip() else format_wall_clock_hhmmss()
        if not ts_str.startswith("["):
            ts_str = f"[{ts_str}]"
        tag_str = _sanitize_terminal_line(tag, max_chars=24).strip("[]") if isinstance(tag, str) and tag.strip() else "log"
        msg_str = _sanitize_terminal_line(msg, max_chars=220) if isinstance(msg, str) and msg.strip() else ""

        if msg_str:
            rendered_line = f"{ts_str} [{tag_str}] {msg_str}"
        elif isinstance(formatted, str) and formatted.strip():
            rendered_line = _sanitize_terminal_line(formatted, max_chars=240)
        else:
            return False

        if tag_str == "tool" and msg_str:
            start_match = _TOOL_START_MSG_RE.match(msg_str)
            if start_match:
                t_name = start_match.group(1)
                if t_name == "ask_clarification":
                    return False
                sse_q = self._sse_unmatched_start_indices.get(t_name)
                if sse_q:
                    idx = sse_q.popleft()
                    if 0 <= idx < len(self.entries):
                        if self.entries[idx] != rendered_line:
                            self.entries[idx] = rendered_line
                            self.has_activity = True
                            return True
                        return False
                self._bus_unmatched_starts[t_name] = self._bus_unmatched_starts.get(t_name, 0) + 1
                self.step_count += 1
                self.entries.append(rendered_line)
                self.log_count += 1
                self.has_activity = True
                return True

            end_match = _TOOL_END_MSG_RE.match(msg_str)
            if end_match:
                t_name = end_match.group(1)
                if t_name == "ask_clarification":
                    return False
                sse_end_q = self._sse_unmatched_end_indices.get(t_name)
                if sse_end_q:
                    idx = sse_end_q.popleft()
                    if 0 <= idx < len(self.entries):
                        if self.entries[idx] != rendered_line:
                            self.entries[idx] = rendered_line
                            self.has_activity = True
                            return True
                        return False
                self._bus_unmatched_ends[t_name] = self._bus_unmatched_ends.get(t_name, 0) + 1
                self.entries.append(rendered_line)
                self.log_count += 1
                self.has_activity = True
                return True

        self.entries.append(rendered_line)
        self.log_count += 1
        self.has_activity = True
        return True

    def record_tool_call(
        self,
        tool_call_id: str | None,
        tool_name: str | None,
        tool_args: Any = None,
        *,
        fallback_key: str | None = None,
        now: float | None = None,
    ) -> bool:
        """记录 SSE 工具调用启动帧；若进程内 `LiveLogEvent` 已输出该工具调用则自动去重。"""
        del now
        name = (tool_name or "").strip()
        if not name or name == "ask_clarification":
            return False

        args_dict = _normalize_tool_args(tool_args)
        has_non_empty_args = any(
            (isinstance(v, str) and bool(v.strip())) or (not isinstance(v, str) and bool(v))
            for v in args_dict.values()
        )
        call_key = (tool_call_id or "").strip() or (fallback_key or "").strip() or f"anon:{name}:{len(self._seen_tool_starts)}"
        body = format_tool_call_start_line(name, args_dict if args_dict else tool_args)
        if not body:
            return False

        existing = self._seen_tool_starts.get(call_key)
        if existing is not None:
            prev_name, _prev_args, prev_had_args, entry_idx, orig_ts = existing
            if not prev_had_args and has_non_empty_args and 0 <= entry_idx < len(self.entries):
                upgraded_entry = f"{orig_ts} {body}"
                if self.entries[entry_idx] != upgraded_entry:
                    self.entries[entry_idx] = upgraded_entry
                    self._seen_tool_starts[call_key] = (prev_name, args_dict, True, entry_idx, orig_ts)
                    self.has_activity = True
                    return True
            return False

        bus_ahead = self._bus_unmatched_starts.get(name, 0)
        if bus_ahead > 0:
            self._bus_unmatched_starts[name] = bus_ahead - 1
            self._seen_tool_starts[call_key] = (name, args_dict, True, -1, "")
            return False

        ts_label = format_wall_clock_hhmmss()
        entry_idx = len(self.entries)
        self.entries.append(f"{ts_label} {body}")
        self._seen_tool_starts[call_key] = (name, args_dict, has_non_empty_args, entry_idx, ts_label)
        self._sse_unmatched_start_indices.setdefault(name, deque()).append(entry_idx)
        self.step_count += 1
        self.log_count += 1
        self.has_activity = True
        return True

    def record_tool_result(
        self,
        tool_call_id: str | None,
        tool_name: str | None,
        tool_content: Any,
        *,
        status: str | None = None,
        fallback_key: str | None = None,
        now: float | None = None,
    ) -> bool:
        """记录 SSE `ToolMessage` 返回帧；若进程内 `LiveLogEvent` 已输出该工具返回则自动去重。"""
        del now
        raw_id = (tool_call_id or "").strip()
        started = self._seen_tool_starts.get(raw_id) if raw_id else None
        effective_name = (tool_name or (started[0] if started else "") or "").strip()
        if not effective_name or effective_name == "ask_clarification":
            return False

        end_key = raw_id or (fallback_key or "").strip() or f"end:{effective_name}:{len(self._seen_tool_ends)}"
        if end_key in self._seen_tool_ends:
            return False

        self._seen_tool_ends.add(end_key)
        bus_end_ahead = self._bus_unmatched_ends.get(effective_name, 0)
        if bus_end_ahead > 0:
            self._bus_unmatched_ends[effective_name] = bus_end_ahead - 1
            return False

        recorded_args = started[1] if started else {}
        body = format_tool_call_end_line(effective_name, tool_content, recorded_args, status=status)
        if not body:
            return False

        if started is None and not (raw_id and raw_id in self._seen_tool_starts):
            self.step_count += 1
        ts_label = format_wall_clock_hhmmss()
        entry_idx = len(self.entries)
        self.entries.append(f"{ts_label} {body}")
        self._sse_unmatched_end_indices.setdefault(effective_name, deque()).append(entry_idx)
        self.log_count += 1
        self.has_activity = True
        return True

    def ingest_messages_stream_event(self, event_data: Any, *, now: float | None = None) -> bool:
        """解析 `messages-tuple` / `messages` 流式帧中的工具调用分片与工具返回帧。"""
        payload = event_data
        metadata: Any = None
        if isinstance(event_data, (list, tuple)):
            if event_data:
                payload = event_data[0]
            if len(event_data) > 1:
                metadata = event_data[1]
        if not isinstance(payload, Mapping):
            return False

        raw_type = str(payload.get("type") or "")
        kwargs_map = payload.get("kwargs") if isinstance(payload.get("kwargs"), Mapping) else {}
        if not raw_type or raw_type == "constructor":
            nested_type = kwargs_map.get("type")
            if isinstance(nested_type, str) and nested_type:
                raw_type = nested_type
            else:
                lc_id = payload.get("id")
                if isinstance(lc_id, (list, tuple)) and lc_id and isinstance(lc_id[-1], str):
                    raw_type = lc_id[-1]
        norm_type = raw_type.strip().lower()

        msg_id = ""
        for candidate in (payload, kwargs_map, metadata if isinstance(metadata, Mapping) else {}):
            for k in ("id", "message_id"):
                val = candidate.get(k)
                if isinstance(val, str) and val:
                    msg_id = val
                    break
            if msg_id:
                break
        msg_key = msg_id or "__stream_msg__"

        changed = False
        if norm_type.startswith(("ai", "assistant")):
            tool_calls = payload.get("tool_calls")
            if not isinstance(tool_calls, list):
                tool_calls = kwargs_map.get("tool_calls")
            if isinstance(tool_calls, list):
                for idx, tc in enumerate(tool_calls):
                    if not isinstance(tc, Mapping):
                        continue
                    tc_id = str(tc.get("id") or "").strip() or None
                    tc_name = str(tc.get("name") or "").strip()
                    if not tc_name and isinstance(tc.get("function"), Mapping):
                        tc_name = str(tc["function"].get("name") or "").strip()
                    tc_args = tc.get("args")
                    if tc_args is None and isinstance(tc.get("function"), Mapping):
                        tc_args = tc["function"].get("arguments")
                    if tc_name and self.record_tool_call(
                        tc_id,
                        tc_name,
                        tc_args,
                        fallback_key=f"{msg_key}:tc:{idx}:{tc_name}",
                        now=now,
                    ):
                        changed = True

            tool_call_chunks = payload.get("tool_call_chunks")
            if not isinstance(tool_call_chunks, list):
                tool_call_chunks = kwargs_map.get("tool_call_chunks")
            if isinstance(tool_call_chunks, list):
                for chunk in tool_call_chunks:
                    if not isinstance(chunk, Mapping):
                        continue
                    raw_idx = chunk.get("index")
                    c_idx = raw_idx if isinstance(raw_idx, int) else 0
                    acc = self._chunk_accumulators.setdefault(
                        (msg_key, c_idx),
                        {"id": None, "name": "", "args_buf": ""},
                    )
                    c_id = chunk.get("id")
                    if isinstance(c_id, str) and c_id.strip():
                        acc["id"] = c_id.strip()
                    c_name = chunk.get("name")
                    if isinstance(c_name, str) and c_name.strip():
                        acc["name"] = c_name.strip()
                    c_args = chunk.get("args")
                    if isinstance(c_args, str) and c_args:
                        acc["args_buf"] = str(acc["args_buf"]) + c_args
                    if acc["name"]:
                        parsed_args = _normalize_tool_args(acc["args_buf"])
                        if self.record_tool_call(
                            acc["id"],
                            acc["name"],
                            parsed_args,
                            fallback_key=f"{msg_key}:chunk:{c_idx}:{acc['name']}",
                            now=now,
                        ):
                            changed = True
            return changed

        if norm_type in {"tool", "toolmessage"}:
            tc_id = str(
                payload.get("tool_call_id")
                or kwargs_map.get("tool_call_id")
                or msg_id
                or ""
            ).strip() or None
            t_name = str(payload.get("name") or kwargs_map.get("name") or "").strip() or None
            t_content = payload.get("content") if "content" in payload else kwargs_map.get("content")
            t_status = str(payload.get("status") or kwargs_map.get("status") or "").strip() or None
            if self.record_tool_result(
                tc_id,
                t_name,
                t_content,
                status=t_status,
                fallback_key=f"{msg_key}:tool_end",
                now=now,
            ):
                changed = True
        return changed

    def ingest_values_turn_messages(self, turn_messages: list[dict[str, Any]], *, now: float | None = None) -> bool:
        """从 `values` 状态快照的当前轮消息序列中同步工具调用与工具结果。"""
        changed = False
        for m_idx, item in enumerate(turn_messages):
            if not isinstance(item, Mapping):
                continue
            m_type = str(item.get("type") or "").strip().lower()
            m_id = str(item.get("id") or f"val_{m_idx}")
            if m_type in {"ai", "assistant"}:
                tool_calls = item.get("tool_calls")
                if isinstance(tool_calls, list):
                    for t_idx, tc in enumerate(tool_calls):
                        if not isinstance(tc, Mapping):
                            continue
                        tc_id = str(tc.get("id") or "").strip() or None
                        tc_name = str(tc.get("name") or "").strip()
                        if not tc_name and isinstance(tc.get("function"), Mapping):
                            tc_name = str(tc["function"].get("name") or "").strip()
                        tc_args = tc.get("args")
                        if tc_args is None and isinstance(tc.get("function"), Mapping):
                            tc_args = tc["function"].get("arguments")
                        if tc_name and self.record_tool_call(
                            tc_id,
                            tc_name,
                            tc_args,
                            fallback_key=f"{m_id}:tc:{t_idx}:{tc_name}",
                            now=now,
                        ):
                            changed = True
            elif m_type in {"tool", "toolmessage"}:
                tc_id = str(item.get("tool_call_id") or item.get("id") or "").strip() or None
                t_name = str(item.get("name") or "").strip() or None
                t_status = str(item.get("status") or "").strip() or None
                if self.record_tool_result(
                    tc_id,
                    t_name,
                    item.get("content"),
                    status=t_status,
                    fallback_key=f"{m_id}:tool_end:{m_idx}",
                    now=now,
                ):
                    changed = True
        return changed

    def render_card_markdown(self, latest_text: str = "", *, now: float | None = None) -> str:
        """将真实运行日志渲染为飞书 Markdown 的 `text` 终端代码块（工具期展示最新 12 行，正文流式期展示顶部最新 5 行）。"""
        if latest_text:
            elapsed_f = round(self.elapsed_seconds(now), 1)
            visible_tail = self.entries[-self.streaming_visible_lines :]
            header = f"🖥️ **Agent 实时运行日志**（已输出 {self.log_count} 条日志 · 耗时 {elapsed_f:.1f}s）"
            code_block = "```text\n" + "\n".join(visible_tail) + "\n```"
            return f"{header}\n{code_block}\n\n---\n\n{latest_text} ▉"

        if self.log_count > 0:
            header = f"🖥️ **Agent 实时运行日志**（已输出 {self.log_count} 条日志）"
        else:
            header = "🖥️ **Agent 实时运行日志**"
        visible_lines = self.entries[-self.max_visible_lines :]
        code_block = "```text\n" + "\n".join(visible_lines) + "\n```"
        return f"{header}\n{code_block}"

    def build_final_summary(self, *, now: float | None = None) -> dict[str, Any] | None:
        """在研判完成（`is_final=True`）时生成真实执行日志条数与总耗时统计摘要。"""
        total_logs = max(self.log_count, self.step_count)
        if total_logs <= 0:
            return None
        elapsed_f = round(max(0.1, self.elapsed_seconds(now)), 1)
        summary_line = f"> ⏱️ 运行统计：共输出 {total_logs} 条真实执行日志，总耗时 {elapsed_f:.1f}s"
        return {
            "log_count": total_logs,
            "steps": self.step_count,
            "elapsed_seconds": elapsed_f,
            "summary_line": summary_line,
        }


# ---------------------------------------------------------------------------
# 上游英文系统兜底与步数上限提示中文化（保留已生成的半程报告前缀）
# ---------------------------------------------------------------------------

_STEP_LIMIT_FALLBACK_RE = re.compile(
    r"The run stopped at its step limit(?:\s*\(recursion_limit=(?P<limit>\d+)\))?\s*before finishing\."
    r"(?:\s*Created but not presented:\s*(?P<created>.+?)\.)?"
    r"(?:\s*Send a message to continue\.)?\s*$",
    re.DOTALL,
)

_EMPTY_TERMINAL_FALLBACK_RE = re.compile(
    r"The model completed the tool run but returned no final response\."
    r"(?:\s*Please try again or use a different model\.)?\s*$",
    re.DOTALL,
)

_EXACT_SYSTEM_FALLBACK_MAP: dict[str, str] = {
    "New conversation started.": (
        "✅ **已开启全新战略商机分析会话**（历史上下文已隔离重置）。\n\n"
        "请直接发送 **商机ID** 或 **客户名称**（群聊中请 `@机器人`）开始研判。"
    ),
    "An error occurred while processing your request. Please try again.": (
        "⚠️ **提示：处理您的商机研判请求时发生临时异常**（可能由模型网关或网络波动引起），"
        "请稍后在当前话题内重试。"
    ),
    "This conversation is already processing another request. Please wait for it to finish and try again.": (
        "⏳ **当前话题正在处理上一条商机研判请求**，请等待上一条分析完成后再继续追问"
        "（如需分析其他商机，可直接创建新话题发起）。"
    ),
    "This message is already being processed. Its answer will appear in this conversation in DeerFlow.": (
        "⏳ **该商机研判请求已在处理中**，分析完成后报告将直接回复在当前飞书话题内，请稍候。"
    ),
    "(No response from agent)": (
        "⚠️ **智能体本轮未返回有效文本内容**，请在当前话题内重试或补充具体 **商机ID** / **客户名称**。"
    ),
}


def localize_feishu_system_fallback_text(text: str) -> str:
    """将上游运行时极端边界产生的英文系统兜底提示转换为可操作的简体中文（完整保留前序已产出的部分报告正文）。"""
    if not isinstance(text, str) or not text:
        return text

    stripped = text.strip()
    if not stripped:
        return text

    exact_hit = _EXACT_SYSTEM_FALLBACK_MAP.get(stripped)
    if exact_hit is not None:
        return exact_hit

    if stripped.startswith("Queued behind another request in this conversation."):
        return "⏳ **当前话题已有研判任务执行中，您的追问已进入队列**，上一条任务完成后将自动开始处理。"

    if (
        "Your message was not processed — please send it again." in stripped
        or "Your message was not processed - please send it again." in stripped
    ):
        return (
            "⚠️ **提示：当前会话绑定的模型配置已自动校准重置，刚才的消息尚未执行**"
            "——请在当前话题内重新发送一次您的商机分析请求。"
        )

    step_match = _STEP_LIMIT_FALLBACK_RE.search(text)
    if step_match is not None:
        prefix = text[: step_match.start()].rstrip()
        limit_val = step_match.group("limit")
        created_val = (step_match.group("created") or "").strip()
        limit_clause = f"（步数上限={limit_val}）" if limit_val else ""
        zh_notice = (
            f"⚠️ **提示：本轮研判执行步数已达系统安全上限{limit_clause}，在完成全部内容前提前中止。**\n"
            "请在当前话题内直接回复 **「继续输出剩余研判报告」**（群聊请 `@机器人`），"
            "系统将基于当前话题已采集的数据无缝续写。"
        )
        if created_val:
            safe_created = _sanitize_terminal_line(created_val, max_chars=160)
            zh_notice += f"\n（已生成待展示文件：`{safe_created}`）"
        return f"{prefix}\n\n{zh_notice}" if prefix else zh_notice

    empty_term_match = _EMPTY_TERMINAL_FALLBACK_RE.search(text)
    if empty_term_match is not None:
        prefix = text[: empty_term_match.start()].rstrip()
        zh_empty = (
            "⚠️ **提示：已完成内部商机台账与公开情报采集，但大模型本轮未返回最终研判正文。**\n"
            "请在当前话题内回复 **「请基于已采集数据生成完整四模块研判报告」**（群聊请 `@机器人`）或稍后重试。"
        )
        return f"{prefix}\n\n{zh_empty}" if prefix else zh_empty

    return text
