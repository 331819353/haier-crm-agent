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
3. 群组共享会话记忆（无子话题平铺对话）与报告卡片润色：
   - 不再拆分飞书子话题（`reply_in_thread=False`），同一个飞书群组（或单聊）共享当前活跃探讨会话记忆：当群内有 `@机器人` 询问时，直接基于当前询问与群组历史会话记忆在群内回答（个人凭证仍严格按当前发言人 `sender_open_id` 隔离且仅本人可见）。
   - 每条返回回答卡片底部均附带 `开启新的探讨` 按钮（亦支持 `@机器人 /new` 或 `@机器人 开启新的探讨` 指令），点击即可一键隔离旧记忆、开启全新的探讨会话。
   - 群聊（`chat_type != "p2p"`）强制校验 `@机器人` 提及（忽略 `@所有人` 广播）。
   - 命中高危信号（`竞品已锁单` / `关键决策人离职` / `预算取消` / `高危`）时自动将报告卡片头部切换为红色警示模板（`template="red"`）。
   - 超 24KB 长报告多卡片分片时保护 `> **口径说明：**` 引用块完整不断裂，并在返回消息末尾卡片底部附带 `开启新的探讨` 按钮。
"""

from __future__ import annotations

import http.cookiejar
import inspect
import json
import logging
import os
import random
import re
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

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

# 卡片 2.0 意图/主体澄清表单自定义输入字段名列表（与凭证表单严格物理隔离）
CLARIFICATION_CUSTOM_INPUT_FIELD_NAMES: tuple[str, ...] = (
    "clarification_custom_input",
    "custom_clarification",
    "custom_input",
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
    """从卡片 2.0 `form_value` 表单数据中提取用户提交的单点登录凭证（绝不打印日志，严格排除澄清输入框字段）。"""
    if isinstance(form_value, dict):
        for field_name in TOKEN_FORM_FIELD_NAMES:
            candidate = form_value.get(field_name)
            if isinstance(candidate, str):
                return candidate
        if len(form_value) == 1:
            only_key, only_val = next(iter(form_value.items()))
            if only_key not in CLARIFICATION_CUSTOM_INPUT_FIELD_NAMES and isinstance(only_val, str):
                return only_val
    if isinstance(action_value, dict):
        for field_name in TOKEN_FORM_FIELD_NAMES:
            candidate = action_value.get(field_name)
            if isinstance(candidate, str):
                return candidate
    return ""


def extract_submitted_clarification_from_form(
    form_value: dict[str, Any],
    action_value: dict[str, Any] | None = None,
) -> str:
    """从卡片 2.0 澄清表单 `form_value` 中提取用户填写的自定义补充说明（如客户全称、商机ID或具体分析诉求）。"""
    if isinstance(form_value, dict):
        for field_name in CLARIFICATION_CUSTOM_INPUT_FIELD_NAMES:
            candidate = form_value.get(field_name)
            if isinstance(candidate, str):
                return candidate.strip()
    if isinstance(action_value, dict):
        for field_name in CLARIFICATION_CUSTOM_INPUT_FIELD_NAMES:
            candidate = action_value.get(field_name)
            if isinstance(candidate, str):
                return candidate.strip()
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


def _format_minutes_with_hours_zh(ttl_minutes: int) -> str:
    """当有效时长 >= 60 分钟时同时展示小时与分钟（如 `20 小时（1200 分钟）`）。"""
    mins = max(1, int(ttl_minutes))
    if mins >= 60:
        hours = round(mins / 60.0, 1)
        hours_str = f"{int(hours)}" if hours == int(hours) else f"{hours:.1f}"
        return f"{hours_str} 小时（{mins} 分钟）"
    return f"{mins} 分钟"


def build_haier_auth_success_card_v2(*, ttl_minutes: int, chat_id: str, resumed_query: bool) -> dict[str, Any]:
    """认证提交成功后原地替换私聊表单的脱敏状态卡片（彻底移除输入框与底部冗余注销按钮）。"""
    del chat_id
    duration_str = _format_minutes_with_hours_zh(ttl_minutes)
    resume_line = "\n- 🚀 已自动恢复您刚才挂起的战略商机分析请求，请稍候查看研判报告。" if resumed_query else "\n- 现在可直接输入 **商机ID** 或 **客户名称** 发起战略商机分析。"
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
                        f"- **存储状态**：仅运行内存态保存（零落盘、零日志留痕），预计剩余有效时长约 **{duration_str}**。"
                        f"{resume_line}"
                    ),
                },
            ],
        },
    }


def _build_v2_callback_button(
    *,
    text: str,
    payload: dict[str, Any],
    button_type: str = "default",
    name: str | None = None,
) -> dict[str, Any]:
    """构建兼容飞书 Card Schema 2.0 `behaviors` 回调规范与离线测试属性读取的按钮元素。"""
    btn: dict[str, Any] = {
        "tag": "button",
        "type": button_type,
        "text": {"tag": "plain_text", "content": text},
        "value": payload,
        "behaviors": [
            {
                "type": "callback",
                "value": payload,
            }
        ],
    }
    if name:
        btn["name"] = name
    return btn


def build_v2_action_buttons_row(buttons: list[dict[str, Any]]) -> dict[str, Any]:
    """使用 Card Schema 2.0 原生 `column_set` 横向排布操作按钮（严禁使用旧版 Schema 1.0 的 `action` 标签）。"""
    return {
        "tag": "column_set",
        "flex_mode": "none",
        "horizontal_spacing": "8px",
        "horizontal_align": "left",
        "columns": [
            {
                "tag": "column",
                "width": "auto",
                "elements": [btn],
            }
            for btn in buttons
        ],
    }


def build_v2_callout_panel(
    markdown_content: str,
    *,
    tone: str = "grey",
) -> dict[str, Any]:
    """构建飞书 Card Schema 2.0 原生高亮标注容器面板（`interactive_container`）。

    飞书卡片 JSON 2.0 编译器不支持云文档的 `callout` 标签（会报错 `230099 / 200621: not support tag: callout`），
    标准做法为使用带圆角边框与语义浅色底纹的 `interactive_container` 承载「口径说明」、高危预警及引用块。
    """
    palette: dict[str, tuple[str, str]] = {
        "grey": ("grey", "grey"),
        "red": ("red-50", "red"),
        "orange": ("orange-50", "orange"),
        "blue": ("blue-50", "blue"),
        "green": ("green-50", "green"),
    }
    bg_style, border_color = palette.get(tone, ("grey", "grey"))
    return {
        "tag": "interactive_container",
        "background_style": bg_style,
        "has_border": True,
        "border_color": border_color,
        "corner_radius": "8px",
        "padding": "8px 12px 8px 12px",
        "elements": [
            {
                "tag": "markdown",
                "content": markdown_content,
            }
        ],
    }


def build_dm_fallback_notice_card(
    *,
    chat_id: str = "",
    chat_type: str | None = "group",
    pending_request_id: str | None = None,
) -> str:
    """话题群不支持群内临时卡片时发送的话题提示卡（Card Schema 2.0），附带点击仅本人可见的专属认证触发按钮。"""
    auth_payload = {
        "action": "open_haier_auth",
        "chat_id": chat_id,
        "chat_type": chat_type or "group",
        "pending_request_id": pending_request_id or "",
    }
    elements: list[dict[str, Any]] = [
        {
            "tag": "markdown",
            "content": (
                "为确保您的海尔单点登录凭证**仅您本人可见**，系统已通过**飞书私聊**向您推送专属加密认证卡片（群内其他成员完全不可见）。\n\n"
                "完成授权提交后，您的商机分析请求将**自动在当前会话继续执行**。群内其他成员如需协同追问，也可随时点击下方按钮获取各自的专属认证卡片："
            ),
        },
        {"tag": "hr"},
        build_v2_action_buttons_row(
            [
                _build_v2_callback_button(
                    text="🔐 点击进行海尔认证（仅本人可见）",
                    payload=auth_payload,
                    button_type="primary",
                    name="dm_fallback_open_auth_btn",
                )
            ]
        ),
    ]
    card = {
        "schema": "2.0",
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "wathet",
            "title": {"tag": "plain_text", "content": "🔐 海尔政企 CRM 专属安全认证提示（仅本人可见）"},
        },
        "body": {"elements": elements},
    }
    return json.dumps(card, ensure_ascii=False)


def build_plaintext_token_warning_card() -> str:
    """当 `PlaintextTokenGuard` 拦截到聊天消息含明文凭证时返回的红色高优撤回告警卡（Card Schema 2.0）。"""
    card = {
        "schema": "2.0",
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "red",
            "title": {"tag": "plain_text", "content": "🚨 敏感凭证安全拦截告警（请立即撤回消息）"},
        },
        "body": {
            "elements": [
                build_v2_callout_panel(
                    "检测到您在聊天消息中直接发送了疑似 **Bearer / JWT 单点登录明文凭证**！",
                    tone="red",
                ),
                {
                    "tag": "markdown",
                    "content": (
                        "1. **已即时阻断**：该消息已在网关内存层直接丢弃，**未写入任何日志、数据库或大模型上下文**，也不会被采纳为有效登录态。\n"
                        "2. **请立即长按撤回**：为防止凭证保留在飞书聊天记录中泄露，**请立即撤回您刚才发送的消息**。\n"
                        "3. **安全授权方式**：系统已同步向您推送**仅您本人可见的专属加密认证卡片**，请仅在认证卡片内完成授权。"
                    ),
                },
            ]
        },
    }
    return json.dumps(card, ensure_ascii=False)


def build_file_shield_card() -> str:
    """《战略用户商机智能分析》数据规则第 5 条（数据源屏蔽）合规拦截提示卡（Card Schema 2.0）。"""
    card = {
        "schema": "2.0",
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "orange",
            "title": {"tag": "plain_text", "content": "🛡️ 数据源合规屏蔽提示（本地上传文件已忽略）"},
        },
        "body": {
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
            ]
        },
    }
    return json.dumps(card, ensure_ascii=False)


def build_logout_card(*, revoked: bool) -> str:
    """`/logout`（`退出登录` / `注销凭证`）执行结果确认卡（Card Schema 2.0）。"""
    status_md = (
        "✅ **您的海尔政企 CRM 内存态单点登录凭证已立即物理擦除**。\n\n后续如需查询内部商机台账，可发送 `/auth` 或点击专属认证按钮重新授权。"
        if revoked
        else "ℹ️ **当前内存中没有您的活跃海尔政企 CRM 凭证**（无需重复注销）。\n\n如需绑定凭证，请发送 `/auth`。"
    )
    card = {
        "schema": "2.0",
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "grey" if not revoked else "green",
            "title": {"tag": "plain_text", "content": "🔒 海尔政企 CRM 凭证注销结果"},
        },
        "body": {
            "elements": [
                {"tag": "markdown", "content": status_md},
            ]
        },
    }
    return json.dumps(card, ensure_ascii=False)


NEW_DISCUSSION_BUTTON_TEXT = "开启新的探讨"
NEW_SESSION_STARTED_TEXT = (
    "当前已开启全新的探讨会话（历史会话记忆已隔离重置）。\n\n"
    "- **直接提问**：请直接在群组中 `@机器人`（单聊可直接输入）发送 **商机ID**、**客户名称** 或探讨问题。\n"
    "- **连续记忆追问**：在同一探讨会话中，继续 `@机器人` 提问将自动结合当前询问与历史会话记忆作答；如需切换新主题，点击回复消息底部的 **「开启新的探讨」** 按钮即可开启新会话。"
)
TOPIC_PER_SESSION_GUIDANCE_TEXT = NEW_SESSION_STARTED_TEXT


def build_new_session_started_card(*, chat_type: str | None = None) -> str:
    """当用户点击底部「开启新的探讨」按钮或发送 `/new` / `开启新的探讨` 指令时返回的新会话确认卡片（Card Schema 2.0）。"""
    is_p2p = isinstance(chat_type, str) and chat_type.strip().lower() == "p2p"
    scope_label = "当前私聊" if is_p2p else "当前群组"
    ask_hint = "直接发送 **商机ID**、**客户名称** 或探讨问题" if is_p2p else "在群内 `@机器人` 发送 **商机ID**、**客户名称** 或探讨问题"
    card = {
        "schema": "2.0",
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "green",
            "title": {"tag": "plain_text", "content": "✅ 已开启新的探讨"},
        },
        "body": {
            "elements": [
                {
                    "tag": "markdown",
                    "content": (
                        f"**{scope_label}已开启全新的探讨会话**（上一段历史会话记忆已隔离重置）。\n\n"
                        f"- **发起新探讨**：请{ask_hint}，系统将基于全新上下文为您研判解答。\n"
                        "- **多轮记忆协同**：后续提问会自动结合本轮探讨的历史会话记忆连续回答；随时点击回复消息底部的 **「开启新的探讨」** 按钮即可再次开启新会话。"
                    ),
                }
            ]
        },
    }
    return json.dumps(card, ensure_ascii=False)


def build_topic_per_session_guidance_card() -> str:
    """向后兼容别名：返回开启新探讨会话确认卡（Card Schema 2.0）。"""
    return build_new_session_started_card()


def _clip_v2_button_label(label: str, *, max_chars: int = 54) -> str:
    cleaned = " ".join(str(label or "").split()).strip()
    if len(cleaned) <= max_chars:
        return cleaned
    return cleaned[: max_chars - 1].rstrip() + "…"


def build_haier_clarification_card_v2(
    request: Any,
    *,
    chat_id: str = "",
    chat_type: str | None = None,
) -> str:
    """构建飞书 Card Schema 2.0 主动澄清交互卡片（同时提供候选选项一键点选按钮与自定义输入框）。"""
    clarification_type = str(getattr(request, "clarification_type", "missing_info") or "missing_info")
    header_meta: dict[str, tuple[str, str, str]] = {
        "missing_info": ("wathet", "❓ 请补充研判目标信息", "待补充信息"),
        "ambiguous_requirement": ("blue", "🤔 请确认具体研判对象或范围", "待确认意图"),
        "approach_choice": ("blue", "🔀 请选择战略分析切入方向", "待选择方案"),
        "risk_confirmation": ("orange", "⚠️ 请确认关键操作事项", "需确认"),
        "suggestion": ("wathet", "💡 分析建议与方向确认", "待确认"),
    }
    template, title_text, tag_label = header_meta.get(
        clarification_type,
        ("blue", "🤔 请确认具体研判对象或诉求", "待澄清"),
    )

    body_elements: list[dict[str, Any]] = []
    raw_context = getattr(request, "context", None)
    if isinstance(raw_context, str) and raw_context.strip():
        body_elements.append(
            build_v2_callout_panel(
                f"**背景说明：**{raw_context.strip()}",
                tone="orange" if clarification_type == "risk_confirmation" else "blue",
            )
        )

    question_text = str(getattr(request, "question", "") or "").strip() or "请明确您希望分析的客户名称、商机ID或具体研判方向："
    question_md = question_text if ("\n" in question_text or "**" in question_text) else f"**{question_text}**"
    field_hints = tuple(getattr(request, "form_field_hints", ()) or ())
    if field_hints:
        hints_md = "\n".join(f"- {item}" for item in field_hints)
        question_md = f"{question_md}\n\n{hints_md}"
    body_elements.append({"tag": "markdown", "content": question_md})

    options = tuple(getattr(request, "options", ()) or ())
    option_ids = tuple(getattr(request, "option_ids", ()) or ())
    overflow_options = tuple(getattr(request, "overflow_options", ()) or ())
    callback_token = str(getattr(request, "callback_token", "") or "")

    if options:
        has_long_option = any(len(opt) > 54 for opt in options)
        option_intro = "👇 **方式一：点击下方候选选项快速确认**"
        if has_long_option or overflow_options:
            numbered_lines = [f"{idx}. {opt}" for idx, opt in enumerate((*options, *overflow_options), start=1)]
            option_intro = f"{option_intro}\n" + "\n".join(numbered_lines)
        body_elements.append({"tag": "markdown", "content": option_intro})

        option_buttons: list[dict[str, Any]] = []
        for idx, (opt_id, opt_label) in enumerate(zip(option_ids, options), start=1):
            display_label = f"{idx}. {_clip_v2_button_label(opt_label, max_chars=48)}" if has_long_option else _clip_v2_button_label(opt_label)
            opt_payload = {
                "action": "select_haier_clarification_option",
                "callback_token": callback_token,
                "option_id": opt_id,
                "option_value": opt_label,
            }
            option_buttons.append(
                _build_v2_callback_button(
                    text=display_label,
                    payload=opt_payload,
                    button_type="primary" if idx == 1 else "default",
                    name=f"clarify_opt_btn_{idx}",
                )
            )

        if len(option_buttons) <= 3 and all(len(opt) <= 14 for opt in options):
            body_elements.append(build_v2_action_buttons_row(option_buttons))
        else:
            body_elements.extend(option_buttons)

        body_elements.append({"tag": "hr"})
        custom_heading = "✍️ **方式二：自定义输入（填写具体客户全称 / 商机ID / 个性化分析要求）**"
    else:
        body_elements.append({"tag": "hr"})
        custom_heading = "✍️ **请在下方输入具体客户全称、商机ID或补充说明**"

    body_elements.append({"tag": "markdown", "content": custom_heading})

    placeholder_text = (
        str(getattr(request, "placeholder", "") or "").strip()
        or "例如：山东重工集团有限公司 / 商机ID / 具体关注的产业与风险维度..."
    )
    submit_custom_payload = {
        "action": "submit_haier_clarification_custom",
        "callback_token": callback_token,
        "chat_id": chat_id,
        "chat_type": chat_type or "p2p",
    }
    body_elements.append(
        {
            "tag": "form",
            "name": "haier_clarification_form",
            "elements": [
                {
                    "tag": "input",
                    "name": "clarification_custom_input",
                    "required": True,
                    "placeholder": {
                        "tag": "plain_text",
                        "content": _clip_v2_button_label(placeholder_text, max_chars=90),
                    },
                },
                {
                    "tag": "button",
                    "name": "submit_clarification_btn",
                    "type": "primary" if not options else "default",
                    "form_action_type": "submit",
                    "text": {
                        "tag": "plain_text",
                        "content": "确认提交",
                    },
                    "value": submit_custom_payload,
                    "behaviors": [
                        {
                            "type": "callback",
                            "value": submit_custom_payload,
                        }
                    ],
                },
            ],
        }
    )

    is_p2p = isinstance(chat_type, str) and chat_type.strip().lower() == "p2p"
    reply_tip = "直接发送文字消息" if is_p2p else "在群内 `@机器人` 发送文字消息"
    body_elements.append(
        {
            "tag": "markdown",
            "content": f"💡 *提示：仅本次提问发起人可提交卡片；您也可{reply_tip}直接补充说明。*",
        }
    )

    card: dict[str, Any] = {
        "schema": "2.0",
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": template,
            "title": {"tag": "plain_text", "content": title_text},
            "text_tag_list": [
                {
                    "tag": "text_tag",
                    "text": {"tag": "plain_text", "content": tag_label},
                    "color": "orange" if template == "orange" else "blue",
                }
            ],
        },
        "body": {
            "elements": body_elements,
        },
    }
    return json.dumps(card, ensure_ascii=False)


def build_haier_clarification_resolved_card_v2(
    *,
    answer_text: str,
    question: str = "",
    via_mode: str = "option",
) -> str:
    """澄清完成后原地替换原澄清卡片的脱敏确认状态卡（移除按钮与输入框，防止重复点击）。"""
    safe_answer = haier_redact_sensitive_text(str(answer_text or "").strip())
    if len(safe_answer) > 300:
        safe_answer = safe_answer[:297].rstrip() + "..."
    mode_label = {
        "option": "已选择候选项",
        "custom": "已提交自定义输入",
        "chat_reply": "已通过会话消息补充",
    }.get(via_mode, "已确认澄清内容")

    lines: list[str] = []
    clean_q = haier_redact_sensitive_text(str(question or "").strip())
    if clean_q:
        short_q = clean_q if len(clean_q) <= 160 else clean_q[:157].rstrip() + "..."
        lines.append(f"- **澄清问题**：{short_q}")
    lines.append(f"- **{mode_label}**：**{safe_answer or '（已补充）'}**")
    lines.append("- 🚀 正在基于您确认的信息继续执行战略商机核验与研判，请查看下方最新回复。")

    card = {
        "schema": "2.0",
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "green",
            "title": {"tag": "plain_text", "content": "✅ 澄清信息已确认"},
        },
        "body": {
            "elements": [
                {"tag": "markdown", "content": "\n".join(lines)},
            ]
        },
    }
    return json.dumps(card, ensure_ascii=False)


def build_status_card(
    *,
    vault_status: dict[str, Any] | None,
    thread_id: str | None,
    chat_id: str,
    chat_type: str | None,
    topic_id: str | None = None,
) -> str:
    """完全脱敏的当前群组/单聊活跃会话与个人海尔 CRM 凭证状态卡片（Card Schema 2.0，绝不回显任何凭证字符）。"""
    del chat_id, topic_id
    authenticated = bool(vault_status and vault_status.get("authenticated"))
    remaining_sec = int(vault_status.get("remaining_seconds", 0)) if isinstance(vault_status, dict) else 0
    remaining_min = max(1, remaining_sec // 60) if authenticated and remaining_sec > 0 else 0

    auth_line = (
        f"✅ **已认证**（仅运行内存保存，剩余有效约 **{_format_minutes_with_hours_zh(remaining_min)}**）"
        if authenticated
        else "⚪ **未认证**（发送 `/auth` 即可开启仅本人可见的专属安全认证）"
    )
    is_p2p = isinstance(chat_type, str) and chat_type.strip().lower() == "p2p"
    mode_line = (
        "单聊连续会话记忆（基于当前询问与历史会话记忆回答，点击回复底部「开启新的探讨」即可开启新会话）"
        if is_p2p
        else "群组共享会话记忆（不再拆分子话题；群内 `@机器人` 自动基于当前询问与历史会话记忆回答，点击回复底部「开启新的探讨」即可开启新会话，个人凭证严隔离）"
    )
    thread_line = f"`{thread_id}`" if thread_id else "待下一条提问时自动初始化新会话"

    card = {
        "schema": "2.0",
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "blue",
            "title": {"tag": "plain_text", "content": "📌 战略商机助手会话与凭证状态"},
        },
        "body": {
            "elements": [
                {
                    "tag": "markdown",
                    "content": (
                        f"- **个人 CRM 凭证状态**：{auth_line}\n"
                        f"- **当前活跃会话 ID**：{thread_line}\n"
                        f"- **会话协作模式**：{mode_line}"
                    ),
                },
            ]
        },
    }
    return json.dumps(card, ensure_ascii=False)


def build_help_card(
    *,
    chat_id: str,
    chat_type: str | None,
    topic_id: str | None = None,
) -> str:
    """海尔政企战略商机智能分析助手使用指南卡片（Card Schema 2.0，群组共享会话记忆 + 底部「开启新的探讨」模式）。"""
    del chat_id, chat_type, topic_id
    card = {
        "schema": "2.0",
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": "blue",
            "title": {"tag": "plain_text", "content": "📖 海尔政企战略商机智能分析助手使用指南"},
        },
        "body": {
            "elements": [
                {
                    "tag": "markdown",
                    "content": (
                        "**1. 群组共享会话记忆与「开启新的探讨」机制**\n"
                        "- **群内 `@机器人` 直接作答（不拆分子话题）**：在群组中 `@机器人` 提问，机器人将直接在群聊内基于您的询问与当前会话历史记忆进行回答。\n"
                        "  - 示例：`@机器人 分析商机 SJ2026001`\n"
                        "  - 示例：`@机器人 分析客户 山东重工集团`\n"
                        "- **多人连续记忆追问**：同一群组内多位成员继续 `@机器人` 提问时，自动共享当前活跃探讨会话的历史记忆（个人海尔 CRM 凭证严格按每位发言人独立隔离）。\n"
                        "- **一键开启新会话**：每条返回消息底部均附带 **「开启新的探讨」** 按钮，点击该按钮（或发送 `/new`、`开启新的探讨`）即可隔离旧记忆、开启全新的探讨会话。\n\n"
                        "**2. 常用指令**\n"
                        "- `/new`（或点击卡片底部 `开启新的探讨`、发送 `开启新的探讨` / `/reset` / `新建会话`）：开启全新的探讨会话\n"
                        "- `/auth`（或 `绑定凭证`、`更新Token`）：弹出仅本人可见的专属加密认证卡片\n"
                        "- `/logout`（或 `注销凭证`、`退出登录`）：立即从运行内存中擦除个人凭证\n"
                        "- `/status`（或 `状态`）：查看个人凭证有效状态（脱敏）与当前活跃会话信息\n"
                        "- `/compact`（或 `压缩上下文`、`压缩会话`）：主动将当前会话早期历史消息压缩为摘要（系统亦已内置全自动上下文压缩护栏）\n"
                        "- `/help`（或 `帮助`）：查看本帮助指南\n\n"
                        "**3. 安全与数据口径红线**\n"
                        "- **零落盘凭证与仅本人可见**：个人单点登录凭证仅驻留内存（默认有效 20 小时），群聊认证卡片严格仅本人可见，绝不写入磁盘、日志或大模型提示词；严禁在聊天框直接粘贴明文凭证。\n"
                        "- **本地附件屏蔽**：自动忽略会话中本地上传的文件与图片，研判事实仅源自 **政企CRM-MCP** 与 **五维公开网络情报**，各模块均附独立「口径说明」标注面板。"
                    ),
                },
            ]
        },
    }
    return json.dumps(card, ensure_ascii=False)


def build_compact_result_card(
    *,
    status: str,
    thread_id: str | None = None,
    removed_count: int = 0,
    preserved_count: int = 0,
) -> str:
    """构建飞书会话上下文压缩结果反馈卡片（Card Schema 2.0）。"""
    safe_tid = f"`{haier_redact_sensitive_text(thread_id)}`" if thread_id else "尚未初始化"
    if status == "compacted":
        template = "green"
        title = "✅ 当前会话历史上下文压缩完成"
        body_md = (
            f"- **当前活跃会话 ID**：{safe_tid}\n"
            f"- **压缩效果**：已将 **{removed_count}** 条早期历史消息提炼为结构化记忆摘要，并完整保留最近 **{preserved_count}** 条活跃上下文。\n"
            "- **继续追问**：您与团队成员可在当前群组内继续 `@机器人` 深入追问，核心商机结论不会丢失。"
        )
    elif status == "already_compact":
        template = "blue"
        title = "ℹ️ 当前会话上下文已处于精简状态"
        body_md = (
            f"- **当前活跃会话 ID**：{safe_tid}\n"
            "- **状态说明**：当前会话历史消息体量较小，无需额外压缩（系统已在每次模型调用边界自动守护上下文窗口余量）。"
        )
    elif status == "busy":
        template = "orange"
        title = "⏳ 当前会话正在执行研判任务"
        body_md = (
            f"- **当前活跃会话 ID**：{safe_tid}\n"
            "- **状态说明**：当前会话有正在运行中的分析任务（运行期间四级自动上下文压缩已实时生效）；如需手动归档压缩，请待本轮报告输出完成后再执行 `/compact`。"
        )
    elif status == "no_thread":
        template = "blue"
        title = "ℹ️ 当前暂无活跃历史对话记录"
        body_md = (
            "- **状态说明**：当前会话尚未积累多轮历史记录，无需手动压缩；直接发送 **商机ID** 或 **客户名称**（群聊请 `@机器人`）即可开始研判。"
        )
    else:
        template = "blue"
        title = "🛡️ 自动上下文压缩护栏已就绪"
        body_md = (
            f"- **当前活跃会话 ID**：{safe_tid}\n"
            "- **状态说明**：暂未执行离线检查点归档，但运行时四级自动上下文压缩与窗口自愈重试图层已全程开启，可直接继续提问。"
        )

    card = {
        "schema": "2.0",
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": template,
            "title": {"tag": "plain_text", "content": title},
        },
        "body": {
            "elements": [
                {
                    "tag": "markdown",
                    "content": body_md,
                }
            ]
        },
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


# ---------------------------------------------------------------------------
# GFM Markdown -> 飞书 Card Schema 2.0 可视化 AST 编译器、元素级分片器与 230099 降级构建器
# ---------------------------------------------------------------------------

# 飞书单卡最多允许 5 个原生 table 组件；保留 1 个安全裕度上限设为 4，第 5 个及以上表格自动降级为结构化键值面板
FEISHU_V2_MAX_TABLES_PER_CARD = 4
FEISHU_V2_CARD_SAFE_MAX_BYTES = 24 * 1024
FEISHU_V2_MAX_CARDS_PER_REPLY = 10

_V2_LONE_SURROGATE_RE = re.compile("[\ud800-\udfff]")
_V2_MD_IMAGE_RE = re.compile(r"!\[(?P<alt>[^\]]*)\]\((?P<target>[^)\s]*)[^)]*\)")
_V2_INLINE_CODE_RE = re.compile(r"(?<!`)(?P<ticks>`+)(?!`)[^\n]*?(?<!`)(?P=ticks)(?!`)")
_V2_FENCE_OPEN_RE = re.compile(r"^[ \t]*(?P<fence>`{3,}|~{3,})(?P<info>[^\n]*)$")
_V2_HR_LINE_RE = re.compile(r"^[ \t]*(?:-{3,}|\*{3,}|_{3,})[ \t]*$")
_V2_ATX_HEADING_RE = re.compile(r"^[ \t]*(?P<hashes>#{1,6})[ \t]+(?P<title>.+?)[ \t]*#*[ \t]*$")
_V2_BLOCKQUOTE_LINE_RE = re.compile(r"^[ \t]*>(?:[ \t]*>)*[ \t]?(?P<body>.*)$")
_V2_HTML_BR_RE = re.compile(r"<br\s*/?>", re.IGNORECASE)
_V2_TASK_UNCHECKED_RE = re.compile(r"^([ \t]*(?:[-*+]|\d+\.)[ \t]+)\[ \](?=[ \t])")
_V2_TASK_CHECKED_RE = re.compile(r"^([ \t]*(?:[-*+]|\d+\.)[ \t]+)\[[xX]\](?=[ \t])")
_V2_TABLE_ALIGN_CELL_RE = re.compile(r"^:?-{1,}:?$")
_V2_PARTIAL_STREAM_SEP_RE = re.compile(r"^[ \t]*\|[ \t:\-|]*$")
_V2_NUMBERED_MODULE_TITLE_RE = re.compile(r"^(?:[1-9]\d*[\.、．]|[一二三四五六七八九十]+[、．\.]|模块[一二三四五六七八九十\d]+)")
_V2_REDUNDANT_REPORT_H1_RE = re.compile(
    r"^(?:【[^】]*报告】\s*)?(?P<subject>.*?)(?:战略(?:用户)?商机|商机智能|客户商机)?(?:智能)?(?:研判|分析|评估)报告[】\s]*$"
)
_V2_LEADING_EMOJI_RE = re.compile(r"^[\U0001F300-\U0001FAFF\u2600-\u27BF📌📊🚨⚠️🛡️💡🔍📋🏢🔗⚖️🎯🔹▍▪⏱️🖥️📏]")
_V2_STANDALONE_HIGH_RISK_ALERT_RE = re.compile(r"^[ \t]*(?:🚨|⚠️|\*{0,2}【?高危(?:预警|风险|信号|提示|提醒))")

_OPPORTUNITY_RATING_SPECS: tuple[tuple[str, str], ...] = (
    ("战略深耕", "blue"),
    ("重点跟进", "turquoise"),
    ("长期培育", "wathet"),
    ("审慎控制投入", "orange"),
)

_EXPLICIT_RATING_RE = re.compile(
    r"(?:商机定级|综合定级|建议定级|定级结论|评级结论)[：:\s]*\*{0,2}【?(战略深耕|重点跟进|长期培育|审慎控制投入)】?\*{0,2}"
)

_INLINE_BADGE_COLOR_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?<!'>)(可信度(?:评级)?[：:]\s*高)(?!</font>)"), "<font color='green'>\\1</font>"),
    (re.compile(r"(?<!'>)(可信度(?:评级)?[：:]\s*中)(?!</font>)"), "<font color='orange'>\\1</font>"),
    (re.compile(r"(?<!'>)(可信度(?:评级)?[：:]\s*低)(?!</font>)"), "<font color='grey'>\\1</font>"),
    (re.compile(r"(?<!'>)(高风险)(?!</font>)"), "<font color='red'>\\1</font>"),
    (re.compile(r"(?<!'>)(中风险)(?!</font>)"), "<font color='orange'>\\1</font>"),
    (re.compile(r"(?<!'>)(低风险)(?!</font>)"), "<font color='green'>\\1</font>"),
)

_DOUBLE_ESCAPED_CHAR_COSTS: dict[str, int] = {'"': 4, "\\": 4, "\b": 3, "\f": 3, "\n": 3, "\r": 3, "\t": 3}


def _double_escaped_json_bytes(serialized_card_json: str) -> int:
    """精确估算序列化卡片 JSON 字符串再嵌入飞书请求体 `content` 字段后的 UTF-8 字节开销。"""
    total = 0
    for ch in serialized_card_json:
        esc = _DOUBLE_ESCAPED_CHAR_COSTS.get(ch)
        if esc is not None:
            total += esc
            continue
        code = ord(ch)
        if code < 0x20:
            total += 7
        elif code < 0x80:
            total += 1
        elif code < 0x800:
            total += 2
        elif code < 0x10000:
            total += 3
        else:
            total += 4
    return total


def _apply_outside_inline_code(text: str, transform: Callable[[str], str]) -> str:
    """仅对非行内代码片段执行转换，确保反引号内的字面量原样保留。"""
    if "`" not in text:
        return transform(text)
    parts: list[str] = []
    cursor = 0
    for match in _V2_INLINE_CODE_RE.finditer(text):
        parts.append(transform(text[cursor : match.start()]))
        parts.append(match.group(0))
        cursor = match.end()
    parts.append(transform(text[cursor:]))
    return "".join(parts)


def _sanitize_inline_markdown(text: str, *, highlight_badges: bool = True) -> str:
    """规范化单段或单元格内的飞书 Card 2.0 Markdown：修复外链图片、`<br>`、复选框与可信度/风险色彩标记。"""
    if not text:
        return ""
    cleaned = _V2_LONE_SURROGATE_RE.sub("\ufffd", text)

    def _transform_segment(seg: str) -> str:
        out = _V2_HTML_BR_RE.sub("\n", seg)
        if "![" in out:
            out = _V2_MD_IMAGE_RE.sub(lambda m: f"[{m.group('alt')}]({m.group('target')})", out)
        if highlight_badges:
            for pattern, replacement in _INLINE_BADGE_COLOR_RULES:
                out = pattern.sub(replacement, out)
        return out

    normalized = _apply_outside_inline_code(cleaned, _transform_segment)
    out_lines: list[str] = []
    for raw_line in normalized.split("\n"):
        line = _V2_TASK_UNCHECKED_RE.sub(r"\1☐", raw_line)
        line = _V2_TASK_CHECKED_RE.sub(r"\1☑️", line)
        out_lines.append(line)
    return "\n".join(out_lines)


def _strip_wrapping_bold(text: str) -> str:
    """剥离整段外层成对包裹的 `**...**`，避免标题或表头重复嵌套加粗符号。"""
    s = text.strip()
    while len(s) >= 4 and s.startswith("**") and s.endswith("**") and "**" not in s[2:-2]:
        s = s[2:-2].strip()
    return s


def _split_gfm_table_row(line: str) -> list[str]:
    """按 GFM 规范切分表格行：保护转义竖线 `\\|` 与行内代码中的 `|`，自动剥离首尾边界竖线。"""
    placeholder_pipe = "\x00FEISHU_ESCAPED_PIPE\x00"
    protected = line.replace(r"\|", placeholder_pipe)

    if "`" in protected:
        buf: list[str] = []
        cursor = 0
        for span in _V2_INLINE_CODE_RE.finditer(protected):
            buf.append(protected[cursor : span.start()])
            buf.append(span.group(0).replace("|", placeholder_pipe))
            cursor = span.end()
        buf.append(protected[cursor:])
        protected = "".join(buf)

    stripped = protected.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]

    return [cell.replace(placeholder_pipe, "|").strip() for cell in stripped.split("|")]


def _parse_gfm_alignment_row(line: str, expected_cols: int) -> list[str] | None:
    """若 `line` 是合法的 GFM 表格对齐分隔行（如 `| :--- | :---: | ---: |`），返回每列对齐枚举列表，否则返回 `None`。"""
    if "|" not in line:
        return None
    cells = _split_gfm_table_row(line)
    if len(cells) < 2 or len(cells) != expected_cols:
        return None
    alignments: list[str] = []
    for cell in cells:
        c = cell.strip()
        if not c or not _V2_TABLE_ALIGN_CELL_RE.match(c):
            return None
        if c.startswith(":") and c.endswith(":"):
            alignments.append("center")
        elif c.endswith(":"):
            alignments.append("right")
        else:
            alignments.append("left")
    return alignments


def _clean_table_header_name(raw_header: str, col_index: int) -> str:
    """清理表头列显示名称：转换 `<br>` 为空格并移除外层 `**` 与反引号，防止表头出现裸 Markdown 源码。"""
    text = _V2_HTML_BR_RE.sub(" ", raw_header)
    text = _strip_wrapping_bold(text)
    text = text.replace("**", "").replace("`", "").strip()
    text = re.sub(r"\s+", " ", text)
    return text or f"列{col_index + 1}"


def _build_native_v2_table_element(
    headers: list[str],
    alignments: list[str],
    rows: list[list[str]],
) -> dict[str, Any]:
    """构建飞书 Card Schema 2.0 原生 `table` 组件。"""
    col_count = len(headers)
    columns: list[dict[str, Any]] = []
    for idx, raw_hdr in enumerate(headers):
        col_key = f"col_{idx}"
        align = alignments[idx] if idx < len(alignments) else "left"
        columns.append(
            {
                "name": col_key,
                "display_name": _clean_table_header_name(raw_hdr, idx),
                "width": "auto",
                "data_type": "lark_md",
                "horizontal_align": align,
            }
        )

    formatted_rows: list[dict[str, str]] = []
    for raw_cells in rows:
        normalized_cells = list(raw_cells[:col_count])
        if len(raw_cells) > col_count and col_count >= 1:
            overflow_tail = " / ".join(c for c in raw_cells[col_count - 1 :] if c)
            normalized_cells[col_count - 1] = overflow_tail
        while len(normalized_cells) < col_count:
            normalized_cells.append("—")

        row_obj: dict[str, str] = {}
        for idx, cell_val in enumerate(normalized_cells):
            cleaned_cell = _sanitize_inline_markdown(cell_val.strip()).replace("|", "｜")
            row_obj[f"col_{idx}"] = cleaned_cell if cleaned_cell else "—"
        formatted_rows.append(row_obj)

    page_size = min(10, max(5, len(formatted_rows)))
    return {
        "tag": "table",
        "page_size": page_size,
        "row_height": "middle",
        "header_style": {
            "text_align": "left",
            "text_size": "normal",
            "background_style": "grey",
            "text_color": "default",
            "bold": True,
            "lines": 1,
        },
        "columns": columns,
        "rows": formatted_rows,
    }


def _render_table_as_structured_panel(
    headers: list[str],
    rows: list[list[str]],
    *,
    allow_containers: bool = True,
) -> dict[str, Any]:
    """当单卡超过 4 个原生表格上限或处于 `230099` 安全降级模式时，将表格渲染为无裸管道符的结构化键值列表面板。"""
    col_names = [_clean_table_header_name(h, idx) for idx, h in enumerate(headers)]
    col_count = max(1, len(col_names))
    bullet_lines: list[str] = []
    for raw_cells in rows:
        padded = list(raw_cells[:col_count])
        if len(raw_cells) > col_count:
            padded[col_count - 1] = " / ".join(c for c in raw_cells[col_count - 1 :] if c)
        while len(padded) < col_count:
            padded.append("—")
        kv_segments: list[str] = []
        for c_idx, cell_val in enumerate(padded):
            clean_val = _sanitize_inline_markdown(cell_val.strip()).replace("\n", " ").replace("|", "｜").strip() or "—"
            kv_segments.append(f"**{col_names[c_idx]}**：{clean_val}")
        bullet_lines.append("• " + "　｜　".join(kv_segments))

    content_md = "\n".join(bullet_lines) if bullet_lines else "• **表头字段**：" + "　｜　".join(col_names)
    if allow_containers:
        return build_v2_callout_panel(content_md, tone="grey")
    return {"tag": "markdown", "content": content_md}


def extract_report_header_metadata(
    markdown_text: str,
    *,
    is_high_risk: bool = False,
) -> tuple[str, str | None, list[dict[str, Any]]]:
    """提取研判报告顶部主体副标题与定级/风险彩色标签（`text_tag_list`），并剥离与卡片头重复的首行 `# ...报告` 标题。"""
    if not isinstance(markdown_text, str) or not markdown_text.strip():
        return markdown_text or "", None, []

    lines = markdown_text.splitlines()
    subtitle: str | None = None

    # 跳过前导空白与前导元数据引用块（如源消息预览或附件屏蔽提示），检查首个正文章节标题是否为冗余总标题
    idx = 0
    while idx < len(lines):
        s = lines[idx].strip()
        if not s or s.startswith(">"):
            idx += 1
            continue
        heading_match = _V2_ATX_HEADING_RE.match(lines[idx])
        if heading_match and len(heading_match.group("hashes")) <= 2:
            clean_title = _strip_wrapping_bold(heading_match.group("title")).strip()
            if not _V2_NUMBERED_MODULE_TITLE_RE.match(clean_title):
                h1_match = _V2_REDUNDANT_REPORT_H1_RE.match(clean_title)
                if h1_match is not None:
                    raw_subject = (h1_match.group("subject") or "").strip(" ：:-—|｜【】[]《》")
                    if raw_subject and len(raw_subject) <= 48:
                        subtitle = raw_subject
                    del lines[idx]
                    while idx < len(lines) and not lines[idx].strip():
                        del lines[idx]
        break

    cleaned_markdown = "\n".join(lines)

    # 提取四档标准商机定级胶囊标签（优先匹配「商机定级：XXX」显式声明）
    detected_rating: tuple[str, str] | None = None
    explicit_hit = _EXPLICIT_RATING_RE.search(cleaned_markdown)
    if explicit_hit:
        rating_name = explicit_hit.group(1)
        for label, color in _OPPORTUNITY_RATING_SPECS:
            if label == rating_name:
                detected_rating = (label, color)
                break
    if detected_rating is None:
        for label, color in _OPPORTUNITY_RATING_SPECS:
            if label in cleaned_markdown:
                detected_rating = (label, color)
                break

    tags: list[dict[str, Any]] = []
    if detected_rating is not None:
        tags.append(
            {
                "tag": "text_tag",
                "text": {"tag": "plain_text", "content": detected_rating[0]},
                "color": detected_rating[1],
            }
        )

    if is_high_risk:
        tags.append(
            {
                "tag": "text_tag",
                "text": {"tag": "plain_text", "content": "高危风险预警"},
                "color": "red",
            }
        )
    elif _KOUJING_MARKER in cleaned_markdown or "综合风险评估" in cleaned_markdown:
        tags.append(
            {
                "tag": "text_tag",
                "text": {"tag": "plain_text", "content": "风险可控"},
                "color": "green",
            }
        )

    return cleaned_markdown, subtitle, tags[:3]


def _format_v2_heading_markdown(level: int, raw_title: str) -> str:
    """将 1～6 级 Markdown 标题编译为飞书 Card 2.0 原生视觉标题（彻底消除裸露的 `###` / `####` 井号源码）。"""
    clean_title = _sanitize_inline_markdown(_strip_wrapping_bold(raw_title), highlight_badges=False).strip()
    if not clean_title:
        return ""
    if level <= 3:
        has_icon = bool(_V2_LEADING_EMOJI_RE.match(clean_title))
        if has_icon:
            return f"## {clean_title}"
        if level <= 2 or _V2_NUMBERED_MODULE_TITLE_RE.match(clean_title):
            return f"## 📌 {clean_title}"
        return f"## 🔹 {clean_title}"
    if level == 4:
        return f"**▍ {clean_title}**"
    return f"**▪ {clean_title}**"


def _compile_blockquote_element(quote_lines: list[str], *, allow_containers: bool = True) -> dict[str, Any] | None:
    """将剥离了全部前导 `>` 符号的引用块分类编译为「口径说明」灰底面板、高危红底警示面板或蓝底引用面板。"""
    normalized_lines = [line.rstrip() for line in quote_lines]
    while normalized_lines and not normalized_lines[0].strip():
        normalized_lines.pop(0)
    while normalized_lines and not normalized_lines[-1].strip():
        normalized_lines.pop()
    if not normalized_lines:
        return None

    joined = "\n".join(normalized_lines).strip()
    formatted = _sanitize_inline_markdown(joined)

    if _KOUJING_MARKER in joined:
        if not _V2_LEADING_EMOJI_RE.match(formatted):
            formatted = f"📏 {formatted}"
        return build_v2_callout_panel(formatted, tone="grey") if allow_containers else {"tag": "markdown", "content": formatted}

    if any(
        marker in joined
        for marker in (
            "智能研判核验进度",
            "本次研判数据核验摘要",
            "运行统计：",
            "运行统计:",
        )
    ):
        return build_v2_callout_panel(formatted, tone="grey") if allow_containers else {"tag": "markdown", "content": formatted}

    if "正在实时生成研判报告" in joined:
        return build_v2_callout_panel(formatted, tone="blue") if allow_containers else {"tag": "markdown", "content": formatted}

    if has_high_risk_signal(joined):
        if not _V2_LEADING_EMOJI_RE.match(formatted):
            formatted = f"🚨 {formatted}"
        return build_v2_callout_panel(formatted, tone="red") if allow_containers else {"tag": "markdown", "content": formatted}

    return build_v2_callout_panel(formatted, tone="blue") if allow_containers else {"tag": "markdown", "content": formatted}


def compile_markdown_to_feishu_v2_elements(
    markdown_text: str,
    *,
    is_streaming: bool = False,
    max_tables: int | None = FEISHU_V2_MAX_TABLES_PER_CARD,
    allow_containers: bool = True,
) -> list[dict[str, Any]]:
    """将大模型输出的 GFM Markdown 编译为飞书 Card Schema 2.0 `body.elements` 可视化组件序列。

    核心能力：
    1. 完整保护 ```` ```text ... ``` ```` 代码围栏（流式输出未闭合时自动补齐闭合围栏）。
    2. 一至三级章节标题前自动插入原生 `{"tag": "hr"}` 分隔线并编译为 `## 📌 ...` 视觉标题；四至六级深层子标题转为 `**▍ 子标题**`，零裸露 `###`/`####`。
    3. GFM 管道表格编译为飞书 Card 2.0 原生 `table` 组件（单卡上限默认 4 个，超限表格自动降级为无裸 `|` 的结构化键值面板；流式半截表头平滑过渡不闪烁 `|---|`）。
    4. `> **口径说明：**`、高危预警与常规 `>` 引用块剥离全部裸 `>` 符号后编译为语义配色的 `interactive_container` 标注面板。
    5. 独立 `---` / `***` / `___` 编译为原生 `{"tag": "hr"}`。
    """
    if not isinstance(markdown_text, str):
        return [{"tag": "markdown", "content": ""}]

    working_text = _V2_LONE_SURROGATE_RE.sub("\ufffd", markdown_text).replace("\r\n", "\n").replace("\r", "\n")
    has_stream_cursor = False
    if is_streaming and working_text.rstrip().endswith("▉"):
        has_stream_cursor = True
        working_text = re.sub(r"[ \t]*▉[ \t]*$", "", working_text)

    if not working_text.strip():
        placeholder = "⏳ 正在处理中… ▉" if has_stream_cursor else ""
        return [{"tag": "markdown", "content": placeholder}]

    lines = working_text.split("\n")
    total_lines = len(lines)
    elements: list[dict[str, Any]] = []
    paragraph_buf: list[str] = []
    native_table_count = 0

    def _append_hr() -> None:
        if elements and elements[-1].get("tag") != "hr":
            elements.append({"tag": "hr"})

    def _append_markdown_chunk(md_chunk: str) -> None:
        cleaned_md = md_chunk.strip("\n")
        if not cleaned_md.strip():
            return
        if elements and elements[-1].get("tag") == "markdown":
            prev = elements[-1]["content"]
            elements[-1]["content"] = f"{prev}\n\n{cleaned_md}" if prev else cleaned_md
        else:
            elements.append({"tag": "markdown", "content": cleaned_md})

    def _flush_paragraph() -> None:
        if not paragraph_buf:
            return
        raw_para = "\n".join(paragraph_buf).strip("\n")
        paragraph_buf.clear()
        if not raw_para.strip():
            return
        formatted_para = _sanitize_inline_markdown(raw_para)
        if allow_containers and _V2_STANDALONE_HIGH_RISK_ALERT_RE.match(raw_para) and has_high_risk_signal(raw_para):
            elements.append(build_v2_callout_panel(formatted_para, tone="red"))
            return
        _append_markdown_chunk(formatted_para)

    i = 0
    while i < total_lines:
        line = lines[i]

        # 1. 代码围栏块（```text ... ``` 等）：原样无损保留，流式未闭合时自动补齐闭合围栏
        fence_match = _V2_FENCE_OPEN_RE.match(line)
        if fence_match is not None:
            _flush_paragraph()
            fence_marker = fence_match.group("fence")
            fence_char = fence_marker[0]
            fence_len = len(fence_marker)
            close_re = re.compile(rf"^[ \t]*{re.escape(fence_char)}{{{fence_len},}}[ \t]*$")
            code_lines = [line]
            i += 1
            closed = False
            while i < total_lines:
                code_lines.append(lines[i])
                if close_re.match(lines[i]):
                    closed = True
                    i += 1
                    break
                i += 1
            if not closed:
                code_lines.append(fence_marker)
            _append_markdown_chunk("\n".join(code_lines))
            continue

        # 2. 空行：冲刷当前普通文本段落
        if not line.strip():
            _flush_paragraph()
            i += 1
            continue

        # 3. 独立水平分隔线（--- / *** / ___）
        if _V2_HR_LINE_RE.match(line):
            _flush_paragraph()
            _append_hr()
            i += 1
            continue

        # 4. ATX 标题（# ～ ######）
        heading_match = _V2_ATX_HEADING_RE.match(line)
        if heading_match is not None:
            _flush_paragraph()
            level = len(heading_match.group("hashes"))
            rendered_heading = _format_v2_heading_markdown(level, heading_match.group("title"))
            if rendered_heading:
                if level <= 3:
                    _append_hr()
                    # 一至三级章节标题独立开启新的 markdown 元素，便于超长卡片在模块边界精确切分
                    elements.append({"tag": "markdown", "content": rendered_heading})
                else:
                    _append_markdown_chunk(rendered_heading)
            i += 1
            continue

        # 5. 引用块（> **口径说明：** / 高危告警引用 / 普通引用）：彻底剥离全部前导 `>`
        quote_match = _V2_BLOCKQUOTE_LINE_RE.match(line)
        if quote_match is not None:
            _flush_paragraph()
            quote_lines: list[str] = []
            while i < total_lines:
                qm = _V2_BLOCKQUOTE_LINE_RE.match(lines[i])
                if qm is None:
                    break
                quote_lines.append(qm.group("body"))
                i += 1
            callout_el = _compile_blockquote_element(quote_lines, allow_containers=allow_containers)
            if callout_el is not None:
                elements.append(callout_el)
            continue

        # 6. GFM 管道表格（含流式末尾半截表格平滑防护）
        if "|" in line:
            header_cells = _split_gfm_table_row(line)
            if len(header_cells) >= 2 and any(c.strip() for c in header_cells):
                if i + 1 < total_lines:
                    alignments = _parse_gfm_alignment_row(lines[i + 1], len(header_cells))
                    if alignments is not None:
                        _flush_paragraph()
                        i += 2
                        data_rows: list[list[str]] = []
                        while i < total_lines:
                            row_line = lines[i]
                            if (
                                not row_line.strip()
                                or "|" not in row_line
                                or _V2_FENCE_OPEN_RE.match(row_line) is not None
                                or _V2_ATX_HEADING_RE.match(row_line) is not None
                                or _V2_BLOCKQUOTE_LINE_RE.match(row_line) is not None
                                or _V2_HR_LINE_RE.match(row_line) is not None
                            ):
                                break
                            # 容错：若模型在数据行中间偶发重输出一行 `|---|---|` 分隔行则自动跳过
                            if _parse_gfm_alignment_row(row_line, len(header_cells)) is not None:
                                i += 1
                                continue
                            data_rows.append(_split_gfm_table_row(row_line))
                            i += 1

                        if not data_rows:
                            preview_cols = "　｜　".join(
                                _clean_table_header_name(h, idx) for idx, h in enumerate(header_cells)
                            )
                            _append_markdown_chunk(f"📊 **表格字段**：{preview_cols}")
                            continue

                        can_use_native_table = (
                            (max_tables is None or native_table_count < max_tables)
                            and 2 <= len(header_cells) <= 20
                        )
                        if can_use_native_table:
                            elements.append(_build_native_v2_table_element(header_cells, alignments, data_rows))
                            native_table_count += 1
                        else:
                            elements.append(
                                _render_table_as_structured_panel(
                                    header_cells,
                                    data_rows,
                                    allow_containers=allow_containers,
                                )
                            )
                        continue

                    # 流式输出末尾刚好停在未敲完的 `| ---` 分隔行上：隐藏裸 `| ---` 并渲染平滑表头预览
                    if is_streaming and i + 1 == total_lines - 1 and _V2_PARTIAL_STREAM_SEP_RE.match(lines[i + 1]):
                        _flush_paragraph()
                        preview_cols = "　｜　".join(
                            _clean_table_header_name(h, idx) for idx, h in enumerate(header_cells)
                        )
                        _append_markdown_chunk(f"📊 **正在生成数据表**：{preview_cols}")
                        i += 2
                        continue
                elif is_streaming and i == total_lines - 1 and line.lstrip().startswith("|"):
                    _flush_paragraph()
                    preview_cols = "　｜　".join(
                        _clean_table_header_name(h, idx) for idx, h in enumerate(header_cells)
                    )
                    _append_markdown_chunk(f"📊 **正在生成数据表**：{preview_cols}")
                    i += 1
                    continue

        # 7. 普通文本或列表行
        paragraph_buf.append(line)
        i += 1

    _flush_paragraph()

    # 清理首尾多余的水平分隔线
    while elements and elements[0].get("tag") == "hr":
        elements.pop(0)
    while elements and elements[-1].get("tag") == "hr":
        elements.pop()

    if not elements:
        elements.append({"tag": "markdown", "content": ""})

    if has_stream_cursor:
        last_el = elements[-1]
        if last_el.get("tag") == "markdown":
            content = last_el.get("content", "")
            if content.rstrip().endswith("```"):
                last_el["content"] = f"{content}\n\n⏳ *正在生成研判内容…* ▉"
            else:
                last_el["content"] = f"{content} ▉" if content else "▉"
        else:
            elements.append({"tag": "markdown", "content": "⏳ *正在生成研判内容…* ▉"})

    return elements


def _build_haier_footer_elements(
    *,
    chat_id: str,
    chat_type: str | None = None,
    show_reauth_button: bool = False,
    execution_trace_summary: str | None = None,
    allow_containers: bool = True,
) -> list[dict[str, Any]]:
    """构建返回消息底部的数据核验摘要面板与「开启新的探讨」按钮（用于一键开启全新会话）。"""
    del show_reauth_button
    footer: list[dict[str, Any]] = []
    if isinstance(execution_trace_summary, str) and execution_trace_summary.strip():
        clean_trace = haier_redact_sensitive_text(execution_trace_summary.strip())
        clean_trace = re.sub(r"^[ \t]*>(?:[ \t]*>)*[ \t]*", "", clean_trace).strip()
        if clean_trace:
            footer.append({"tag": "hr"})
            if allow_containers:
                footer.append(build_v2_callout_panel(clean_trace, tone="grey"))
            else:
                footer.append({"tag": "markdown", "content": f"<font color='grey'>{clean_trace}</font>"})

    new_discussion_payload = {
        "action": "new_opportunity_session",
        "chat_id": chat_id,
        "chat_type": chat_type or "group",
    }
    footer.append({"tag": "hr"})
    footer.append(
        build_v2_action_buttons_row(
            [
                _build_v2_callback_button(
                    text=NEW_DISCUSSION_BUTTON_TEXT,
                    payload=new_discussion_payload,
                    button_type="primary",
                    name="start_new_discussion_btn",
                )
            ]
        )
    )
    return footer


def _assemble_haier_report_card_v2(
    body_elements: list[dict[str, Any]],
    *,
    is_high_risk: bool,
    subtitle: str | None = None,
    header_tags: list[dict[str, Any]] | None = None,
    part_index: int | None = None,
    total_parts: int | None = None,
) -> str:
    """组装完整的海尔战略商机研判报告飞书 Card Schema 2.0 JSON 字符串。"""
    header_title = (
        "🚨 战略商机智能研判报告（触发高危风险预警）"
        if is_high_risk
        else "📊 海尔政企战略商机智能研判报告"
    )
    header: dict[str, Any] = {
        "template": "red" if is_high_risk else "blue",
        "title": {"tag": "plain_text", "content": header_title},
    }
    if isinstance(subtitle, str) and subtitle.strip():
        header["subtitle"] = {"tag": "plain_text", "content": subtitle.strip()}

    effective_tags = list(header_tags or [])
    if part_index is not None and total_parts is not None and total_parts > 1:
        effective_tags = effective_tags[:2] + [
            {
                "tag": "text_tag",
                "text": {"tag": "plain_text", "content": f"第 {part_index}/{total_parts} 页"},
                "color": "neutral",
            }
        ]
    if effective_tags:
        header["text_tag_list"] = effective_tags[:3]

    cleaned_elements = [el for el in body_elements if isinstance(el, dict)]
    while cleaned_elements and cleaned_elements[0].get("tag") == "hr":
        cleaned_elements.pop(0)
    if not cleaned_elements:
        cleaned_elements = [{"tag": "markdown", "content": ""}]

    card: dict[str, Any] = {
        "schema": "2.0",
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": header,
        "body": {"elements": cleaned_elements},
    }
    return json.dumps(card, ensure_ascii=False)


def _extract_streaming_report_body_for_risk_check(markdown_text: str) -> str:
    """在流式进度卡中仅对实际报告正文部分执行高危信号检测，避免检索关键词误触发红头告警。"""
    stripped = (markdown_text or "").lstrip()
    if stripped.startswith(">") and "智能研判核验进度" in stripped.split("\n", 1)[0]:
        return ""
    if stripped.startswith(">") and "正在实时生成研判报告" in stripped.split("\n", 1)[0]:
        parts = re.split(r"\n[ \t]*---+[ \t]*\n", stripped, maxsplit=1)
        return parts[1] if len(parts) > 1 else ""
    if stripped.startswith("🖥️ **Agent 实时运行日志**"):
        parts = re.split(r"\n[ \t]*---+[ \t]*\n", stripped, maxsplit=1)
        return parts[1] if len(parts) > 1 else ""
    return markdown_text


def build_haier_streaming_card_v2(markdown_text: str) -> str:
    """构建实时运行进度与流式报告输出期（`is_final=False`）的飞书 Card Schema 2.0 卡片 JSON。

    与终版报告卡保持完全一致的 `"schema": "2.0"`，确保飞书 `im.v1.message.patch` 全程零版本冲突（防 `200830`）。
    """
    risk_probe_text = _extract_streaming_report_body_for_risk_check(markdown_text)
    is_high_risk = has_high_risk_signal(risk_probe_text) if risk_probe_text else False
    cleaned_md, subtitle, tags = extract_report_header_metadata(markdown_text, is_high_risk=is_high_risk)
    body_elements = compile_markdown_to_feishu_v2_elements(
        cleaned_md,
        is_streaming=True,
        max_tables=FEISHU_V2_MAX_TABLES_PER_CARD,
    )
    header: dict[str, Any] = {
        "template": "red" if is_high_risk else "wathet",
        "title": {
            "tag": "plain_text",
            "content": "⏳ 海尔政企战略商机智能研判 · 实时执行中",
        },
        "text_tag_list": (
            tags[:2]
            + [
                {
                    "tag": "text_tag",
                    "text": {"tag": "plain_text", "content": "实时流式"},
                    "color": "wathet",
                }
            ]
        )[:3],
    }
    if subtitle:
        header["subtitle"] = {"tag": "plain_text", "content": subtitle}

    card: dict[str, Any] = {
        "schema": "2.0",
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": header,
        "body": {"elements": body_elements},
    }
    serialized = json.dumps(card, ensure_ascii=False)
    if _double_escaped_json_bytes(serialized) > FEISHU_V2_CARD_SAFE_MAX_BYTES and len(body_elements) > 1:
        trimmed: list[dict[str, Any]] = []
        trunc_note = {"tag": "markdown", "content": "⏳ *篇幅较长，完整内容将在生成完毕后自动分页展示…* ▉"}
        for el in body_elements:
            probe_card = {
                "schema": "2.0",
                "config": {"wide_screen_mode": True, "update_multi": True},
                "header": header,
                "body": {"elements": [*trimmed, el, trunc_note]},
            }
            if trimmed and _double_escaped_json_bytes(json.dumps(probe_card, ensure_ascii=False)) > FEISHU_V2_CARD_SAFE_MAX_BYTES:
                break
            trimmed.append(el)
        while trimmed and trimmed[-1].get("tag") == "hr":
            trimmed.pop()
        trimmed.append(trunc_note)
        card["body"]["elements"] = trimmed
        serialized = json.dumps(card, ensure_ascii=False)
    return serialized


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
    """构建带高危红头、定级彩色标签、原生表格/标注面板、核验耗时摘要与底部快捷按钮的终版 Card Schema 2.0 报告卡片 JSON。"""
    del topic_id
    cleaned_md, subtitle, header_tags = extract_report_header_metadata(
        formatted_markdown,
        is_high_risk=is_high_risk,
    )
    elements = compile_markdown_to_feishu_v2_elements(
        cleaned_md,
        is_streaming=False,
        max_tables=FEISHU_V2_MAX_TABLES_PER_CARD,
    )
    if include_actions:
        elements.extend(
            _build_haier_footer_elements(
                chat_id=chat_id,
                chat_type=chat_type,
                show_reauth_button=show_reauth_button,
                execution_trace_summary=execution_trace_summary,
            )
        )
    return _assemble_haier_report_card_v2(
        elements,
        is_high_risk=is_high_risk,
        subtitle=subtitle,
        header_tags=header_tags,
    )


def _is_koujing_container_element(el: dict[str, Any]) -> bool:
    if el.get("tag") != "interactive_container":
        return False
    inner = el.get("elements")
    if not isinstance(inner, list):
        return False
    return any(
        isinstance(child, dict) and _KOUJING_MARKER in str(child.get("content") or "")
        for child in inner
    )


def _is_heading_markdown_element(el: dict[str, Any]) -> bool:
    if el.get("tag") != "markdown":
        return False
    content = str(el.get("content") or "").strip()
    return content.startswith("## ") and "\n" not in content


def _split_oversized_markdown_element(el: dict[str, Any], max_chunk_bytes: int) -> list[dict[str, Any]]:
    """当单个超长纯文本 Markdown 元素超过单卡字节预算时，按段落/换行/字符安全切分为多个 Markdown 元素。"""
    content = str(el.get("content") or "")
    if not content or _double_escaped_json_bytes(json.dumps(el, ensure_ascii=False)) <= max_chunk_bytes:
        return [el]

    chunks: list[dict[str, Any]] = []
    start = 0
    n = len(content)
    safe_text_budget = max(2048, max_chunk_bytes - 256)
    while start < n:
        used = 0
        end = start
        last_nl = -1
        while end < n:
            ch = content[end]
            cost = _DOUBLE_ESCAPED_CHAR_COSTS.get(ch)
            if cost is None:
                code = ord(ch)
                cost = 1 if code < 0x80 else (2 if code < 0x800 else (3 if code < 0x10000 else 4))
            if used + cost > safe_text_budget:
                break
            used += cost
            if ch == "\n":
                last_nl = end
            end += 1
        if end < n and last_nl > start + (end - start) // 3:
            end = last_nl + 1
        end = max(end, start + 1)
        piece = content[start:end].strip("\n")
        if piece:
            chunks.append({"tag": "markdown", "content": piece})
        start = end
    return chunks or [el]


def _group_v2_elements_into_atomic_units(
    elements: list[dict[str, Any]],
    *,
    single_unit_byte_cap: int,
) -> list[list[dict[str, Any]]]:
    """将 Card 2.0 元素序列聚合成不可切断的视觉原子单元：
    - 章节分隔线 `hr` + 章节标题与紧随其后的首个内容块绑定（杜绝页尾孤立标题）；
    - `table` 原生表格与紧随其后的「口径说明」标注面板绑定在同一张卡片内。
    """
    expanded: list[dict[str, Any]] = []
    for el in elements:
        if el.get("tag") == "markdown":
            expanded.extend(_split_oversized_markdown_element(el, single_unit_byte_cap))
        else:
            expanded.append(el)

    units: list[list[dict[str, Any]]] = []
    pending_prefix: list[dict[str, Any]] = []
    i = 0
    total = len(expanded)
    while i < total:
        el = expanded[i]
        if el.get("tag") == "hr":
            pending_prefix.append(el)
            i += 1
            continue
        if _is_heading_markdown_element(el):
            pending_prefix.append(el)
            i += 1
            continue

        unit = [*pending_prefix, el]
        pending_prefix = []
        i += 1

        # 将紧随表格或正文段落之后的「口径说明」标注面板与前序主体绑定在同一原子组
        if i < total and _is_koujing_container_element(expanded[i]):
            candidate_with_koujing = [*unit, expanded[i]]
            candidate_bytes = _double_escaped_json_bytes(json.dumps(candidate_with_koujing, ensure_ascii=False))
            if candidate_bytes <= single_unit_byte_cap:
                unit = candidate_with_koujing
                i += 1

        units.append(unit)

    if pending_prefix:
        if units:
            units[-1].extend(pending_prefix)
        else:
            units.append(pending_prefix)

    return units


def split_haier_final_cards_v2(
    composed_markdown: str,
    *,
    is_high_risk: bool,
    chat_id: str,
    chat_type: str | None = None,
    topic_id: str | None = None,
    show_reauth_button: bool = False,
    execution_trace_summary: str | None = None,
    max_card_bytes: int = FEISHU_V2_CARD_SAFE_MAX_BYTES,
    max_cards: int = FEISHU_V2_MAX_CARDS_PER_REPLY,
) -> list[str]:
    """在模块与组件边界上将超长四模块报告无损拆分为 1～N 张合法的飞书 Card Schema 2.0 卡片。

    严格同时满足两项飞书服务端限制：
    1. 每张卡片双重 JSON 转义后的请求体体积 `<= max_card_bytes`（默认 24KB，远低于飞书 30KB `230025` 阈值）；
    2. 每张卡片内原生 `table` 组件数量 `<= 4`（低于飞书单卡 5 个表格上限），若最后一张合并截断卡仍有超额表格则自动转为结构化键值面板。
    """
    del topic_id
    cleaned_md, subtitle, header_tags = extract_report_header_metadata(
        composed_markdown,
        is_high_risk=is_high_risk,
    )
    # 先不设全局表格上限编译全量 AST，再按每张分片卡 <= 4 个原生表格与 <= 24KB 字节预算进行分装
    raw_elements = compile_markdown_to_feishu_v2_elements(
        cleaned_md,
        is_streaming=False,
        max_tables=None,
    )
    footer_elements = _build_haier_footer_elements(
        chat_id=chat_id,
        chat_type=chat_type,
        show_reauth_button=show_reauth_button,
        execution_trace_summary=execution_trace_summary,
    )

    shell_overhead = _double_escaped_json_bytes(
        _assemble_haier_report_card_v2(
            [{"tag": "markdown", "content": ""}],
            is_high_risk=is_high_risk,
            subtitle=subtitle,
            header_tags=header_tags,
            part_index=9,
            total_parts=9,
        )
    )
    footer_overhead = _double_escaped_json_bytes(json.dumps(footer_elements, ensure_ascii=False))
    single_unit_cap = max(4096, max_card_bytes - shell_overhead - footer_overhead - 512)

    units = _group_v2_elements_into_atomic_units(raw_elements, single_unit_byte_cap=single_unit_cap)
    card_element_buckets: list[list[dict[str, Any]]] = []
    current_bucket: list[dict[str, Any]] = []
    current_tables = 0

    for unit in units:
        unit_tables = sum(1 for el in unit if el.get("tag") == "table")
        trial_bucket = [*current_bucket, *unit]
        while trial_bucket and trial_bucket[0].get("tag") == "hr":
            trial_bucket = trial_bucket[1:]
        trial_card_str = _assemble_haier_report_card_v2(
            trial_bucket,
            is_high_risk=is_high_risk,
            subtitle=subtitle,
            header_tags=header_tags,
            part_index=1,
            total_parts=2,
        )
        trial_bytes = _double_escaped_json_bytes(trial_card_str)

        if current_bucket and (
            trial_bytes > max_card_bytes
            or (current_tables + unit_tables) > FEISHU_V2_MAX_TABLES_PER_CARD
        ):
            card_element_buckets.append(current_bucket)
            current_bucket = [el for el in unit if not (not current_bucket and el.get("tag") == "hr")]
            while current_bucket and current_bucket[0].get("tag") == "hr":
                current_bucket.pop(0)
            current_tables = sum(1 for el in current_bucket if el.get("tag") == "table")
        else:
            current_bucket = trial_bucket
            current_tables += unit_tables

    if current_bucket or not card_element_buckets:
        card_element_buckets.append(current_bucket)

    # 限制单次回复最大卡片数，避免极端超长文本触发刷屏
    if len(card_element_buckets) > max_cards:
        card_element_buckets = card_element_buckets[:max_cards]
        card_element_buckets[-1].append(
            {"tag": "markdown", "content": "<font color='grey'>…（报告篇幅超长，后续内容已省略）</font>"}
        )

    # 校验最后一张卡片挂载底部运行统计与按钮后是否仍在 24KB 预算内；若超出则将底部操作栏连同最后一个单元平滑顺延至新卡
    last_with_footer = [*card_element_buckets[-1], *footer_elements]
    last_card_probe = _assemble_haier_report_card_v2(
        last_with_footer,
        is_high_risk=is_high_risk,
        subtitle=subtitle,
        header_tags=header_tags,
        part_index=len(card_element_buckets),
        total_parts=max(2, len(card_element_buckets)),
    )
    if (
        _double_escaped_json_bytes(last_card_probe) > max_card_bytes
        and len(card_element_buckets[-1]) > 1
        and len(card_element_buckets) < max_cards
    ):
        tail_el = card_element_buckets[-1].pop()
        card_element_buckets.append([tail_el, *footer_elements])
    else:
        card_element_buckets[-1] = last_with_footer

    total_parts = len(card_element_buckets)
    serialized_cards: list[str] = []
    for idx, bucket in enumerate(card_element_buckets, start=1):
        # 双重保险：确保每张分片卡的原生 table 绝不超过 4 个
        seen_tables = 0
        safe_bucket: list[dict[str, Any]] = []
        for el in bucket:
            if el.get("tag") == "table":
                if seen_tables < FEISHU_V2_MAX_TABLES_PER_CARD:
                    safe_bucket.append(el)
                    seen_tables += 1
                else:
                    safe_bucket.append(_downgrade_table_element_to_panel(el, allow_containers=True))
            else:
                safe_bucket.append(el)
        serialized_cards.append(
            _assemble_haier_report_card_v2(
                safe_bucket,
                is_high_risk=is_high_risk,
                subtitle=subtitle,
                header_tags=header_tags,
                part_index=idx if total_parts > 1 else None,
                total_parts=total_parts if total_parts > 1 else None,
            )
        )
    return serialized_cards


def _downgrade_table_element_to_panel(table_el: dict[str, Any], *, allow_containers: bool = False) -> dict[str, Any]:
    """将已编译的 Card 2.0 `table` 元素无损还原为无裸管道符的结构化键值列表组件。"""
    raw_cols = table_el.get("columns")
    raw_rows = table_el.get("rows")
    if not isinstance(raw_cols, list) or not isinstance(raw_rows, list):
        return {"tag": "markdown", "content": ""}
    col_specs: list[tuple[str, str]] = []
    for idx, col in enumerate(raw_cols):
        if isinstance(col, dict):
            key = str(col.get("name") or f"col_{idx}")
            disp = str(col.get("display_name") or key)
            col_specs.append((key, disp))
    headers = [disp for _, disp in col_specs]
    matrix_rows: list[list[str]] = []
    for row in raw_rows:
        if isinstance(row, dict):
            matrix_rows.append([str(row.get(key) or "—") for key, _ in col_specs])
    return _render_table_as_structured_panel(headers, matrix_rows, allow_containers=allow_containers)


def downgrade_card_v2_to_safe_markdown_card(
    card_json_or_markdown: str,
    *,
    is_streaming: bool = False,
) -> str:
    """当飞书服务端对复杂组件返回 `230099` 卡片编译异常时，自动降级为仅含基础 `markdown`/`hr`/`column_set(button)` 的安全 Card 2.0 JSON。"""
    parsed_card: dict[str, Any] | None = None
    if isinstance(card_json_or_markdown, str) and card_json_or_markdown.lstrip().startswith("{"):
        try:
            candidate = json.loads(card_json_or_markdown)
            if isinstance(candidate, dict):
                parsed_card = candidate
        except Exception:
            parsed_card = None

    if parsed_card is None:
        raw_md = card_json_or_markdown if isinstance(card_json_or_markdown, str) else str(card_json_or_markdown or "")
        is_high_risk = has_high_risk_signal(raw_md)
        cleaned_md, _sub, _tags = extract_report_header_metadata(raw_md, is_high_risk=is_high_risk)
        safe_elements = compile_markdown_to_feishu_v2_elements(
            cleaned_md,
            is_streaming=is_streaming,
            max_tables=0,
            allow_containers=False,
        )
        title = (
            "⏳ 海尔政企战略商机智能研判 · 实时执行中"
            if is_streaming
            else (
                "🚨 战略商机智能研判报告（触发高危风险预警）"
                if is_high_risk
                else "📊 海尔政企战略商机智能研判报告"
            )
        )
        template = "red" if is_high_risk else ("wathet" if is_streaming else "blue")
        return json.dumps(
            {
                "schema": "2.0",
                "config": {"wide_screen_mode": True, "update_multi": True},
                "header": {
                    "template": template,
                    "title": {"tag": "plain_text", "content": title},
                },
                "body": {"elements": safe_elements},
            },
            ensure_ascii=False,
        )

    orig_header = parsed_card.get("header") if isinstance(parsed_card.get("header"), dict) else {}
    raw_template = str(orig_header.get("template") or "blue")
    safe_template = raw_template if raw_template in {"blue", "wathet", "red", "orange", "green", "grey"} else "blue"
    orig_title_obj = orig_header.get("title") if isinstance(orig_header.get("title"), dict) else {}
    safe_title = str(orig_title_obj.get("content") or "📊 海尔政企战略商机智能研判报告")

    body_obj = parsed_card.get("body") if isinstance(parsed_card.get("body"), dict) else {}
    source_elements = body_obj.get("elements")
    if not isinstance(source_elements, list):
        source_elements = parsed_card.get("elements") if isinstance(parsed_card.get("elements"), list) else []

    flattened: list[dict[str, Any]] = []

    def _flatten_element(el: Any) -> None:
        if not isinstance(el, dict):
            return
        tag = str(el.get("tag") or "")
        if tag == "hr":
            if flattened and flattened[-1].get("tag") != "hr":
                flattened.append({"tag": "hr"})
            return
        if tag == "table":
            flattened.append(_downgrade_table_element_to_panel(el, allow_containers=False))
            return
        if tag == "markdown":
            raw_content = str(el.get("content") or "")
            recompiled = compile_markdown_to_feishu_v2_elements(
                raw_content,
                is_streaming=is_streaming,
                max_tables=0,
                allow_containers=False,
            )
            flattened.extend(recompiled)
            return
        if tag == "column_set":
            # 保留底部快捷按钮栏；若内部为普通分栏文本则展开
            cols = el.get("columns") if isinstance(el.get("columns"), list) else []
            has_button = any(
                isinstance(c, dict)
                and any(isinstance(sub, dict) and sub.get("tag") == "button" for sub in (c.get("elements") or []))
                for c in cols
            )
            if has_button:
                flattened.append(el)
            else:
                for c in cols:
                    if isinstance(c, dict):
                        for sub in c.get("elements") or []:
                            _flatten_element(sub)
            return
        if tag in {"button", "form"}:
            flattened.append(el)
            return
        if tag == "action" and isinstance(el.get("actions"), list):
            btns = [b for b in el["actions"] if isinstance(b, dict) and b.get("tag") == "button"]
            if btns:
                upgraded_btns = [
                    _build_v2_callback_button(
                        text=str((b.get("text") or {}).get("content") or "操作"),
                        payload=b.get("value") if isinstance(b.get("value"), dict) else {},
                        button_type=str(b.get("type") or "default"),
                    )
                    for b in btns
                ]
                flattened.append(build_v2_action_buttons_row(upgraded_btns))
            return
        # 其余容器（如 interactive_container / collapsible_panel / 未知标签）递归展开内部子组件
        inner_list = el.get("elements")
        if isinstance(inner_list, list):
            for child in inner_list:
                _flatten_element(child)

    for item in source_elements:
        _flatten_element(item)

    while flattened and flattened[0].get("tag") == "hr":
        flattened.pop(0)
    if not flattened:
        flattened = [{"tag": "markdown", "content": "（内容已安全降级展示）"}]

    safe_card: dict[str, Any] = {
        "schema": "2.0",
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "template": safe_template,
            "title": {"tag": "plain_text", "content": safe_title},
        },
        "body": {"elements": flattened},
    }
    return json.dumps(safe_card, ensure_ascii=False)


def extract_card_v2_text(card_or_json: dict[str, Any] | str) -> str:
    """递归提取飞书 Card Schema 2.0（及兼容 1.0）卡片内的全部可读文本与表格单元格文本（便于测试与诊断校验）。"""
    card_obj = json.loads(card_or_json) if isinstance(card_or_json, str) else card_or_json
    if not isinstance(card_obj, dict):
        return ""

    chunks: list[str] = []

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            tag = node.get("tag")
            if tag == "markdown" and isinstance(node.get("content"), str):
                chunks.append(node["content"])
                return
            if tag == "table":
                for col in node.get("columns") or []:
                    if isinstance(col, dict) and isinstance(col.get("display_name"), str):
                        chunks.append(col["display_name"])
                for row in node.get("rows") or []:
                    if isinstance(row, dict):
                        chunks.extend(str(v) for v in row.values())
                return
            for key, val in node.items():
                if key in {"value", "behaviors", "config"}:
                    continue
                _walk(val)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(card_obj)
    return "\n".join(chunks)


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


def _resolve_haier_live_log_style() -> str:
    try:
        from app.haier_crm.business_log import get_live_log_style

        return get_live_log_style()
    except Exception:
        raw = os.getenv("HAIER_LIVE_LOG_STYLE", "business").strip().lower()
        return "technical" if raw in {"technical", "tech", "raw", "terminal", "debug"} else "business"


def _make_business_progress_tracker() -> Any:
    from app.haier_crm.business_log import BusinessProgressTracker

    return BusinessProgressTracker()


def _build_initial_agent_log_line(ts: str | None = None) -> str:
    effective_ts = ts if (isinstance(ts, str) and ts.startswith("[")) else format_wall_clock_hhmmss()
    return f"{effective_ts} [agent] 已接收请求，正在启动会话并连接执行引擎..."


def build_initial_rolling_work_log_text(*, style: str | None = None) -> str:
    """构建飞书收到商机提问后首张进度卡片的首帧内容（默认业务友好视图，支持切换技术终端视图）。"""
    effective_style = style or _resolve_haier_live_log_style()
    if effective_style != "technical":
        try:
            from app.haier_crm.business_log import build_initial_business_progress_text

            return build_initial_business_progress_text()
        except Exception:
            pass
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
    """单次智能体运行的执行进度汇聚器（默认输出业务可读核验进度，亦可通过 `style='technical'` 输出技术终端日志）。"""

    started_at: float = field(default_factory=time.monotonic)
    max_visible_lines: int = ROLLING_LOG_MAX_VISIBLE_LINES
    streaming_visible_lines: int = ROLLING_LOG_STREAMING_VISIBLE_LINES
    style: str = field(default_factory=_resolve_haier_live_log_style)
    entries: list[str] = field(default_factory=lambda: [_build_initial_agent_log_line()])
    business_tracker: Any = field(default_factory=_make_business_progress_tracker)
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
            if self.business_tracker is not None:
                self.business_tracker.ingest_live_log_event(clean_full)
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

        if self.business_tracker is not None:
            self.business_tracker.ingest_live_log_event(event)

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
                    if self.business_tracker is not None:
                        self.business_tracker.ingest_tool_start(name, args_dict, tool_call_id=call_key)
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
        if self.business_tracker is not None:
            self.business_tracker.ingest_tool_start(name, args_dict if args_dict else tool_args, tool_call_id=call_key)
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
        if self.business_tracker is not None:
            raw_flat = _flatten_tool_content_text(tool_content)
            is_err = (status or "").strip().lower() == "error"
            self.business_tracker.ingest_tool_end(
                effective_name,
                raw_flat,
                tool_call_id=raw_id or end_key,
                is_error=is_err,
            )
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
        """渲染飞书流式进度卡片 Markdown（默认 `business` 业务核验进度面板；`technical` 模式输出 `text` 终端代码块）。"""
        if self.style != "technical" and self.business_tracker is not None:
            return self.business_tracker.render_card_markdown(
                latest_text,
                elapsed_seconds=self.elapsed_seconds(now),
            )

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
        """在研判完成（`is_final=True`）时生成面向业务的核验背书摘要（或技术模式运行统计）。"""
        total_logs = max(self.log_count, self.step_count)
        if total_logs <= 0:
            return None
        elapsed_f = round(max(0.1, self.elapsed_seconds(now)), 1)
        if self.style != "technical" and self.business_tracker is not None:
            summary_line = self.business_tracker.build_final_summary_line(elapsed_seconds=elapsed_f)
        else:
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
        "✅ **已开启新的探讨**（历史会话记忆已隔离重置）。\n\n"
        "请直接发送 **商机ID**、**客户名称** 或探讨问题（群聊中请 `@机器人`）开始新的探讨。"
    ),
    "An error occurred while processing your request. Please try again.": (
        "⚠️ **提示：处理您的商机研判请求时发生临时异常**（可能由模型网关或网络波动引起），"
        "请稍后在当前会话内重试。"
    ),
    "This conversation is already processing another request. Please wait for it to finish and try again.": (
        "⏳ **当前会话正在处理上一条商机研判请求**，请等待上一条分析完成后再继续追问"
        "（如需切换新主题，可待本轮完成后点击底部「开启新的探讨」按钮）。"
    ),
    "This message is already being processed. Its answer will appear in this conversation in DeerFlow.": (
        "⏳ **该商机研判请求已在处理中**，分析完成后报告将直接回复在当前聊天窗口内，请稍候。"
    ),
    "(No response from agent)": (
        "⚠️ **智能体本轮未返回有效文本内容**，请在当前会话内重试或补充具体 **商机ID** / **客户名称**。"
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
        return "⏳ **当前会话已有研判任务执行中，您的追问已进入队列**，上一条任务完成后将自动开始处理。"

    if (
        "Your message was not processed — please send it again." in stripped
        or "Your message was not processed - please send it again." in stripped
    ):
        return (
            "⚠️ **提示：当前会话绑定的模型配置已自动校准重置，刚才的消息尚未执行**"
            "——请在当前会话内重新发送一次您的商机分析请求。"
        )

    step_match = _STEP_LIMIT_FALLBACK_RE.search(text)
    if step_match is not None:
        prefix = text[: step_match.start()].rstrip()
        limit_val = step_match.group("limit")
        created_val = (step_match.group("created") or "").strip()
        limit_clause = f"（步数上限={limit_val}）" if limit_val else ""
        zh_notice = (
            f"⚠️ **提示：本轮研判执行步数已达系统安全上限{limit_clause}，在完成全部内容前提前中止。**\n"
            "请在当前会话内直接回复 **「继续输出剩余研判报告」**（群聊请 `@机器人`），"
            "系统将基于当前会话已采集的数据无缝续写。"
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
            "请在当前会话内回复 **「请基于已采集数据生成完整四模块研判报告」**（群聊请 `@机器人`）或稍后重试。"
        )
        return f"{prefix}\n\n{zh_empty}" if prefix else zh_empty

    if stripped.startswith("LLM request failed:"):
        raw_detail = haier_redact_sensitive_text(stripped[len("LLM request failed:") :].strip())
        lowered_detail = raw_detail.casefold()
        if any(
            kw in lowered_detail
            for kw in (
                "context length",
                "context_length",
                "context window",
                "too many tokens",
                "prompt is too long",
                "input length",
                "上下文",
                "最大token",
            )
        ):
            return (
                "⚠️ **提示：当前会话单次请求上下文超出模型网关窗口限制。**\n"
                "请发送 `/compact`（或 `压缩上下文`）归档历史消息后重试，或点击底部 **「开启新的探讨」** 按钮开启全新会话。"
            )
        safe_snippet = _sanitize_terminal_line(raw_detail, max_chars=160)
        return (
            "⚠️ **提示：调用海尔大模型网关时返回异常**，请稍后在当前会话内重试。"
            + (f"\n（网关摘要：`{safe_snippet}`）" if safe_snippet else "")
        )

    if stripped.startswith("The configured LLM provider "):
        if "circuit breaker" in stripped.casefold() or "unavailable" in stripped.casefold():
            return "⚠️ **提示：大模型网关暂时繁忙或连接波动**，系统保护机制已触发，请稍候片刻后在当前会话重试。"
        if "throttling" in stripped.casefold() or "burst-rate" in stripped.casefold():
            return "⚠️ **提示：大模型网关触发并发速率限制**，请稍候数秒后在当前会话重试。"
        if "empty response" in stripped.casefold():
            return "⚠️ **提示：大模型网关本轮返回空响应**，请在当前会话内重新发送请求继续研判。"
        if "authentication" in stripped.casefold() or "quota" in stripped.casefold():
            return "⚠️ **提示：大模型网关密钥鉴权或配额受限**，请联系管理员检查服务端模型网关配置（`AI_API_KEY`）。"

    if stripped.startswith("The model's streaming response was interrupted"):
        return "⚠️ **提示：大模型流式生成响应中途发生网络中断**，请在当前会话内重试。"

    return text


# ---------------------------------------------------------------------------
# 飞书 OpenAPI 高并发连接池适配、租户凭证刷新互斥锁与瞬时限流（429 / 99991400）退避辅助
# ---------------------------------------------------------------------------

FEISHU_RATE_LIMIT_CODES: frozenset[int] = frozenset({99991400, 99991429, 11232, 230020})

_LARK_TRANSPORT_PATCH_LOCK = threading.Lock()
_LARK_TOKEN_REFRESH_LOCK = threading.RLock()
_LARK_POOLED_SESSION_LOCK = threading.Lock()
_LARK_POOLED_SESSION: Any = None


def _get_lark_pooled_requests_session() -> Any:
    """获取专用于飞书 OpenAPI 的线程安全无状态 requests.Session 长连接池。"""
    global _LARK_POOLED_SESSION
    session = _LARK_POOLED_SESSION
    if session is not None:
        return session
    with _LARK_POOLED_SESSION_LOCK:
        if _LARK_POOLED_SESSION is None:
            import requests
            from requests.adapters import HTTPAdapter

            sess = requests.Session()
            sess.cookies = http.cookiejar.CookieJar(
                policy=http.cookiejar.DefaultCookiePolicy(allowed_domains=[])
            )
            adapter = HTTPAdapter(pool_connections=32, pool_maxsize=64, max_retries=0, pool_block=True)
            sess.mount("https://", adapter)
            sess.mount("http://", adapter)
            _LARK_POOLED_SESSION = sess
        return _LARK_POOLED_SESSION


def install_lark_pooled_http_transport() -> bool:
    """幂等升级 ``lark_oapi`` 同步 HTTP 传输层为连接池复用，并为冷启动租户 Token 刷新加互斥锁。

    ``lark_oapi`` 原生 ``Transport.execute`` 每次请求均调用裸 ``requests.request`` 新建并销毁 TLS 连接，
    在 10+ 用户瞬时并发流式更新卡片时会产生近两百次冷握手。本补丁在保持测试钩子兼容的前提下启用长连接复用。
    """
    try:
        import lark_oapi.core.http as lark_http_mod
        from lark_oapi.core.const import UTF_8
        from lark_oapi.core.http import Transport, _build_header, _build_url
        from lark_oapi.core.json import JSON
        from lark_oapi.core.model import RawResponse, RequestOption
        from lark_oapi.core.token.manager import TokenManager
        from requests_toolbelt import MultipartEncoder
    except Exception:
        logger.debug("跳过 lark_oapi 连接池传输层挂载（SDK 未就绪）", exc_info=True)
        return False

    with _LARK_TRANSPORT_PATCH_LOCK:
        if getattr(Transport, "_haier_pooled_installed", False):
            return True

        orig_requests_request = getattr(lark_http_mod.requests, "request", None)

        def _pooled_execute(conf, req, option=None):
            if option is None:
                option = RequestOption()
            url = _build_url(conf.domain, req.uri, req.paths)
            _build_header(req, option, conf)
            data = req.body
            if data is not None and not isinstance(data, MultipartEncoder):
                data = JSON.marshal(req.body).encode(UTF_8)

            current_req_fn = getattr(lark_http_mod.requests, "request", None)
            if current_req_fn is not None and current_req_fn is not orig_requests_request:
                # 若单元测试通过 monkeypatch 替换了 requests.request，优先尊重测试桩函数
                response = current_req_fn(
                    str(req.http_method.name),
                    url,
                    headers=req.headers,
                    params=req.queries,
                    data=data,
                    timeout=conf.timeout,
                )
            else:
                session = _get_lark_pooled_requests_session()
                response = session.request(
                    str(req.http_method.name),
                    url,
                    headers=req.headers,
                    params=req.queries,
                    data=data,
                    timeout=conf.timeout,
                )

            raw_resp = RawResponse()
            raw_resp.status_code = response.status_code
            raw_resp.headers = dict(response.headers)
            raw_resp.content = response.content
            return raw_resp

        orig_get_tenant_token = TokenManager.get_self_tenant_token
        orig_get_app_token = TokenManager.get_self_app_token

        def _locked_get_self_tenant_token(config):
            if getattr(config, "client_assertion_provider", None) is None:
                cached = TokenManager.cache.get(f"self_tenant_token:{config.app_id}")
                if isinstance(cached, str) and cached:
                    return cached
            with _LARK_TOKEN_REFRESH_LOCK:
                return orig_get_tenant_token(config)

        def _locked_get_self_app_token(conf):
            if getattr(conf, "client_assertion_provider", None) is None:
                cached = TokenManager.cache.get(f"self_app_token:{conf.app_id}")
                if isinstance(cached, str) and cached:
                    return cached
            with _LARK_TOKEN_REFRESH_LOCK:
                return orig_get_app_token(conf)

        Transport.execute = staticmethod(_pooled_execute)
        Transport._haier_pooled_installed = True  # type: ignore[attr-defined]
        TokenManager.get_self_tenant_token = staticmethod(_locked_get_self_tenant_token)
        TokenManager.get_self_app_token = staticmethod(_locked_get_self_app_token)
        return True


def is_feishu_rate_limit_response(response: Any) -> bool:
    """判断飞书 OpenAPI 响应是否属于平台频率限制（HTTP 429 或错误码 99991400 / 99991429 / 11232）。"""
    if response is None:
        return False
    code = getattr(response, "code", None)
    if isinstance(code, int) and code in FEISHU_RATE_LIMIT_CODES:
        return True

    raw = getattr(response, "raw", None)
    status_code = getattr(raw, "status_code", None)
    if status_code == 429:
        return True

    raw_bytes = getattr(raw, "content", None)
    if isinstance(raw_bytes, (bytes, bytearray)) and raw_bytes.lstrip().startswith(b"{"):
        try:
            parsed = json.loads(raw_bytes.decode("utf-8", errors="ignore"))
            if isinstance(parsed, dict) and parsed.get("code") in FEISHU_RATE_LIMIT_CODES:
                return True
        except Exception:
            pass

    success_fn = getattr(response, "success", None)
    is_failed = callable(success_fn) and not bool(success_fn())
    if is_failed:
        msg = str(getattr(response, "msg", "") or "").lower()
        if any(kw in msg for kw in ("frequency limit", "rate limit", "too many requests", "qps")):
            return True
    return False


def compute_feishu_rate_limit_backoff(response: Any, attempt: int) -> float:
    """根据飞书响应头（``x-ogw-ratelimit-reset`` / ``Retry-After``）或指数退避带随机抖动计算等待秒数。"""
    raw = getattr(response, "raw", None)
    headers = getattr(raw, "headers", None)
    if isinstance(headers, Mapping):
        lowered_headers = {str(k).lower(): str(v).strip() for k, v in headers.items() if v is not None}
        for hdr_name in ("x-ogw-ratelimit-reset", "retry-after"):
            raw_val = lowered_headers.get(hdr_name, "")
            if raw_val:
                try:
                    hint = float(raw_val)
                    if 0.0 < hint <= 3.0:
                        return max(0.12, hint + random.uniform(0.02, 0.12))
                except ValueError:
                    pass
    base = min(1.8, 0.25 * (2 ** max(0, int(attempt))))
    return base + random.uniform(0.03, 0.15)
