"""Feishu/Lark channel — connects to Feishu via WebSocket (no public IP needed)."""

from __future__ import annotations

import asyncio
import contextvars
import json
import logging
import os
import re
import stat
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Coroutine
from concurrent.futures import CancelledError as FutureCancelledError
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import dataclass, field, replace
from io import BytesIO
from pathlib import PurePosixPath
from typing import Any, Literal, TypeVar

from app.channels.base import Channel, ChannelStopTimeout, ChannelUnavailable, abort_connection_transport, shutdown_private_loop
from app.channels.commands import (
    classify_haier_feishu_command,
    is_feishu_task_command,
    is_known_channel_command,
    strip_leading_mentions,
)
from app.channels.connection_identity import attach_connection_identity, fallback_store_channel, lookup_thread_id
from app.channels.feishu_card_interaction import (
    ClarificationCardRequest,
    PendingCardEntry,
    PendingCardRegistry,
    build_button_card,
)
from app.channels.feishu_haier import (
    CLARIFICATION_CUSTOM_INPUT_FIELD_NAMES,
    HAIER_ROLLING_WORK_LOG_METADATA_KEY,
    HAIER_WORK_LOG_SUMMARY_METADATA_KEY,
    FeishuEventDeduplicator,
    build_compact_result_card,
    build_file_shield_card,
    build_haier_auth_card_v2,
    build_haier_auth_success_card,
    build_haier_clarification_card_v2,
    build_haier_clarification_resolved_card_v2,
    build_haier_exclusive_card,
    build_haier_final_card_content,
    build_haier_streaming_card_v2,
    build_help_card,
    build_initial_rolling_work_log_text,
    build_logout_card,
    build_new_session_started_card,
    build_plaintext_token_warning_card,
    build_status_card,
    choose_koujing_safe_split_end,
    compute_feishu_rate_limit_backoff,
    downgrade_card_v2_to_safe_markdown_card,
    extract_submitted_clarification_from_form,
    haier_contains_plaintext_token,
    haier_get_pending_query_store,
    haier_get_sso_authorize_url,
    haier_get_token_provider,
    haier_get_token_vault,
    haier_install_log_redaction,
    haier_register_auth_resume_handler,
    haier_unregister_auth_resume_handler,
    inspect_and_sanitize_feishu_content,
    install_lark_pooled_http_transport,
    is_bot_mentioned_in_group,
    is_feishu_rate_limit_response,
    localize_feishu_system_fallback_text,
    parse_callback_mapping,
    split_haier_final_cards_v2,
    strip_bot_mentions,
)
from app.channels.message_bus import (
    HUMAN_INPUT_RESPONSE_METADATA_KEY,
    PENDING_CLARIFICATION_METADATA_KEY,
    RESOLVED_FROM_PENDING_CLARIFICATION_METADATA_KEY,
    InboundMessage,
    InboundMessageType,
    InboundReservation,
    MessageBus,
    OutboundMessage,
    ResolvedAttachment,
)
from app.channels.notification_groups import is_feishu_notification_group, notification_group_display_name
from app.channels.sandbox_files import sync_file_to_thread_sandbox
from deerflow.config.paths import VIRTUAL_PATH_PREFIX, get_paths
from deerflow.runtime.keyed_lock import AsyncKeyedLockTable
from deerflow.runtime.user_context import get_effective_user_id
from deerflow.sandbox.sandbox_provider import get_sandbox_provider
from deerflow.uploads.manager import (
    apply_upload_sandbox_permits,
    claim_unique_filename,
    normalize_filename,
    write_upload_file_no_symlink,
)
from deerflow.utils.image_format import IMAGE_MIME_TO_EXTENSION, detect_image_mime, match_image_extension

logger = logging.getLogger(__name__)
PENDING_CLARIFICATION_TTL_SECONDS = 30 * 60
# stop() budget for the lark-oapi thread: ask its private loop to close the
# socket (bounded by the close timeout) and stop, then join the thread.
FEISHU_STOP_TIMEOUT_SECONDS = 5
FEISHU_WS_CLOSE_TIMEOUT_SECONDS = 2
_PENDING_CARD_METADATA_KEY = "_feishu_pending_card_id"
# Number of attachments from a post's top-level ``files`` array.
_POST_FILES_COUNT_METADATA_KEY = "_feishu_post_files_count"
_DEFER_POST_FILE_PLACEHOLDERS_METADATA_KEY = "_feishu_defer_post_file_placeholders"
# Channel-store deadlines. ``_on_message`` runs on lark-oapi's private event loop,
# which also carries the SDK's websocket reads, pongs and its 120s ping loop:
# every second the bridge blocks that loop is a second the connection cannot
# service keepalives, so the bound is a few seconds (one indexed SELECT per
# candidate), not the database's 30s command timeout. The deadline lives on the
# Gateway-loop side (``asyncio.wait_for`` around the store calls, which actually
# cancels them); the bridge wait only adds slack for a stalled Gateway loop.
FEISHU_STORE_LOOKUP_TIMEOUT_SECONDS = 3.0
FEISHU_STORE_BRIDGE_TIMEOUT_SECONDS = FEISHU_STORE_LOOKUP_TIMEOUT_SECONDS + 1.0
# A lookup that missed its deadline (or failed) is *unresolved*, never a miss:
# the message is deferred to the Gateway loop, which retries with backoff up to
# the database's own command budget and then drops it rather than opening a new
# conversation for a reply whose mapping the database could still have served.
# The budget runs from the message's arrival, not from when it reaches its
# chat's queue head, and every deferred message holds a bus intake reservation
# taken before routing, so the deferred backlog is bounded by
# ``inbound_queue_maxsize`` exactly like live messages (a message that cannot be
# admitted is dropped with a warning, never queued).
FEISHU_STORE_RESOLVE_TOTAL_BUDGET_SECONDS = 30.0
FEISHU_STORE_RESOLVE_RETRY_BACKOFF_SECONDS = 1.0
FEISHU_STORE_RESOLVE_RETRY_MAX_BACKOFF_SECONDS = 8.0
_T = TypeVar("_T")


class StoreLookupUnresolved(Exception):
    """A channel-store call produced no answer: deadline, store error, no Gateway loop, or channel stop.

    Distinct from a *miss* (the store answered "no mapping"): an unresolved lookup
    must never route a message as if the mapping did not exist.
    """

    def __init__(self, reason: str, *, future: Future[Any] | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        # The still-running bridge future when the lark-thread wait gave up before
        # the coroutine's own deadline; the deferred path awaits its outcome first.
        self.future = future


@dataclass(slots=True)
class _ParsedMessage:
    """The content of one lark message event, independent of how it is routed."""

    chat_id: str
    msg_id: str
    sender_id: str
    root_id: str | None
    parent_id: str | None
    feishu_thread_id: str | None
    chat_type: str | None
    text: str
    files: list[dict[str, Any]]
    post_file_count: int = 0
    msg_type: InboundMessageType = InboundMessageType.CHAT
    blocked_attachment_only: bool = False
    stripped_attachment_count: int = 0
    sender_name: str | None = None
    # 异步路由和总线排队可能跨越 /new，保留接收时刻以确定问题属于哪一次探讨。
    received_at: float = field(default_factory=time.time, compare=False)


@dataclass(frozen=True, slots=True)
class _Routing:
    """Where a parsed message goes: resolved (stored mapping), plain miss, or pending clarification."""

    topic_id: str | None
    from_stored_mapping: bool
    from_pending: bool
    clarification_card_id: str | None = None
    connection_id: str | None = None
    owner_user_id: str | None = None
    workspace_id: str | None = None


@dataclass(slots=True)
class _RoutingAttempt:
    """Retry state for one message: once a pending clarification is consumed the route is decided.

    ``reservation`` is the bus intake slot taken before routing; it travels with
    the message into dispatch (committed there) or is released on every drop.
    ``arrived_at`` anchors the per-message retry budget.
    """

    parsed: _ParsedMessage
    reservation: InboundReservation | None = None
    arrived_at: float = field(default_factory=time.monotonic)
    pending: dict[str, Any] | None = None
    attempted: bool = False

    def release_reservation(self) -> None:
        if self.reservation is not None:
            self.reservation.release()
            self.reservation = None


FEISHU_INBOUND_BATCH_WINDOW_SECONDS = 0.75
FEISHU_MAX_INBOUND_FILE_BYTES = 20_000_000
SOURCE_PREVIEW_METADATA_KEY = "feishu_source_preview"
# Feishu rejects a card request body over 30 KB (230025), and style tags make
# the stored message larger than the body sent. Card text is budgeted by the
# bytes it adds to that body, leaving room for the other fields and that growth.
FEISHU_CARD_MAX_BYTES = 24 * 1024
# A long final answer continues in further cards, up to this many per reply.
FEISHU_MAX_CARDS_PER_REPLY = 10
_CARD_TRUNCATION_MARKER = "\n\n... (truncated)"
_CARD_CONTINUES_MARKER = "\n\n…"
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")

# A markdown image marker, rewritten for the card so Feishu never sees one.
_MARKDOWN_IMAGE = re.compile(r"!\[(?P<alt>[^\]]*)\]\((?P<target>[^)\s]*)[^)]*\)")
_FENCED_CODE = re.compile(r"(?ms)^[ \t]*(?P<fence>`{3,}|~{3,})[^\n]*\n.*?^[ \t]*(?P=fence)[ \t]*$")
# Both delimiters are complete backtick runs of the same length.
_INLINE_CODE_SPAN = re.compile(r"(?<!`)(?P<ticks>`+)(?!`)[^\n]*?(?<!`)(?P=ticks)(?!`)")
# A fence a streamed snapshot cut open: what follows its opener is still code.
_UNCLOSED_FENCE = re.compile(r"(?m)^[ \t]*(?P<fence>`{3,}|~{3,})[^\n]*$")


def _rewrite_outside_inline_code(chunk: str, rewrite: Callable[[str], str]) -> str:
    """Apply *rewrite* to the parts of *chunk* that are not inline code spans."""
    out: list[str] = []
    cursor = 0
    for span in _INLINE_CODE_SPAN.finditer(chunk):
        out.append(rewrite(chunk[cursor : span.start()]))
        out.append(span.group(0))
        cursor = span.end()
    out.append(rewrite(chunk[cursor:]))
    return "".join(out)


def _card_markdown(text: str) -> str:
    """Rewrite the markdown a Feishu card cannot render.

    A card markdown element only accepts a markdown image whose target is an
    uploaded ``image_key``. A URL target makes Feishu reject every update of that
    card with 230099 / 11310 ("the card contains images but no imagekey is passed
    in"), which is how a reply carrying ``![alt](url)`` loses the rest of its
    streamed text. Dropping the marker keeps the reference, and its link, in a
    form the card renders. Code stays literal: a fenced block renders as code
    there, and rewriting what it shows would misreport the answer.
    """
    if "![" not in text:
        return text

    def as_link(chunk: str) -> str:
        return _MARKDOWN_IMAGE.sub(lambda match: f"[{match.group('alt')}]({match.group('target')})", chunk)

    out: list[str] = []
    cursor = 0
    for fenced in _FENCED_CODE.finditer(text):
        out.append(_rewrite_outside_inline_code(text[cursor : fenced.start()], as_link))
        out.append(fenced.group(0))
        cursor = fenced.end()

    tail = text[cursor:]
    # A snapshot streamed before its closing fence arrives has an open block at the
    # end; that content is code too, so what follows the opener stays literal.
    open_fence = _UNCLOSED_FENCE.search(tail)
    literal_from = open_fence.start() if open_fence else len(tail)
    out.append(_rewrite_outside_inline_code(tail[:literal_from], as_link))
    out.append(tail[literal_from:])
    return "".join(out)


# Characters JSON escapes, measured after the second escape: ``"`` is ``\\\"``.
_ESCAPED_CARD_CHAR_BYTES = {'"': 4, "\\": 4, "\b": 3, "\f": 3, "\n": 3, "\r": 3, "\t": 3}


def _card_char_bytes(char: str) -> int:
    escaped = _ESCAPED_CARD_CHAR_BYTES.get(char)
    if escaped is not None:
        return escaped
    code = ord(char)
    if code < 0x20:
        return 7  # \u00XX, whose backslash is escaped again
    if code < 0x80:
        return 1
    if code < 0x800:
        return 2
    if code < 0x10000:
        return 3  # a lone surrogate is sent as U+FFFD
    return 4


def _card_text_bytes(text: str) -> int:
    """Bytes *text* adds to a card request body.

    The text is escaped twice: once inside the card JSON, and again as the
    request body's ``content`` string. JSON escapes each character on its own,
    so the cost of a text is the sum of its characters' costs.
    """
    return sum(map(_card_char_bytes, text))


def _card_text_budget() -> int:
    """用带操作栏和执行摘要的卡片外壳估算普通正文可占用的字节数。"""
    wrapper_sample = build_haier_final_card_content(
        "",
        include_actions=True,
        chat_id="oc_" + "x" * 40,
        chat_type="group",
        topic_id="om_" + "x" * 40,
        show_reauth_button=True,
        execution_trace_summary="> ⏱️ 运行统计：共输出 999 条真实执行日志，总耗时 999.9s",
    )
    return FEISHU_CARD_MAX_BYTES - _card_text_bytes(wrapper_sample)


def _fitting_prefix_end(text: str, start: int, budget: int) -> tuple[int, int]:
    """Return the end of the longest prefix of ``text[start:]`` within *budget*, and its last newline."""
    used = 0
    end = start
    last_newline = -1
    while end < len(text):
        cost = _card_char_bytes(text[end])
        if used + cost > budget:
            break
        used += cost
        if text[end] == "\n":
            last_newline = end
        end += 1
    return end, last_newline


def _clip_card_text(text: str, marker: str = _CARD_TRUNCATION_MARKER) -> str:
    """Clip *text* to one card, ending it with *marker* when anything was cut."""
    budget = _card_text_budget()
    if _card_text_bytes(text) <= budget:
        return text
    end, _ = _fitting_prefix_end(text, 0, budget - _card_text_bytes(marker))
    return text[:end] + marker


def _split_card_text(text: str) -> list[str]:
    """Split *text* into cards, preferring line boundaries so markdown survives.

    Each newline stays on the tail of its card, so the cards join back to
    the original text. Past ``FEISHU_MAX_CARDS_PER_REPLY`` the last card is
    clipped instead.
    """
    budget = _card_text_budget()
    if _card_text_bytes(text) <= budget:
        return [text]
    cards: list[str] = []
    start = 0
    while start < len(text):
        if len(cards) == FEISHU_MAX_CARDS_PER_REPLY - 1:
            logger.warning("[Feishu] reply of %d characters exceeds %d cards, clipping the last one", len(text), FEISHU_MAX_CARDS_PER_REPLY)
            cards.append(_clip_card_text(text[start:]))
            break
        end, last_newline = _fitting_prefix_end(text, start, budget)
        if end < len(text) and last_newline >= start:
            end = choose_koujing_safe_split_end(text, start, end, last_newline)
        end = max(end, start + 1)  # always advance, even past an oversized character
        cards.append(text[start:end])
        start = end
    return cards


def _is_feishu_command(text: str, *, coordination_tasks_enabled: bool = False) -> bool:
    return is_known_channel_command(text) or (coordination_tasks_enabled and is_feishu_task_command(text))


def _append_post_file_placeholders(text: str, count: int) -> str:
    paragraphs = [text] if text else []
    paragraphs.extend(["[file]"] * count)
    return "\n\n".join(paragraphs)


def _post_link_text(element: dict) -> str:
    """Render a post ``a`` element as a Markdown link, keeping its label and URL."""
    label = element.get("text") if isinstance(element.get("text"), str) else ""
    href = element.get("href") if isinstance(element.get("href"), str) else ""
    if not (label and href) or label == href:
        return href or label
    # Escape brackets so a "]" in the label cannot end the link text early, and
    # put a URL with parentheses or spaces in <...>, where it needs no escaping.
    label = re.sub(r"[\\\[\]]", lambda match: "\\" + match.group(), label)
    destination = f"<{href}>" if re.search(r"[\s()]", href) else href
    return f"[{label}]({destination})"


def _post_mention_text(element: dict) -> str:
    """Render a post ``at`` element as the ``@_user_N`` key a text message carries; unlike ``user_name`` it has no whitespace, so a leading mention still strips cleanly."""
    text = element.get("text")
    if isinstance(text, str) and text:
        return text
    user_id = element.get("user_id")
    return user_id if isinstance(user_id, str) else ""


def _post_code_block_text(element: dict) -> str:
    """Render a post ``code_block`` element as a fenced block that the code's own backticks cannot close."""
    code = element.get("text")
    if not isinstance(code, str) or not code.strip():
        return ""
    language = element.get("language")
    info = language.lower() if isinstance(language, str) and re.fullmatch(r"[\w+#.-]+", language) else ""
    fence = "`" * max(3, max((len(run) for run in re.findall(r"`+", code)), default=0) + 1)
    code = code.rstrip("\n")
    return f"{fence}{info}\n{code}\n{fence}"


class FeishuChannel(Channel):
    """Feishu/Lark IM channel using the ``lark-oapi`` WebSocket client.

    Configuration keys (in ``config.yaml`` under ``channels.feishu``):
        - ``app_id``: Feishu app ID.
        - ``app_secret``: Feishu app secret.
        - ``verification_token``: (optional) Event verification token.

    The channel uses WebSocket long-connection mode so no public IP is required.

    Message flow:
        1. User sends a message → bot adds "OK" emoji reaction
        2. Bot replies with a card: "Working on it......"
        3. Agent processes the message and returns a result
        4. Bot updates the card with the result
        5. Bot adds "DONE" emoji reaction to the original message
    """

    def __init__(self, bus: MessageBus, config: dict[str, Any]) -> None:
        super().__init__(name="feishu", bus=bus, config=config)
        self._thread: threading.Thread | None = None
        self._init_thread_id: int = threading.get_ident()
        try:
            self._main_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            self._main_loop = None
        # The SDK thread's private loop and client, published under _ws_lock once
        # constructed so stop() can shut them down from the Gateway loop.
        self._ws_loop: asyncio.AbstractEventLoop | None = None
        self._ws_client: Any = None
        self._ws_lock = threading.Lock()
        self._lark = None
        self._api_client = None
        self._CreateMessageRequest = None
        self._CreateMessageRequestBody = None
        self._ReplyMessageRequest = None
        self._ReplyMessageRequestBody = None
        self._CreateMessageReactionRequest = None
        self._CreateMessageReactionRequestBody = None
        self._Emoji = None
        self._PatchMessageRequest = None
        self._PatchMessageRequestBody = None
        self._background_tasks: set[asyncio.Task] = set()
        self._running_card_ids: dict[str, str] = {}
        self._running_card_tasks: dict[str, asyncio.Task] = {}
        # Thread aliases (chat_id, thread_id, topic_id, sender_id, connection_id) written
        # for each in-flight reply, keyed by source message id.
        self._remembered_thread_aliases: dict[str, set[tuple[str, str, str, str, str | None]]] = {}
        self._pending_clarifications: dict[tuple[str, str], list[dict[str, Any]]] = {}
        # Interactive clarification cards (button answers). Off by default: the
        # feature needs a one-time console subscription to card.action.trigger.
        self._card_interaction_enabled = bool(config.get("card_interaction_enabled", False))
        self._card_registry = PendingCardRegistry()
        self._CallBackToast = None
        self._CallBackCard = None
        self._P2CardActionTriggerResponse = None
        self._pending_inbound_batches: dict[tuple[str, str], dict[str, Any]] = {}
        self._CreateFileRequest = None
        self._CreateFileRequestBody = None
        self._CreateImageRequest = None
        self._CreateImageRequestBody = None
        self._GetMessageResourceRequest = None
        self._GetChatRequest = None
        self._thread_lock = threading.Lock()
        # Per-chat FIFO of messages whose routing is deferred to the Gateway loop
        # (unresolved store lookups); guarded by ``_thread_lock``. A chat with a
        # queue has one drain task owning that deque.
        self._deferred_routing: dict[str, deque[_RoutingAttempt]] = {}
        # 海尔政企 CRM 安全门禁与 Card Schema 2.0 可视化渲染集成（生产与海尔应用默认启用；上游离线合成单测夹具保持旧版 Schema 1.0 兼容）
        raw_app_id = self._non_empty_str(config.get("app_id")) or ""
        if "haier_crm_enabled" in config:
            self._haier_crm_enabled: bool = bool(config.get("haier_crm_enabled"))
        elif raw_app_id in {"offline-test", "test", "t"}:
            self._haier_crm_enabled = False
        else:
            self._haier_crm_enabled = True
        self._bot_open_id: str | None = self._non_empty_str(config.get("bot_open_id"))
        self._event_deduplicator = FeishuEventDeduplicator()
        # 只在当前单进程网关内跟踪未完成的问题。认证失效时沿原提问路由回复，不另开机器人私聊。
        self._haier_active_queries: OrderedDict[str, tuple[float, InboundMessage]] = OrderedDict()
        # 只在本进程内协调同一聊天的切换和入队。持久化绑定由网关负责，其他群不必等待。
        self._haier_session_locks = AsyncKeyedLockTable[str]()
        # 空闲时只保留最近会话的路由信息，过期提醒不重放已经结束的查询。
        self._haier_auth_targets: OrderedDict[str, tuple[str, str | None, str]] = OrderedDict()
        self._haier_expiry_task: asyncio.Task | None = None
        # 独享卡更新必须核对服务端保存的消息、会话和提问人，不能相信客户端回传的路由。
        self._haier_exclusive_cards: OrderedDict[str, tuple[float, str, str, str | None]] = OrderedDict()
        self._message_chat_types: OrderedDict[str, str] = OrderedDict()
        self._message_chat_ids: OrderedDict[str, str] = OrderedDict()
        self._reply_thread_anchors: OrderedDict[tuple[str, str], tuple[str, tuple[str, ...]]] = OrderedDict()
        self._feishu_api_executor: ThreadPoolExecutor | None = None
        self._feishu_api_max_workers: int = max(
            24,
            min(int(os.getenv("HAIER_FEISHU_API_WORKERS", "32") or "32"), 96),
        )
        self._haier_auth_resume_cb = self._on_external_haier_auth_completed
        if self._haier_crm_enabled:
            haier_install_log_redaction()
            install_lark_pooled_http_transport()
            haier_register_auth_resume_handler(self._haier_auth_resume_cb)

    @property
    def _feishu_domain(self) -> str:
        """让 SDK 和登录卡按同一优先级选择飞书或 Lark，兼容环境变量与通道设置。"""
        return os.getenv("FEISHU_DOMAIN") or self.config.get("domain") or "https://open.feishu.cn"

    @staticmethod
    def _non_empty_str(value: Any) -> str | None:
        if isinstance(value, str) and value.strip():
            return value.strip()
        return None

    @staticmethod
    def _pending_key(chat_id: str, user_id: str) -> tuple[str, str]:
        return (chat_id, user_id)

    @staticmethod
    def _should_include_source_preview(
        *,
        chat_type: str | None,
        root_id: str | None,
        parent_id: str | None,
        thread_id: str | None,
    ) -> bool:
        if chat_type == "p2p":
            return False
        return bool(root_id or parent_id or thread_id)

    @staticmethod
    def _compact_source_preview(text: str) -> str | None:
        stripped = text.strip()
        if not stripped:
            return None

        lines = [line.strip() for line in stripped.splitlines() if line.strip()]
        if not lines:
            return None
        preview = "\n".join(lines[:3])
        if len(preview) > 240:
            preview = preview[:237].rstrip() + "..."
        return preview

    @classmethod
    def _compose_card_text(cls, text: str, metadata: dict[str, Any] | None = None) -> str:
        prefixes: list[str] = []
        if isinstance(metadata, dict):
            stripped_attachments = metadata.get("haier_stripped_attachments")
            if isinstance(stripped_attachments, int) and stripped_attachments > 0:
                prefixes.append("> 🛡️ 已按《战略用户商机智能分析》数据合规规则自动屏蔽消息中的本地图片/文件附件")
            raw_preview = metadata.get(SOURCE_PREVIEW_METADATA_KEY)
            if isinstance(raw_preview, str) and raw_preview.strip():
                quoted_preview = "\n".join(f"> {line}" for line in raw_preview.strip().splitlines())
                prefixes.append(quoted_preview)
        if not prefixes:
            return text
        prefix_block = "\n\n".join(prefixes)
        return f"{prefix_block}\n\n{text}"

    @property
    def supports_streaming(self) -> bool:
        return True

    def on_thread_replaced(self, old_thread_id: str) -> None:
        """Retire pending interactive cards for a thread replaced by ``/new``."""
        if not self._card_interaction_enabled:
            return
        discarded = self._card_registry.discard_thread(old_thread_id)
        if discarded:
            logger.info(
                "[Feishu] retired %d pending card(s) for replaced thread: thread_id=%s",
                discarded,
                old_thread_id,
            )

    @property
    def is_running(self) -> bool:
        if not self._running:
            return False
        return self._thread is not None and self._thread.is_alive()

    def _build_event_handler(self, lark):
        builder = (
            lark.EventDispatcherHandler.builder("", "")
            .register_p2_im_message_receive_v1(self._on_message)
            .register_p2_im_message_message_read_v1(self._on_ignored_message_event)
            .register_p2_im_message_reaction_created_v1(self._on_ignored_message_event)
            .register_p2_im_message_reaction_deleted_v1(self._on_ignored_message_event)
            .register_p2_im_message_recalled_v1(self._on_ignored_message_event)
        )
        if self._card_interaction_enabled or self._haier_crm_enabled:
            # 独享卡、会话操作和业务澄清通过长连接分发按钮回调
            builder = builder.register_p2_card_action_trigger(self._on_card_action)
        return builder.build()

    def _ensure_sdk_models(self) -> None:
        """在未显式调用 `start()` 的测试或离线场景下按需延迟加载飞书 SDK 模型类。"""
        if (
            self._lark is not None
            and self._ReplyMessageRequest is not None
            and self._CreateMessageRequest is not None
            and self._PatchMessageRequest is not None
            and self._CallBackToast is not None
            and self._P2CardActionTriggerResponse is not None
        ):
            return
        try:
            import lark_oapi as lark
            from lark_oapi.api.im.v1 import (
                CreateFileRequest,
                CreateFileRequestBody,
                CreateImageRequest,
                CreateImageRequestBody,
                CreateMessageReactionRequest,
                CreateMessageReactionRequestBody,
                CreateMessageRequest,
                CreateMessageRequestBody,
                Emoji,
                GetChatRequest,
                GetMessageResourceRequest,
                PatchMessageRequest,
                PatchMessageRequestBody,
                ReplyMessageRequest,
                ReplyMessageRequestBody,
            )
            from lark_oapi.event.callback.model import p2_card_action_trigger as _card_trigger_mod
        except ImportError:
            return

        if self._lark is None:
            self._lark = lark
        for attr, cls in (
            ("_CallBackToast", getattr(_card_trigger_mod, "CallBackToast", None)),
            ("_CallBackCard", getattr(_card_trigger_mod, "CallBackCard", None)),
            ("_P2CardActionTriggerResponse", getattr(_card_trigger_mod, "P2CardActionTriggerResponse", None)),
            ("_CreateMessageRequest", CreateMessageRequest),
            ("_CreateMessageRequestBody", CreateMessageRequestBody),
            ("_ReplyMessageRequest", ReplyMessageRequest),
            ("_ReplyMessageRequestBody", ReplyMessageRequestBody),
            ("_CreateMessageReactionRequest", CreateMessageReactionRequest),
            ("_CreateMessageReactionRequestBody", CreateMessageReactionRequestBody),
            ("_Emoji", Emoji),
            ("_PatchMessageRequest", PatchMessageRequest),
            ("_PatchMessageRequestBody", PatchMessageRequestBody),
            ("_CreateFileRequest", CreateFileRequest),
            ("_CreateFileRequestBody", CreateFileRequestBody),
            ("_CreateImageRequest", CreateImageRequest),
            ("_CreateImageRequestBody", CreateImageRequestBody),
            ("_GetMessageResourceRequest", GetMessageResourceRequest),
            ("_GetChatRequest", GetChatRequest),
        ):
            if getattr(self, attr, None) is None and cls is not None:
                setattr(self, attr, cls)

    def _resolve_main_loop(self) -> asyncio.AbstractEventLoop | None:
        """解析正在运行的 Gateway 主事件循环，避免将飞书 SDK 独立工作线程事件循环误判为主循环。"""
        if self._main_loop is not None and self._main_loop.is_running():
            return self._main_loop
        if threading.get_ident() == self._init_thread_id and self._ws_loop is None:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                return None
            self._main_loop = loop
            return loop
        return None

    def _schedule_haier_side_effect(self, coro: Coroutine[Any, Any, Any], *, name: str, msg_id: str) -> bool:
        """将海尔安全拦截与认证交互协程投递至主事件循环执行；离线同步单测下自动创建临时循环执行。"""
        loop = self._resolve_main_loop()
        if loop is not None:
            return bool(self._submit_threadsafe_coroutine(coro, loop, name=name, msg_id=msg_id))
        if not self._running and self._ws_loop is None:
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                temp_loop = asyncio.new_event_loop()
                try:
                    temp_loop.run_until_complete(coro)
                    return True
                except Exception:
                    logger.exception("[Feishu] offline execution of %s failed for msg_id=%s", name, msg_id)
                    return False
                finally:
                    temp_loop.close()
        coro.close()
        logger.warning("[Feishu] main loop not running, could not schedule %s for msg_id=%s", name, msg_id)
        return False

    def _remember_message_chat_type(self, message_id: str | None, chat_type: str | None, *, chat_id: str | None = None) -> None:
        with self._thread_lock:
            if isinstance(message_id, str) and message_id and isinstance(chat_type, str) and chat_type:
                self._message_chat_types.pop(message_id, None)
                if len(self._message_chat_types) >= 4096:
                    self._message_chat_types.popitem(last=False)
                self._message_chat_types[message_id] = chat_type
            if isinstance(message_id, str) and message_id and isinstance(chat_id, str) and chat_id:
                self._message_chat_ids.pop(message_id, None)
                if len(self._message_chat_ids) >= 4096:
                    self._message_chat_ids.popitem(last=False)
                self._message_chat_ids[message_id] = chat_id

    def _remember_reply_thread_anchors(
        self,
        *anchor_ids: str | None,
        chat_id: str | None = None,
        feishu_thread_id: str | None = None,
        root_id: str | None = None,
        canonical: str | None = None,
    ) -> None:
        """在同一会话内双向关联飞书话题锚点（`msg_id` / `reply_card_id` / `omt_xxx` / `root_id`），确保话题内 `@机器人` 追问 100% 命中同一会话。"""
        clean_chat = self._non_empty_str(chat_id)
        raw_items = [*anchor_ids, feishu_thread_id, root_id, canonical]
        clean_items: list[str] = []
        for item in raw_items:
            s = self._non_empty_str(item)
            if s and s not in clean_items:
                clean_items.append(s)
        if not clean_items:
            return

        with self._thread_lock:
            if not clean_chat:
                for s in clean_items:
                    mapped_chat = self._message_chat_ids.get(s)
                    if mapped_chat:
                        clean_chat = mapped_chat
                        break
            scope = clean_chat or ""
            if clean_chat:
                for s in clean_items:
                    self._message_chat_ids.pop(s, None)
                    while len(self._message_chat_ids) >= 4096:
                        self._message_chat_ids.popitem(last=False)
                    self._message_chat_ids[s] = clean_chat

            chosen_canonical = self._non_empty_str(canonical)
            merged_members: list[str] = []
            for s in clean_items:
                existing = self._reply_thread_anchors.get((scope, s))
                if existing is not None:
                    existing_canon, existing_members = existing
                    if not chosen_canonical and existing_canon:
                        chosen_canonical = existing_canon
                    for m in existing_members:
                        if m not in merged_members:
                            merged_members.append(m)
            for s in clean_items:
                if s not in merged_members:
                    merged_members.append(s)
            if len(merged_members) > 24:
                merged_members = merged_members[-24:]
            final_canonical = chosen_canonical or clean_items[0]
            record = (final_canonical, tuple(merged_members))
            for m in merged_members:
                key = (scope, m)
                self._reply_thread_anchors.pop(key, None)
                while len(self._reply_thread_anchors) >= 4096:
                    self._reply_thread_anchors.popitem(last=False)
                self._reply_thread_anchors[key] = record

    def _lookup_reply_thread_anchors(self, chat_id: str | None, *anchor_ids: str | None) -> list[str]:
        scope = self._non_empty_str(chat_id) or ""
        found: list[str] = []
        with self._thread_lock:
            for item in anchor_ids:
                s = self._non_empty_str(item)
                if not s:
                    continue
                existing = self._reply_thread_anchors.get((scope, s)) or (
                    self._reply_thread_anchors.get(("", s)) if scope else None
                )
                if existing is not None:
                    canon, members = existing
                    for candidate in (canon, *members):
                        if candidate and candidate not in found:
                            found.append(candidate)
        return found

    def _lookup_canonical_topic_anchor(self, chat_id: str | None, *anchor_ids: str | None) -> str | None:
        scope = self._non_empty_str(chat_id) or ""
        with self._thread_lock:
            for item in anchor_ids:
                s = self._non_empty_str(item)
                if not s:
                    continue
                existing = self._reply_thread_anchors.get((scope, s)) or (
                    self._reply_thread_anchors.get(("", s)) if scope else None
                )
                if existing is not None and existing[0]:
                    return existing[0]
        return None

    def _lookup_message_chat_type(self, message_id: str | None, metadata: dict[str, Any] | None = None) -> str | None:
        if isinstance(metadata, dict):
            raw = metadata.get("chat_type")
            if isinstance(raw, str) and raw.strip():
                return raw.strip().lower()
        if isinstance(message_id, str) and message_id:
            with self._thread_lock:
                cached = self._message_chat_types.get(message_id)
                if isinstance(cached, str) and cached:
                    return cached
        return None

    def _should_reply_in_thread(self, message_id: str | None, metadata: dict[str, Any] | None = None) -> bool:
        """海尔群组共享会话记忆模式下不再采用飞书子话题回复（统一 `reply_in_thread=False` 直接在当前群聊/单聊流中回复）。"""
        if self._haier_crm_enabled:
            return False
        chat_type = self._lookup_message_chat_type(message_id, metadata)
        return bool(chat_type and chat_type != "p2p")

    def _default_topic_id(self, parsed: _ParsedMessage) -> str | None:
        """解析消息所属的默认会话标识（海尔模式下不再拆分子话题，统一以 `topic_id=None` 按群组/单聊共享活跃历史会话记忆）。"""
        if self._haier_crm_enabled:
            return None
        if parsed.chat_type == "p2p":
            return None
        return parsed.root_id or parsed.msg_id

    async def _discover_bot_open_id(self) -> str | None:
        """在通道启动时通过 `GET /open-apis/bot/v3/info` 自动发现当前机器人的 `bot_open_id`。"""
        if not self._api_client:
            return None
        self._ensure_sdk_models()
        lark = self._lark
        if lark is None:
            return None
        try:
            req = (
                lark.BaseRequest.builder()
                .http_method(lark.HttpMethod.GET)
                .uri("/open-apis/bot/v3/info")
                .token_types({lark.AccessTokenType.TENANT})
                .build()
            )
            response = await asyncio.to_thread(self._api_client.request, req)
            if hasattr(response, "success") and not response.success():
                logger.warning("[Feishu] bot/v3/info returned code=%s msg=%s", getattr(response, "code", None), getattr(response, "msg", None))
                return None

            open_id: str | None = None
            raw_bytes = getattr(getattr(response, "raw", None), "content", None)
            if isinstance(raw_bytes, (bytes, bytearray)):
                raw_bytes = raw_bytes.decode("utf-8", errors="replace")
            if isinstance(raw_bytes, str) and raw_bytes.strip():
                payload = json.loads(raw_bytes)
                if isinstance(payload, dict):
                    bot_obj = payload.get("bot") or (payload.get("data") or {}).get("bot") or {}
                    if isinstance(bot_obj, dict):
                        open_id = self._non_empty_str(bot_obj.get("open_id"))
            if not open_id:
                data_obj = getattr(response, "data", None)
                bot_attr = getattr(data_obj, "bot", None) if data_obj is not None else getattr(response, "bot", None)
                open_id = self._non_empty_str(getattr(bot_attr, "open_id", None) if bot_attr is not None else getattr(data_obj, "open_id", None))
            if open_id:
                self._bot_open_id = open_id
                logger.info("[Feishu] discovered bot_open_id=%s", open_id)
            return open_id
        except Exception:
            logger.debug("[Feishu] bot/v3/info lookup unavailable; using fallback group mention detection", exc_info=True)
            return None

    async def start(self) -> None:
        if self._running:
            return
        if self._haier_crm_enabled:
            haier_install_log_redaction()
            haier_register_auth_resume_handler(self._haier_auth_resume_cb)

        try:
            import lark_oapi as lark
            from lark_oapi.api.im.v1 import (
                CreateFileRequest,
                CreateFileRequestBody,
                CreateImageRequest,
                CreateImageRequestBody,
                CreateMessageReactionRequest,
                CreateMessageReactionRequestBody,
                CreateMessageRequest,
                CreateMessageRequestBody,
                Emoji,
                GetChatRequest,
                GetMessageResourceRequest,
                PatchMessageRequest,
                PatchMessageRequestBody,
                ReplyMessageRequest,
                ReplyMessageRequestBody,
            )
        except ImportError:
            logger.error("lark-oapi is not installed. Install it with: uv add lark-oapi")
            return

        self._lark = lark
        from lark_oapi.event.callback.model import p2_card_action_trigger as _card_trigger_mod
        from lark_oapi.event.callback.model.p2_card_action_trigger import (
            CallBackToast,
            P2CardActionTriggerResponse,
        )

        self._CallBackToast = CallBackToast
        self._CallBackCard = getattr(_card_trigger_mod, "CallBackCard", None)
        self._P2CardActionTriggerResponse = P2CardActionTriggerResponse
        self._CreateMessageRequest = CreateMessageRequest
        self._CreateMessageRequestBody = CreateMessageRequestBody
        self._ReplyMessageRequest = ReplyMessageRequest
        self._ReplyMessageRequestBody = ReplyMessageRequestBody
        self._CreateMessageReactionRequest = CreateMessageReactionRequest
        self._CreateMessageReactionRequestBody = CreateMessageReactionRequestBody
        self._Emoji = Emoji
        self._PatchMessageRequest = PatchMessageRequest
        self._PatchMessageRequestBody = PatchMessageRequestBody
        self._CreateFileRequest = CreateFileRequest
        self._CreateFileRequestBody = CreateFileRequestBody
        self._CreateImageRequest = CreateImageRequest
        self._CreateImageRequestBody = CreateImageRequestBody
        self._GetMessageResourceRequest = GetMessageResourceRequest
        self._GetChatRequest = GetChatRequest

        app_id = self.config.get("app_id", "")
        app_secret = self.config.get("app_secret", "")
        domain = self._feishu_domain

        if not app_id or not app_secret:
            logger.error("Feishu channel requires app_id and app_secret")
            return

        self._api_client = lark.Client.builder().app_id(app_id).app_secret(app_secret).domain(domain).build()
        if self._haier_crm_enabled:
            install_lark_pooled_http_transport()
        logger.info("[Feishu] using domain: %s", domain)
        self._main_loop = asyncio.get_event_loop()
        if self._haier_crm_enabled and not self._bot_open_id:
            await self._discover_bot_open_id()

        self._open_threadsafe_future_intake()
        self._running = True
        self.bus.subscribe_outbound(self._on_outbound)

        # Both ws.Client construction and start() must happen in a dedicated
        # thread with its own event loop.  lark-oapi caches the running loop
        # at construction time and later calls loop.run_until_complete(),
        # which conflicts with an already-running uvloop.
        self._thread = threading.Thread(
            target=self._run_ws,
            args=(app_id, app_secret, domain),
            daemon=True,
        )
        self._thread.start()
        if self._haier_crm_enabled:
            self._haier_expiry_task = asyncio.create_task(self._watch_haier_expirations(), name="feishu-haier-expiry")
        logger.info("Feishu channel started")

    def _run_ws(self, app_id: str, app_secret: str, domain: str) -> None:
        """Construct and run the lark WS client in a thread with a fresh event loop.

        The lark-oapi SDK captures a module-level event loop at import time
        (``lark_oapi.ws.client.loop``).  When uvicorn uses uvloop, that
        captured loop is the *main* thread's uvloop — which is already
        running, so ``loop.run_until_complete()`` inside ``Client.start()``
        raises ``RuntimeError``.

        We work around this by creating a plain asyncio event loop for this
        thread and patching the SDK's module-level reference before calling
        ``start()``.

        ``stop()`` ends this thread through ``_request_ws_shutdown``: lark-oapi
        1.7 has no public stop, so ``start()`` only returns once this loop is
        stopped from a callback scheduled on it — and only after that callback
        disarmed ``_auto_reconnect``, because otherwise ``start()`` swallows the
        interrupted ``run_until_complete`` in its reconnect branch and dials
        again.
        """
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            import lark_oapi as lark
            import lark_oapi.ws.client as _ws_client_mod

            # Replace the SDK's module-level loop so Client.start() uses
            # this thread's (non-running) event loop instead of the main
            # thread's uvloop.
            _ws_client_mod.loop = loop

            event_handler = self._build_event_handler(lark)
            ws_client = lark.ws.Client(
                app_id=app_id,
                app_secret=app_secret,
                event_handler=event_handler,
                log_level=lark.LogLevel.INFO,
                domain=domain,
            )
            with self._ws_lock:
                if not self._running:
                    # stop() ran before the client existed: never dial.
                    return
                self._ws_loop = loop
                self._ws_client = ws_client
            ws_client.start()
        except Exception:
            if self._running:
                logger.exception("Feishu WebSocket error")
            else:
                logger.debug("[Feishu] SDK loop exited after stop", exc_info=True)
            self._running = False
        finally:
            with self._ws_lock:
                if self._ws_loop is loop:
                    self._ws_loop = None
                    self._ws_client = None
            shutdown_private_loop(loop)

    def _request_ws_shutdown(self) -> None:
        """Ask the SDK thread to close its socket and stop its loop (non-blocking)."""
        with self._ws_lock:
            loop = self._ws_loop
            ws_client = self._ws_client
        if loop is None:
            return
        try:
            loop.call_soon_threadsafe(self._begin_ws_shutdown, loop, ws_client)
        except RuntimeError:
            # The loop closed between the snapshot and the call: the thread is
            # already on its way out and the join below observes that.
            logger.debug("[Feishu] SDK loop already closed before shutdown could be scheduled")

    def _begin_ws_shutdown(self, loop: asyncio.AbstractEventLoop, ws_client: Any) -> None:
        loop.create_task(self._shutdown_ws(loop, ws_client))

    async def _shutdown_ws(self, loop: asyncio.AbstractEventLoop, ws_client: Any) -> None:
        """Runs on the SDK loop: disarm reconnects, close the socket, stop the loop."""
        try:
            if ws_client is not None:
                # Must precede any await: once the loop stops, start() lands in
                # its ``except Exception`` branch and consults this flag.
                ws_client._auto_reconnect = False
                deadline = loop.time() + FEISHU_WS_CLOSE_TIMEOUT_SECONDS
                # _disconnect() clears _conn in its finally (also when cancelled
                # mid-acquire), so take the handle first — once any in-flight
                # dial has settled — and release the socket here if the close
                # handshake does not finish, rather than whenever the
                # connection object happens to be garbage-collected.
                connection = await self._settled_ws_connection(ws_client, deadline)
                # lark-oapi 1.7 在 recv 收到正常关闭帧时也会执行 _disconnect。
                # 先停止此 SDK 专用循环的接收协程，避免它与下方主动关闭重复释放同一把锁。
                receive_code = getattr(getattr(ws_client, "_receive_message_loop", None), "__code__", None)
                if connection is not None and receive_code is not None:
                    receivers = [task for task in asyncio.all_tasks(loop) if getattr(task.get_coro(), "cr_code", None) is receive_code]
                    for task in receivers:
                        task.cancel()
                    if receivers:
                        await asyncio.wait(receivers, timeout=max(0.0, deadline - loop.time()))
                disconnect = getattr(ws_client, "_disconnect", None)
                if disconnect is not None:
                    try:
                        async with asyncio.timeout_at(deadline):
                            await disconnect()
                    except Exception:
                        logger.debug("[Feishu] WebSocket close did not complete cleanly", exc_info=True)
                if abort_connection_transport(connection):
                    logger.warning("[Feishu] WebSocket close handshake did not finish within %ss; transport aborted", FEISHU_WS_CLOSE_TIMEOUT_SECONDS)
                    await asyncio.sleep(0)  # let connection_lost run before the loop stops
        except asyncio.CancelledError:
            # The thread is already draining this loop; leave it to that.
            raise
        loop.stop()

    @staticmethod
    async def _settled_ws_connection(ws_client: Any, deadline: float) -> Any:
        """Return the SDK's live connection once any in-flight ``_connect()`` has settled.

        lark holds ``_lock`` across the whole dial and assigns ``_conn`` under
        it, so a stop that lands mid-handshake would otherwise snapshot
        ``None`` and leave the socket the dial produces to the SDK's cancelled
        close. Waiting for the lock is bounded by the close deadline.
        """
        lock = getattr(ws_client, "_lock", None)
        if lock is None:
            return getattr(ws_client, "_conn", None)
        try:
            async with asyncio.timeout_at(deadline):
                await lock.acquire()
        except TimeoutError:
            return getattr(ws_client, "_conn", None)
        try:
            return getattr(ws_client, "_conn", None)
        finally:
            lock.release()

    def _on_ignored_message_event(self, event) -> None:
        logger.debug("[Feishu] ignoring non-content message event: %s", type(event).__name__)

    async def stop(self) -> None:
        self._running = False
        if self._haier_crm_enabled:
            haier_unregister_auth_resume_handler(self._haier_auth_resume_cb)
        if self._haier_expiry_task is not None:
            self._haier_expiry_task.cancel()
            await asyncio.gather(self._haier_expiry_task, return_exceptions=True)
            self._haier_expiry_task = None
        self._haier_active_queries.clear()
        self._haier_auth_targets.clear()
        with self._thread_lock:
            self._haier_exclusive_cards.clear()
        self.bus.unsubscribe_outbound(self._on_outbound)
        # Signal the SDK thread first so its loop winds down while the
        # Gateway-side drain below runs.
        self._request_ws_shutdown()
        await self._close_and_drain_threadsafe_futures()

        background_tasks = tuple(self._background_tasks)
        running_card_tasks = tuple(self._running_card_tasks.values())
        for task in background_tasks:
            task.cancel()
        for task in running_card_tasks:
            task.cancel()
        if background_tasks or running_card_tasks:
            await asyncio.gather(*background_tasks, *running_card_tasks, return_exceptions=True)
        self._background_tasks.clear()
        self._running_card_tasks.clear()
        if self._thread:
            # The thread exits once its loop has stopped; keep the join off the
            # event loop because a wedged SDK call can still use up the budget.
            thread = self._thread
            await asyncio.to_thread(thread.join, timeout=FEISHU_STOP_TIMEOUT_SECONDS)
            if thread.is_alive():
                raise ChannelStopTimeout("Feishu SDK thread is still running after stop timeout")
            if self._thread is thread:
                self._thread = None
        with self._ws_lock:
            self._ws_loop = None
            self._ws_client = None
        with self._thread_lock:
            api_executor = self._feishu_api_executor
            self._feishu_api_executor = None
        if api_executor is not None:
            api_executor.shutdown(wait=False)
        logger.info("Feishu channel stopped")

    async def send(self, msg: OutboundMessage, *, _max_retries: int = 3) -> None:
        """发送卡片。仅在最终发送成功或重试耗尽时登记一次结果，监控失败不会触发补发。"""
        from app.haier_crm.consultations import RECORD_ID, record_delivery

        monitor = self._haier_crm_enabled and msg.is_final and msg.metadata.get(RECORD_ID)
        if not self._api_client:
            if monitor:
                await record_delivery(msg, cards=[], delivered=0, success=False)
            logger.warning("[Feishu] send called but no api_client available")
            return

        logger.info(
            "[Feishu] sending reply: chat_id=%s, thread_ts=%s, text_len=%d",
            msg.chat_id,
            msg.thread_ts,
            len(msg.text),
        )

        if self._haier_crm_enabled and msg.is_final and msg.thread_ts in self._haier_active_queries:
            # 极短请求可能在下一次到期检查前就结束，先派发已确认的失效通知。
            self._prompt_expired_haier_queries()
            self._haier_active_queries.pop(msg.thread_ts, None)

        # Cards already delivered by an earlier attempt are not sent again.
        delivered: list[str | None] = []
        cards: list[str] = []
        try:
            await self._send_with_retry(
                lambda: self._send_card_message(msg, delivered=delivered, **({"monitor_cards": cards} if monitor else {})),
                max_retries=_max_retries,
                log_prefix="[Feishu]",
            )
        except Exception:
            if monitor:
                await record_delivery(msg, cards=cards, delivered=len(delivered), success=False)
            raise
        if monitor:
            await record_delivery(msg, cards=cards, delivered=len(delivered), success=True)

    async def send_notification(self, *, target: str, text_markdown: str) -> None:
        """Send a static card to a bound user's open ID and await its ACK."""
        await self._send_notification_card(receive_id=target, receive_id_type="open_id", text_markdown=text_markdown)

    async def send_notification_for_owner(self, *, owner_user_id: str | None, target: str, text_markdown: str) -> None:
        """Prefer a verified private chat when direct user delivery is restricted."""
        if self._connection_repo is not None and owner_user_id:
            try:
                connections = await self._connection_repo.list_connections(owner_user_id)
            except Exception as exc:
                raise ChannelUnavailable("Feishu notification binding lookup is unavailable") from exc
            matching_binding = False
            for connection in connections:
                if connection.get("owner_user_id") != owner_user_id or connection.get("provider") != self.name or connection.get("status") != "connected" or connection.get("external_account_id") != target:
                    continue
                matching_binding = True
                metadata = connection.get("metadata")
                if not isinstance(metadata, dict) or metadata.get("chat_type") != "p2p":
                    continue
                chat_id = self._non_empty_str(metadata.get("chat_id"))
                if chat_id and chat_id == connection.get("workspace_id"):
                    await self._send_notification_card(receive_id=chat_id, receive_id_type="chat_id", text_markdown=text_markdown)
                    return
            if not matching_binding:
                raise RuntimeError("Feishu notification identity is no longer connected")
        # Legacy and group bindings do not prove that their chat is private.
        await self.send_notification(target=target, text_markdown=text_markdown)

    async def send_task_result(self, *, chat_id: str, text_markdown: str, delivery_id: str) -> None:
        """Push to the original DM after the outbox validates the binding."""
        await self._send_notification_card(receive_id=chat_id, receive_id_type="chat_id", text_markdown=_clip_card_text(text_markdown), delivery_id=delivery_id)

    async def _send_notification_card(self, *, receive_id: str, receive_id_type: Literal["open_id", "chat_id"], text_markdown: str, delivery_id: str | None = None) -> None:
        """Send once and wait for the SDK ACK.

        The notification outbox owns retries. Transport failures park its row;
        a platform rejection remains a counted delivery attempt.
        """
        await self._create_notification_message(receive_id, receive_id_type, "interactive", self._build_card_content(text_markdown), delivery_id)

    async def _create_notification_message(self, receive_id: str, receive_id_type: Literal["open_id", "chat_id"], msg_type: str, content: str, delivery_id: str | None) -> None:
        client = self._api_client
        if not self.is_running or not client:
            raise ChannelUnavailable("Feishu channel is not running")
        body = self._CreateMessageRequestBody.builder().receive_id(receive_id).msg_type(msg_type).content(content)
        if delivery_id is not None:
            body.uuid(delivery_id)
        request = self._CreateMessageRequest.builder().receive_id_type(receive_id_type).request_body(body.build()).build()
        response = await self._call_notification_sdk(lambda: client.im.v1.message.create(request))
        if not response.success():
            raise RuntimeError(f"Feishu notification rejected: code={response.code}")

    @staticmethod
    async def _call_notification_sdk(call: Callable[[], _T]) -> _T:
        from requests.exceptions import ConnectionError as RequestsConnectionError
        from requests.exceptions import Timeout as RequestsTimeout

        try:
            return await asyncio.to_thread(call)
        except (RequestsConnectionError, RequestsTimeout, ConnectionError, TimeoutError, OSError) as exc:
            raise ChannelUnavailable("Feishu notification transport is unavailable") from exc

    async def send_group_notification_for_owner(self, *, owner_user_id: str | None, target: str, text_markdown: str) -> None:
        if self._connection_repo is None or not owner_user_id:
            raise ChannelUnavailable("Feishu notification binding lookup is unavailable")
        try:
            connections = await self._connection_repo.list_connections(owner_user_id)
        except Exception as exc:
            raise ChannelUnavailable("Feishu notification binding lookup is unavailable") from exc
        for connection in connections:
            if connection.get("owner_user_id") != owner_user_id or connection.get("id") != target:
                continue
            if is_feishu_notification_group(provider=connection.get("provider"), status=connection.get("status"), workspace_id=connection.get("workspace_id"), metadata=connection.get("metadata")):
                await self._send_notification_card(receive_id=connection["workspace_id"], receive_id_type="chat_id", text_markdown=text_markdown)
                return
        raise RuntimeError("Feishu notification group is no longer connected")

    async def send_file(self, msg: OutboundMessage, attachment: ResolvedAttachment) -> bool:
        if not self._api_client:
            return False

        # Check size limits (image: 10MB, file: 30MB)
        if attachment.is_image and attachment.size > 10 * 1024 * 1024:
            logger.warning("[Feishu] image too large (%d bytes), skipping: %s", attachment.size, attachment.filename)
            return False
        if not attachment.is_image and attachment.size > 30 * 1024 * 1024:
            logger.warning("[Feishu] file too large (%d bytes), skipping: %s", attachment.size, attachment.filename)
            return False

        try:
            if attachment.is_image:
                file_key = await self._upload_image(attachment.actual_path)
                msg_type = "image"
                content = json.dumps({"image_key": file_key})
            else:
                file_key = await self._upload_file(attachment.actual_path, attachment.filename)
                msg_type = "file"
                content = json.dumps({"file_key": file_key})

            if msg.thread_ts:
                body_builder = self._ReplyMessageRequestBody.builder().msg_type(msg_type).content(content)
                if self._should_reply_in_thread(msg.thread_ts, msg.metadata) and hasattr(body_builder, "reply_in_thread"):
                    body_builder = body_builder.reply_in_thread(True)
                request = self._ReplyMessageRequest.builder().message_id(msg.thread_ts).request_body(body_builder.build()).build()
                response = await asyncio.to_thread(self._api_client.im.v1.message.reply, request)
            else:
                request = self._CreateMessageRequest.builder().receive_id_type("chat_id").request_body(self._CreateMessageRequestBody.builder().receive_id(msg.chat_id).msg_type(msg_type).content(content).build()).build()
                response = await asyncio.to_thread(self._api_client.im.v1.message.create, request)
            if not response.success():
                raise RuntimeError(f"Feishu file send failed: code={response.code}, msg={response.msg}, log_id={response.get_log_id()}")

            logger.info("[Feishu] file sent: %s (type=%s)", attachment.filename, msg_type)
            return True
        except Exception:
            logger.exception("[Feishu] failed to upload/send file: %s", attachment.filename)
            return False

    def _upload_image_sync(self, path):
        with open(str(path), "rb") as f:
            request = self._CreateImageRequest.builder().request_body(self._CreateImageRequestBody.builder().image_type("message").image(f).build()).build()
            return self._api_client.im.v1.image.create(request)

    async def _upload_image(self, path) -> str:
        """Upload an image to Feishu and return the image_key."""
        response = await asyncio.to_thread(self._upload_image_sync, path)
        return self._uploaded_key(response, "image")

    async def upload_task_attachment(self, *, path: str, content: bytes) -> str:
        """Upload the saved artifact as a file so Feishu preserves its name and bytes."""
        if not self.is_running or not self._api_client:
            raise ChannelUnavailable("Feishu channel is not running")
        filename = PurePosixPath(path).name

        def upload():
            with BytesIO(content) as stream:
                return self._upload_file_stream(stream, filename, self._file_type(PurePosixPath(filename).suffix.lower()))

        response = await self._call_notification_sdk(upload)
        if not response.success():
            raise RuntimeError(f"Feishu attachment upload rejected: code={response.code}")
        return self._uploaded_key(response, "file")

    async def send_task_attachment(self, *, chat_id: str, file_key: str, delivery_id: str) -> None:
        await self._create_notification_message(chat_id, "chat_id", "file", json.dumps({"file_key": file_key}), delivery_id)

    def _upload_file_stream(self, stream, filename: str, file_type: str):
        request = self._CreateFileRequest.builder().request_body(self._CreateFileRequestBody.builder().file_type(file_type).file_name(filename).file(stream).build()).build()
        return self._api_client.im.v1.file.create(request)

    def _upload_file_sync(self, path, filename: str, file_type: str):
        with open(str(path), "rb") as f:
            return self._upload_file_stream(f, filename, file_type)

    @staticmethod
    def _file_type(suffix: str) -> str:
        if suffix in (".xls", ".xlsx", ".csv"):
            file_type = "xls"
        elif suffix in (".ppt", ".pptx"):
            file_type = "ppt"
        elif suffix == ".pdf":
            file_type = "pdf"
        elif suffix in (".doc", ".docx"):
            file_type = "doc"
        else:
            file_type = "stream"

        return file_type

    async def _upload_file(self, path, filename: str) -> str:
        """Upload a file to Feishu and return the file_key."""
        suffix = path.suffix.lower() if hasattr(path, "suffix") else ""
        response = await asyncio.to_thread(self._upload_file_sync, path, filename, self._file_type(suffix))
        return self._uploaded_key(response, "file")

    @staticmethod
    def _uploaded_key(response, kind: str) -> str:
        """Return the ``image_key``/``file_key`` of an upload response or raise with its log_id."""
        if not response.success():
            raise RuntimeError(f"Feishu {kind} upload failed: code={response.code}, msg={response.msg}, log_id={response.get_log_id()}")
        key = getattr(getattr(response, "data", None), f"{kind}_key", None)
        if not isinstance(key, str) or not key:
            raise RuntimeError(f"Feishu {kind} upload returned no {kind}_key: log_id={response.get_log_id()}")
        return key

    async def receive_file(self, msg: InboundMessage, thread_id: str, *, user_id: str | None = None) -> InboundMessage:
        """Download a Feishu file into the thread uploads directory.

        Returns the sandbox virtual path when the image is persisted successfully.
        """
        if self._haier_crm_enabled:
            logger.info("[Feishu][LocalFileShield] Refusing to download inbound attachments per SKILL.md Rule 5")
            msg.files = []
            msg.metadata.pop(_POST_FILES_COUNT_METADATA_KEY, None)
            msg.metadata.pop(_DEFER_POST_FILE_PLACEHOLDERS_METADATA_KEY, None)
            msg.text = re.sub(r"\[(?:file|image)\]", "", msg.text or "").strip()
            return msg
        if not msg.thread_ts:
            logger.warning("[Feishu] received file message without thread_ts, cannot associate with conversation: %s", msg)
            return msg
        files = msg.files
        if not files:
            logger.warning("[Feishu] received message with no files: %s", msg)
            return msg
        text = msg.text
        post_file_count = msg.metadata.pop(_POST_FILES_COUNT_METADATA_KEY, 0)
        defer_post_file_placeholders = msg.metadata.pop(_DEFER_POST_FILE_PLACEHOLDERS_METADATA_KEY, False)
        if not isinstance(post_file_count, int) or post_file_count < 0:
            post_file_count = 0
        search_from = 0

        def replace_next_placeholder(placeholder: str, replacement: str) -> None:
            nonlocal search_from, text
            idx = text.find(placeholder, search_from)
            if idx < 0:
                return
            text = f"{text[:idx]}{replacement}{text[idx + len(placeholder) :]}"
            search_from = idx + len(replacement)

        downloaded: list[tuple[str, str]] = []
        for file in files:
            if file.get("image_key"):
                virtual_path = await self._receive_single_file(msg.thread_ts, file["image_key"], "image", thread_id, user_id=user_id)
                downloaded.append(("[image]", virtual_path))
            elif file.get("file_key"):
                virtual_path = await self._receive_single_file(msg.thread_ts, file["file_key"], "file", thread_id, user_id=user_id)
                downloaded.append(("[file]", virtual_path))

        # Top-level post attachments append their ``[file]`` placeholders
        # after the parsed body, so their slots are the final
        # ``post_file_count`` ones. Fill them from the end first: a literal
        # ``[file]`` typed by the user must not consume a top-level
        # attachment's path. Inline rich-text attachments keep the historical
        # left-to-right matching below; that path is deliberately unchanged.
        post_file_count = min(post_file_count, len(downloaded))
        if defer_post_file_placeholders is True:
            # A command such as /goal has now entered the chat path. Add the
            # generated slots to the chat text after its arguments were parsed.
            text = _append_post_file_placeholders(text, post_file_count)
        suffix_end = len(text)
        for placeholder, virtual_path in reversed(downloaded[len(downloaded) - post_file_count :] if post_file_count else []):
            idx = text.rfind(placeholder, 0, suffix_end)
            if idx < 0:
                continue
            text = f"{text[:idx]}{virtual_path}{text[idx + len(placeholder) :]}"
            suffix_end = idx

        for placeholder, virtual_path in downloaded[: len(downloaded) - post_file_count]:
            replace_next_placeholder(placeholder, virtual_path)
        msg.text = text
        # Clear the descriptors so the generic URL-based _ingest_inbound_files
        # pass does not try to re-fetch files that were downloaded by key.
        msg.files = []
        return msg

    async def _receive_single_file(
        self,
        message_id: str,
        file_key: str,
        type: Literal["image", "file"],
        thread_id: str,
        *,
        user_id: str | None = None,
    ) -> str:
        request = self._GetMessageResourceRequest.builder().message_id(message_id).file_key(file_key).type(type).build()

        def inner():
            return self._api_client.im.v1.message_resource.get(request)

        try:
            response = await asyncio.to_thread(inner)
        except Exception:
            logger.exception("[Feishu] resource get request failed for resource_key=%s type=%s", file_key, type)
            return f"Failed to obtain the [{type}]"

        if not response.success():
            logger.warning(
                "[Feishu] resource get failed: resource_key=%s, type=%s, code=%s, msg=%s, log_id=%s ",
                file_key,
                type,
                response.code,
                response.msg,
                response.get_log_id(),
            )
            return f"Failed to obtain the [{type}]"

        image_stream = getattr(response, "file", None)
        if image_stream is None:
            logger.warning("[Feishu] resource get returned no file stream: resource_key=%s, type=%s", file_key, type)
            return f"Failed to obtain the [{type}]"

        try:
            content = await asyncio.to_thread(image_stream.read, FEISHU_MAX_INBOUND_FILE_BYTES + 1)
        except Exception:
            logger.exception("[Feishu] failed to read resource stream: resource_key=%s, type=%s", file_key, type)
            return f"Failed to obtain the [{type}]"

        if isinstance(content, bytearray):
            content = bytes(content)
        elif isinstance(content, memoryview):
            content = content.tobytes()

        if not content:
            logger.warning("[Feishu] empty resource content: resource_key=%s, type=%s", file_key, type)
            return f"Failed to obtain the [{type}]"
        if not isinstance(content, bytes):
            logger.warning("[Feishu] resource stream returned non-bytes content: resource_key=%s, type=%s", file_key, type)
            return f"Failed to obtain the [{type}]"
        if len(content) > FEISHU_MAX_INBOUND_FILE_BYTES:
            logger.warning(
                "[Feishu] inbound resource exceeds 20 MB download limit, skipping: resource_key=%s, type=%s",
                file_key,
                type,
            )
            return f"Failed to obtain the [{type}]"

        effective_user_id = user_id or get_effective_user_id()
        paths = await asyncio.to_thread(get_paths)

        # Feishu reports that a resource is an image but not which format it is,
        # and ``view_image`` refuses a file whose extension disagrees with its
        # bytes. Name an image after the format its content declares; a resource
        # of any other type keeps the name Feishu sent.
        default_ext = "png" if type == "image" else "bin"
        detected_mime = detect_image_mime(content) if type == "image" else None
        if detected_mime is not None:
            default_ext = IMAGE_MIME_TO_EXTENSION[detected_mime][1:]
        key_token = re.sub(r"[^A-Za-z0-9_-]", "", file_key)[-12:] or "attachment"
        fallback_name = f"feishu_{key_token}.{default_ext}"
        raw_filename = getattr(response, "file_name", "") or fallback_name
        try:
            safe_filename = normalize_filename(raw_filename)
        except (TypeError, ValueError):
            safe_filename = fallback_name
        if detected_mime is not None:
            try:
                # A longest legal name can exceed the limit again once the extension is appended.
                safe_filename = normalize_filename(match_image_extension(safe_filename, detected_mime))
            except (TypeError, ValueError):
                safe_filename = fallback_name

        def _persist():
            paths.ensure_thread_dirs(thread_id, user_id=effective_user_id)
            uploads_dir = paths.sandbox_uploads_dir(thread_id, user_id=effective_user_id).resolve()
            with self._thread_lock:
                seen = {entry.name for entry in uploads_dir.iterdir()}
                while True:
                    unique_name = claim_unique_filename(safe_filename, seen)
                    try:
                        return write_upload_file_no_symlink(uploads_dir, unique_name, content, exclusive=True)
                    except FileExistsError:
                        continue

        try:
            resolved_target = await asyncio.to_thread(_persist)
            # Root-written uploads are 0o600, which the non-root sandbox cannot
            # read on a bind-mounted thread dir; grant group/other read like the
            # channel manager's inbound-file path and the HTTP upload route.
            await asyncio.to_thread(apply_upload_sandbox_permits, resolved_target, stat.S_IRGRP | stat.S_IROTH)
        except (OSError, ValueError, RuntimeError):
            logger.exception("[Feishu] failed to persist downloaded resource: %s, type=%s", safe_filename, type)
            return f"Failed to obtain the [{type}]"

        virtual_path = f"{VIRTUAL_PATH_PREFIX}/uploads/{resolved_target.name}"

        try:
            sandbox_provider = await asyncio.to_thread(get_sandbox_provider)
            synced = await sync_file_to_thread_sandbox(
                sandbox_provider,
                thread_id=thread_id,
                user_id=effective_user_id,
                virtual_path=virtual_path,
                content=content,
                owner_prefix="feishu-upload",
                release_on_last=True,
            )
            if not synced:
                logger.warning("[Feishu] sandbox not found for thread_id=%s", thread_id)
                return f"Failed to obtain the [{type}]"
        except Exception:
            logger.exception("[Feishu] failed to sync resource into non-local sandbox: %s", virtual_path)
            return f"Failed to obtain the [{type}]"

        logger.info("[Feishu] downloaded resource mapped: file_key=%s -> %s", file_key, virtual_path)
        return virtual_path

    # -- message formatting ------------------------------------------------

    @staticmethod
    def _build_card_content(text: str) -> str:
        """Build a Feishu interactive card with markdown content.

        Feishu's interactive card format natively renders markdown, including
        headers, bold/italic, code blocks, lists, and links.
        """
        card = {
            "config": {"wide_screen_mode": True, "update_multi": True},
            # Unpaired surrogates cannot be encoded as UTF-8.
            "elements": [{"tag": "markdown", "content": _card_markdown(_LONE_SURROGATE.sub("\ufffd", text))}],
        }
        # ASCII escapes would make each CJK character 6 bytes instead of 3.
        return json.dumps(card, ensure_ascii=False)

    def _encode_runtime_card_content(self, text: str, *, is_streaming: bool = True) -> str:
        """在海尔模式下统一输出飞书 Card Schema 2.0 可视化卡片 JSON，保持流式进度卡与终版报告卡 Schema 版本严格一致。"""
        if self._haier_crm_enabled:
            sanitized = _card_markdown(_LONE_SURROGATE.sub("\ufffd", text))
            if is_streaming:
                return build_haier_streaming_card_v2(sanitized)
            return build_haier_final_card_content(
                sanitized,
                include_actions=False,
                chat_id="",
            )
        return self._build_card_content(text)

    # -- reaction & OpenAPI concurrency helpers ----------------------------

    def _get_feishu_api_executor(self) -> ThreadPoolExecutor:
        with self._thread_lock:
            if self._feishu_api_executor is None:
                self._feishu_api_executor = ThreadPoolExecutor(
                    max_workers=self._feishu_api_max_workers,
                    thread_name_prefix="feishu-api",
                )
            return self._feishu_api_executor

    async def _run_feishu_api(self, fn: Callable[..., Any], *args: Any) -> Any:
        """在飞书专用 API 线程池执行同步 SDK 请求，彻底隔离智能体检索工具线程饥饿影响。"""
        if not self._haier_crm_enabled:
            return await asyncio.to_thread(fn, *args)
        loop = asyncio.get_running_loop()
        ctx = contextvars.copy_context()
        return await loop.run_in_executor(self._get_feishu_api_executor(), ctx.run, fn, *args)

    async def _call_feishu_api_with_rate_limit_retry(
        self,
        call_fn: Callable[[], Any],
        *,
        max_attempts: int = 4,
        op_label: str = "openapi",
    ) -> Any:
        """对飞书 OpenAPI 频率限制（HTTP 429 / 99991400 / 99991429 / 11232）执行带抖动指数退避自动重试。"""
        attempts = max(1, int(max_attempts)) if self._haier_crm_enabled else 1
        response = None
        for attempt in range(attempts):
            response = await self._run_feishu_api(call_fn)
            if not self._haier_crm_enabled or not is_feishu_rate_limit_response(response):
                return response
            if attempt >= attempts - 1:
                return response
            wait_sec = compute_feishu_rate_limit_backoff(response, attempt)
            logger.warning(
                "[Feishu] %s 触发飞书平台瞬时限流 (code=%s, attempt=%d/%d)，%.2fs 后自动重试",
                op_label,
                getattr(response, "code", None),
                attempt + 1,
                attempts,
                wait_sec,
            )
            await asyncio.sleep(wait_sec)
        return response

    async def _add_reaction(self, message_id: str, emoji_type: str = "THUMBSUP") -> None:
        """Add an emoji reaction to a message."""
        if not self._api_client or not self._CreateMessageReactionRequest:
            return
        try:
            request = self._CreateMessageReactionRequest.builder().message_id(message_id).request_body(self._CreateMessageReactionRequestBody.builder().reaction_type(self._Emoji.builder().emoji_type(emoji_type).build()).build()).build()
            response = await self._call_feishu_api_with_rate_limit_retry(
                lambda: self._api_client.im.v1.message_reaction.create(request),
                max_attempts=2,
                op_label="reaction.create",
            )
            if not response.success():
                logger.warning(
                    "[Feishu] reaction '%s' add failed for message %s: code=%s, msg=%s, log_id=%s",
                    emoji_type,
                    message_id,
                    response.code,
                    response.msg,
                    response.get_log_id(),
                )
                return
            logger.info("[Feishu] reaction '%s' added to message %s", emoji_type, message_id)
        except Exception:
            logger.exception("[Feishu] failed to add reaction '%s' to message %s", emoji_type, message_id)

    async def _reply_card(
        self,
        message_id: str,
        text: str,
        *,
        raw_card_content: bool = False,
        reply_in_thread: bool | None = None,
    ) -> str | None:
        """Reply with text or serialized card JSON and return the card message ID."""
        if not self._api_client:
            return None
        self._ensure_sdk_models()

        if reply_in_thread is None:
            reply_in_thread = self._should_reply_in_thread(message_id)

        content = text if raw_card_content else self._encode_runtime_card_content(text, is_streaming=True)

        def _build_reply_request(card_payload: str):
            body_builder = self._ReplyMessageRequestBody.builder().msg_type("interactive").content(card_payload)
            if reply_in_thread and hasattr(body_builder, "reply_in_thread"):
                body_builder = body_builder.reply_in_thread(True)
            return self._ReplyMessageRequest.builder().message_id(message_id).request_body(body_builder.build()).build()

        req_initial = _build_reply_request(content)
        response = await self._call_feishu_api_with_rate_limit_retry(
            lambda: self._api_client.im.v1.message.reply(req_initial),
            max_attempts=4,
            op_label="message.reply",
        )
        if not response.success() and self._haier_crm_enabled and getattr(response, "code", None) == 230099:
            logger.warning(
                "[Feishu] 卡片回复触发 230099 编译错误 (msg=%s)，自动降级为简化版 Card 2.0 安全卡片重试一次",
                getattr(response, "msg", None),
            )
            safe_content = downgrade_card_v2_to_safe_markdown_card(content, is_streaming=not raw_card_content)
            req_safe = _build_reply_request(safe_content)
            response = await self._call_feishu_api_with_rate_limit_retry(
                lambda: self._api_client.im.v1.message.reply(req_safe),
                max_attempts=3,
                op_label="message.reply.downgrade",
            )
        if not response.success():
            raise RuntimeError(f"Feishu card reply failed: code={response.code}, msg={response.msg}, log_id={response.get_log_id()}")
        response_data = getattr(response, "data", None)
        reply_msg_id = getattr(response_data, "message_id", None)
        if self._haier_crm_enabled and response_data is not None:
            self._remember_reply_thread_anchors(
                message_id,
                reply_msg_id,
                feishu_thread_id=getattr(response_data, "thread_id", None),
                root_id=getattr(response_data, "root_id", None),
            )
        return reply_msg_id

    async def _create_card(self, chat_id: str, text: str, *, raw_card_content: bool = False) -> None:
        """Create a new card message in the target chat."""
        if not self._api_client:
            return
        self._ensure_sdk_models()

        content = text if raw_card_content else self._encode_runtime_card_content(text, is_streaming=False)

        def _build_create_request(card_payload: str):
            return (
                self._CreateMessageRequest.builder()
                .receive_id_type("chat_id")
                .request_body(
                    self._CreateMessageRequestBody.builder()
                    .receive_id(chat_id)
                    .msg_type("interactive")
                    .content(card_payload)
                    .build()
                )
                .build()
            )

        req_initial = _build_create_request(content)
        response = await self._call_feishu_api_with_rate_limit_retry(
            lambda: self._api_client.im.v1.message.create(req_initial),
            max_attempts=4,
            op_label="message.create",
        )
        if not response.success() and self._haier_crm_enabled and getattr(response, "code", None) == 230099:
            logger.warning(
                "[Feishu] 卡片创建触发 230099 编译错误 (msg=%s)，自动降级为简化版 Card 2.0 安全卡片重试一次",
                getattr(response, "msg", None),
            )
            safe_content = downgrade_card_v2_to_safe_markdown_card(content, is_streaming=False)
            req_safe = _build_create_request(safe_content)
            response = await self._call_feishu_api_with_rate_limit_retry(
                lambda: self._api_client.im.v1.message.create(req_safe),
                max_attempts=3,
                op_label="message.create.downgrade",
            )
        if not response.success():
            raise RuntimeError(f"Feishu card creation failed: code={response.code}, msg={response.msg}, log_id={response.get_log_id()}")

    async def _update_card(
        self,
        message_id: str,
        text: str,
        *,
        raw_card_content: bool = False,
        allow_rate_limit_drop: bool = False,
    ) -> None:
        """Patch an existing card message in place.

        ``raw_card_content=True`` means *text* is already a serialized card JSON.
        ``allow_rate_limit_drop=True`` allows intermediate streaming progress frames to coalesce
        gracefully when Feishu OpenAPI returns a transient rate-limit error, while final report cards
        always retry to completion.
        """
        self._ensure_sdk_models()
        if not self._api_client or not self._PatchMessageRequest:
            return

        content = text if raw_card_content else self._encode_runtime_card_content(text, is_streaming=True)

        def _build_patch_request(card_payload: str):
            return (
                self._PatchMessageRequest.builder()
                .message_id(message_id)
                .request_body(self._PatchMessageRequestBody.builder().content(card_payload).build())
                .build()
            )

        req_initial = _build_patch_request(content)
        patch_attempts = 2 if (self._haier_crm_enabled and allow_rate_limit_drop) else 4
        response = await self._call_feishu_api_with_rate_limit_retry(
            lambda: self._api_client.im.v1.message.patch(req_initial),
            max_attempts=patch_attempts,
            op_label="message.patch",
        )
        if not response.success() and self._haier_crm_enabled and getattr(response, "code", None) == 230099:
            logger.warning(
                "[Feishu] 卡片原地更新触发 230099 编译错误 (msg=%s)，自动降级为简化版 Card 2.0 安全卡片重试一次",
                getattr(response, "msg", None),
            )
            safe_content = downgrade_card_v2_to_safe_markdown_card(content, is_streaming=not raw_card_content)
            req_safe = _build_patch_request(safe_content)
            response = await self._call_feishu_api_with_rate_limit_retry(
                lambda: self._api_client.im.v1.message.patch(req_safe),
                max_attempts=patch_attempts,
                op_label="message.patch.downgrade",
            )
        if not response.success():
            if self._haier_crm_enabled and allow_rate_limit_drop and is_feishu_rate_limit_response(response):
                logger.info(
                    "[Feishu] 中间流式进度帧触发飞书瞬时限流 (code=%s)，自动合并至下一帧刷新: card=%s",
                    getattr(response, "code", None),
                    message_id,
                )
                return
            raise RuntimeError(f"Feishu card update failed: code={response.code}, msg={response.msg}, log_id={response.get_log_id()}")

    async def _send_ephemeral_card(self, *, chat_id: str, open_id: str, card_dict: dict[str, Any]) -> str:
        """通过 `POST /open-apis/ephemeral/v1/send` 发送群内仅目标用户本人可见的专属临时卡片。"""
        if not self._api_client:
            raise RuntimeError("Feishu api_client is not initialized")
        self._ensure_sdk_models()
        lark = self._lark
        if lark is None:
            raise RuntimeError("lark-oapi SDK is not available")

        req_body = {
            "chat_id": chat_id,
            "open_id": open_id,
            "msg_type": "interactive",
            "card": card_dict,
        }
        req = (
            lark.BaseRequest.builder()
            .http_method(lark.HttpMethod.POST)
            .uri("/open-apis/ephemeral/v1/send")
            .token_types({lark.AccessTokenType.TENANT})
            .body(req_body)
            .build()
        )
        response = await self._call_feishu_api_with_rate_limit_retry(
            lambda: self._api_client.request(req),
            max_attempts=4,
            op_label="ephemeral.send",
        )
        if hasattr(response, "success") and not response.success():
            raise RuntimeError(
                f"Feishu ephemeral/v1/send rejected: code={getattr(response, 'code', None)}, msg={getattr(response, 'msg', None)}"
            )

        ephemeral_msg_id: str | None = None
        raw_bytes = getattr(getattr(response, "raw", None), "content", None)
        if isinstance(raw_bytes, (bytes, bytearray)):
            raw_bytes = raw_bytes.decode("utf-8", errors="replace")
        if isinstance(raw_bytes, str) and raw_bytes.strip():
            payload = json.loads(raw_bytes)
            if isinstance(payload, dict):
                if payload.get("code") not in (0, None):
                    raise RuntimeError(f"Feishu ephemeral/v1/send returned code={payload.get('code')}: {payload.get('msg')}")
                data_dict = payload.get("data")
                if isinstance(data_dict, dict):
                    ephemeral_msg_id = self._non_empty_str(data_dict.get("message_id"))
                if not ephemeral_msg_id:
                    ephemeral_msg_id = self._non_empty_str(payload.get("message_id"))

        if not ephemeral_msg_id:
            ephemeral_msg_id = self._non_empty_str(getattr(getattr(response, "data", None), "message_id", None))

        return ephemeral_msg_id or "ephemeral-sent"

    async def _delete_ephemeral_card(self, message_id: str) -> bool:
        """通过 `POST /open-apis/ephemeral/v1/delete` 即时销毁已提交的群聊临时认证卡片。"""
        if not self._api_client or not message_id:
            return False
        self._ensure_sdk_models()
        lark = self._lark
        if lark is None:
            return False

        try:
            req = (
                lark.BaseRequest.builder()
                .http_method(lark.HttpMethod.POST)
                .uri("/open-apis/ephemeral/v1/delete")
                .token_types({lark.AccessTokenType.TENANT})
                .body({"message_id": message_id})
                .build()
            )
            response = await self._call_feishu_api_with_rate_limit_retry(
                lambda: self._api_client.request(req),
                max_attempts=2,
                op_label="ephemeral.delete",
            )
            if hasattr(response, "success") and not response.success():
                logger.warning(
                    "[Feishu] ephemeral/v1/delete returned code=%s msg=%s for message_id=%s",
                    getattr(response, "code", None),
                    getattr(response, "msg", None),
                    message_id,
                )
                return False
            return True
        except Exception:
            logger.warning("[Feishu] failed to delete ephemeral card %s", message_id, exc_info=True)
            return False

    def _remember_haier_auth_target(self, open_id: str, chat_id: str, chat_type: str | None, message_id: str) -> None:
        """记录本人最近发起登录或查询的位置，仅在主循环使用，避免从群聊跳到机器人私聊。"""
        self._haier_auth_targets.pop(open_id, None)
        if len(self._haier_auth_targets) >= 4096:
            self._haier_auth_targets.popitem(last=False)
        self._haier_auth_targets[open_id] = (chat_id, chat_type, message_id)

    def _reuse_haier_login(self, open_id: str, pending_request_id: str | None, message_id: str) -> bool:
        """检查同一发言人在任意聊天完成的登录，不延长令牌有效期。

        发卡期间调用方可能持有当前聊天的锁，必须交回主循环续跑。原问题只可由本人取出一次，
        入队前再次检查登录态和探讨绑定，避免与注销、切换探讨或另一个回调冲突。
        """
        vault = haier_get_token_vault()
        if vault is None or vault.get_secret(open_id) is None:
            return False
        if not pending_request_id:
            return True
        return self._schedule_haier_side_effect(
            self._resume_pending_haier_query(operator_open_id=open_id, pending_request_id=pending_request_id),
            name="reuse_haier_login",
            msg_id=message_id,
        )

    async def _send_haier_auth_challenge(
        self,
        *,
        sender_open_id: str,
        chat_id: str,
        chat_type: str | None,
        source_message_id: str | None,
        pending_request_id: str | None,
        reason: str = "missing",
    ) -> None:
        """认证只发生在原会话。群内只投递本人临时卡，私聊仅回复用户主动发来的原消息。"""
        if not self._api_client or not sender_open_id or not chat_id or not source_message_id:
            return
        self._remember_haier_auth_target(sender_open_id, chat_id, chat_type, source_message_id)
        # 手动更新凭证和明文凭证安全提醒仍按用户的明确操作处理。
        automatic = reason in {"missing", "expired"}
        # 每个登录入口只绑定实际投递的那张卡。同一用户同时收到多张卡或主动 /auth 时也不会串卡。
        private_card_id: str | None = None

        def finish_private_card() -> None:
            """在通道主循环异步替换单聊按钮或删除定向临时卡，不等待飞书网络请求。"""
            nonlocal private_card_id
            if not self._running or not private_card_id:
                return
            # 登录回调和投递完成都可能触发收卡，同一张卡只处理一次。
            card_id, private_card_id = private_card_id, None
            update: Coroutine[Any, Any, Any]
            if chat_type == "p2p":
                receipt = json.dumps(build_haier_auth_success_card(), ensure_ascii=False)
                update = self._update_card(card_id, receipt, raw_card_content=True)
            else:
                update = self._delete_ephemeral_card(card_id)
            self._schedule_haier_side_effect(update, name="finish_haier_auth_card", msg_id=card_id)

        sso_url = None
        if chat_type != "topic":
            sso_url = await haier_get_sso_authorize_url(sender_open_id, pending_request_id, on_authenticated=finish_private_card)
        # 链接签发和飞书网络调用期间，发言人可能在另一个群或私聊登录。
        if automatic and self._reuse_haier_login(sender_open_id, pending_request_id, source_message_id):
            return
        if chat_type != "topic":
            card = build_haier_auth_card_v2(
                pending_request_id=pending_request_id,
                sso_authorize_url=sso_url,
                reason=reason,
                feishu_domain=self._feishu_domain,
            )
            if chat_type == "p2p":
                private_card_id = await self._reply_card(source_message_id, json.dumps(card, ensure_ascii=False), raw_card_content=True, reply_in_thread=False)
            else:
                # 飞书临时卡只支持普通群，按 chat_id 和 open_id 定向发送，不支持指定父消息。
                try:
                    private_card_id = await self._send_ephemeral_card(chat_id=chat_id, open_id=sender_open_id, card_dict=card)
                except Exception as exc:
                    logger.warning("[Feishu][HaierAuth] 群内临时卡不可用，改用原消息下的独享卡 (%s)", type(exc).__name__)
            delivered = chat_type == "p2p" or bool(private_card_id)
            if private_card_id == "ephemeral-sent":
                private_card_id = None
            if automatic and self._reuse_haier_login(sender_open_id, pending_request_id, source_message_id):
                finish_private_card()
                return
            if delivered:
                return

        # 初次公开回复不得包含用户标识、票据、登录链接或问题内容，个人内容只从独享卡回调返回。
        card_id = await self._reply_card(
            source_message_id,
            json.dumps(build_haier_exclusive_card(), ensure_ascii=False),
            raw_card_content=True,
            reply_in_thread=False,
        )
        if card_id:
            with self._thread_lock:
                if len(self._haier_exclusive_cards) >= 2048:
                    self._haier_exclusive_cards.popitem(last=False)
                self._haier_exclusive_cards[card_id] = (time.monotonic() + 600, chat_id, sender_open_id, pending_request_id)

    async def _finish_haier_exclusive_card(self, operator: str, update_token: str) -> None:
        """用飞书回调提供的更新令牌定向替换独享卡。失败时保留原视图，避免向整个群公开登录结果。"""
        if not self._api_client or not self._lark:
            return
        try:
            request = (
                self._lark.BaseRequest.builder()
                .http_method(self._lark.HttpMethod.POST)
                .uri("/open-apis/interactive/v1/card/update")
                .token_types({self._lark.AccessTokenType.TENANT})
                .body({"token": update_token, "card": build_haier_auth_success_card(exclusive_open_id=operator)})
                .build()
            )
            response = await self._call_feishu_api_with_rate_limit_retry(
                lambda: self._api_client.request(request),
                max_attempts=2,
                op_label="interactive.card.update",
            )
            if not response.success():
                logger.warning("[Feishu][HaierAuth] 独享卡更新失败 code=%s", response.code)
        except Exception as exc:
            logger.warning("[Feishu][HaierAuth] 独享卡更新失败 (%s)", type(exc).__name__)

    def _open_haier_exclusive_card(self, card_id: str | None, chat_id: str | None, operator: str, update_token: str | None = None):
        """在独享卡的同步回调内校验归属，只将新签发的个人链接展示给原提问人。"""
        with self._thread_lock:
            entry = self._haier_exclusive_cards.get(card_id or "")
        if not card_id or not entry or entry[0] <= time.monotonic() or chat_id != entry[1]:
            return self._card_action_toast("此操作已失效，请重新提问", toast_type="warning")
        if operator != entry[2]:
            return self._card_action_toast("仅提问者可继续处理", toast_type="warning")

        # 先校验卡片归属，再复用其他聊天里的登录。不能为已被 /new 撤销的旧问题再次索要登录。
        request_id = entry[3]
        if request_id:
            pending = haier_get_pending_query_store()
            if pending is None or pending.pending_chat_id(request_id, operator) != chat_id:
                return self._card_action_toast("此问题已处理或已失效，请重新提问", toast_type="warning")
            if self._reuse_haier_login(operator, request_id, card_id):
                with self._thread_lock:
                    self._haier_exclusive_cards.pop(card_id, None)
                return self._card_action_toast(
                    "登录仍然有效，正在继续处理原问题",
                    card_dict=build_haier_auth_success_card(exclusive_open_id=operator),
                )

        def finish_exclusive_card() -> None:
            """完成后收起原入口。只有飞书回传了更新令牌时才能定向更新个人视图。"""
            if not self._running or not card_id:
                return
            with self._thread_lock:
                self._haier_exclusive_cards.pop(card_id, None)
            if update_token:
                self._schedule_haier_side_effect(
                    self._finish_haier_exclusive_card(operator, update_token),
                    name="finish_haier_exclusive_card",
                    msg_id=card_id,
                )

        provider = haier_get_token_provider()
        url = provider.get_sso_authorize_url(operator, entry[3], on_authenticated=finish_exclusive_card) if provider else None
        if not url:
            return self._card_action_toast("海尔认证暂不可用，请联系管理员", toast_type="error")
        return self._card_action_toast("请点击海尔认证完成登录", card_dict=build_haier_exclusive_card(login_url=url, feishu_domain=self._feishu_domain))

    async def _require_haier_login(
        self, msg_id: str, inbound: InboundMessage, source_message_ids: list[str] | None = None
    ) -> bool:
        """在每次提问、追问或澄清入队前检查发言人的实时登录状态。失效则只挂起请求并触发登录。"""
        if not self._haier_crm_enabled or inbound.msg_type != InboundMessageType.CHAT:
            return True
        vault = haier_get_token_vault()
        if vault is not None and vault.get_secret(inbound.user_id) is not None:
            return True
        expired = vault is not None and vault.claim_expiration(inbound.user_id)
        await self._prompt_for_haier_query(msg_id, inbound, expired=expired, source_message_ids=source_message_ids)
        return False

    def _track_haier_query(self, msg_id: str, inbound: InboundMessage) -> None:
        """保留执行中的问题引用，终态时释放。限制容量和保留时间以应对终态消息丢失。"""
        if len(self._haier_active_queries) >= 1024:
            self._haier_active_queries.popitem(last=False)
        self._haier_active_queries[msg_id] = (time.monotonic() + 600, inbound)
        self._remember_haier_auth_target(
            inbound.user_id, inbound.chat_id, self._lookup_message_chat_type(msg_id, inbound.metadata), msg_id
        )

    async def _prompt_for_haier_query(
        self, msg_id: str, inbound: InboundMessage, *, expired: bool, source_message_ids: list[str] | None = None
    ) -> None:
        """仅在需要认证时暂存原问题及路由，登录完成后按同一用户和请求编号恢复。"""
        store = haier_get_pending_query_store()
        request_id = None
        if store is not None:
            request_id = store.put(
                inbound.user_id,
                {
                    "msg_id": msg_id,
                    "created_at": inbound.created_at,
                    "chat_id": inbound.chat_id,
                    "user_id": inbound.user_id,
                    "text": inbound.text,
                    "thread_ts": inbound.thread_ts,
                    "topic_id": inbound.topic_id,
                    "connection_id": inbound.connection_id,
                    "owner_user_id": inbound.owner_user_id,
                    "workspace_id": inbound.workspace_id,
                    "metadata": dict(inbound.metadata),
                    "source_message_ids": list(source_message_ids or [msg_id]),
                },
            )
        await self._send_haier_auth_challenge(
            sender_open_id=inbound.user_id,
            chat_id=inbound.chat_id,
            chat_type=self._lookup_message_chat_type(msg_id, inbound.metadata),
            source_message_id=msg_id,
            pending_request_id=request_id,
            reason="expired" if expired else "missing",
        )

    def _prompt_expired_haier_queries(self) -> None:
        """优先关联被拒绝的原问题，空闲到期时只发送登录卡。每次失效最多认领一次。"""
        vault = haier_get_token_vault()
        if vault is None:
            return
        notices = vault.pending_expirations()
        now = time.monotonic()
        for msg_id, (deadline, inbound) in reversed(list(self._haier_active_queries.items())):
            if deadline <= now:
                self._haier_active_queries.pop(msg_id, None)
                continue
            marker = notices.get(inbound.user_id)
            if marker is None or (marker.message_id and marker.message_id != msg_id):
                continue
            if vault.claim_expiration(inbound.user_id, marker):
                self._haier_active_queries.pop(msg_id, None)
                notices.pop(inbound.user_id, None)
                task = asyncio.create_task(self._prompt_for_haier_query(msg_id, inbound, expired=True))
                self._track_background_task(task, name="haier_auth_expired", msg_id=msg_id)

        # 登录可能在没有问题运行时到期，例如用户仅发送过 /auth。沿已知会话通知，绝不猜测目标。
        for open_id, marker in notices.items():
            target = self._haier_auth_targets.get(open_id)
            if not target or not vault.claim_expiration(open_id, marker):
                continue
            chat_id, chat_type, msg_id = target
            task = asyncio.create_task(
                self._send_haier_auth_challenge(
                    sender_open_id=open_id,
                    chat_id=chat_id,
                    chat_type=chat_type,
                    source_message_id=msg_id,
                    pending_request_id=None,
                    reason="expired",
                )
            )
            self._track_background_task(task, name="haier_login_expired", msg_id=msg_id)

    async def _watch_haier_expirations(self) -> None:
        """网关每秒检查一次登录态，主动响应自然到期和 MCP 拒绝，无需等待模型输出。"""
        while self._running:
            await asyncio.sleep(1)
            self._prompt_expired_haier_queries()

    def _track_background_task(self, task: asyncio.Task, *, name: str, msg_id: str) -> None:
        """Keep a strong reference to fire-and-forget tasks and surface errors."""
        self._background_tasks.add(task)
        task.add_done_callback(lambda done_task, task_name=name, mid=msg_id: self._finalize_background_task(done_task, task_name, mid))

    def _finalize_background_task(self, task: asyncio.Task, name: str, msg_id: str) -> None:
        self._background_tasks.discard(task)
        self._log_task_error(task, name, msg_id)

    async def _create_running_card(
        self,
        source_message_id: str,
        text: str,
        *,
        metadata: dict[str, Any] | None = None,
    ) -> str | None:
        """Create the running card and cache its message ID when available."""
        running_card_id = await self._reply_card(source_message_id, _clip_card_text(self._compose_card_text(text, metadata), _CARD_CONTINUES_MARKER))
        if running_card_id:
            self._running_card_ids[source_message_id] = running_card_id
            logger.info("[Feishu] running card created: source=%s card=%s", source_message_id, running_card_id)
        else:
            logger.warning("[Feishu] running card creation returned no message_id for source=%s, subsequent updates will fall back to new replies", source_message_id)
        return running_card_id

    def _ensure_running_card_started(
        self,
        source_message_id: str,
        text: str | None = None,
        *,
        metadata: dict[str, Any] | None = None,
    ) -> asyncio.Task | None:
        """为每条入站源消息启动一次进度占位卡片（海尔模式下默认渲染 t=00:00 结构化实时工作日志首帧）。"""
        if text is None:
            text = build_initial_rolling_work_log_text() if self._haier_crm_enabled else "thinking..."
        running_card_id = self._running_card_ids.get(source_message_id)
        if running_card_id:
            return None

        running_card_task = self._running_card_tasks.get(source_message_id)
        if running_card_task:
            return running_card_task

        running_card_task = asyncio.create_task(self._create_running_card(source_message_id, text, metadata=metadata))
        self._running_card_tasks[source_message_id] = running_card_task
        running_card_task.add_done_callback(lambda done_task, mid=source_message_id: self._finalize_running_card_task(mid, done_task))
        return running_card_task

    def _finalize_running_card_task(self, source_message_id: str, task: asyncio.Task) -> None:
        if self._running_card_tasks.get(source_message_id) is task:
            self._running_card_tasks.pop(source_message_id, None)
        self._log_task_error(task, "create_running_card", source_message_id)

    async def _ensure_running_card(
        self,
        source_message_id: str,
        text: str | None = None,
        *,
        metadata: dict[str, Any] | None = None,
    ) -> str | None:
        """确保话题内的进度占位卡片已创建并返回其消息 ID。"""
        running_card_id = self._running_card_ids.get(source_message_id)
        if running_card_id:
            return running_card_id

        running_card_task = self._ensure_running_card_started(
            source_message_id,
            text,
            metadata=metadata,
        )
        if running_card_task is None:
            return self._running_card_ids.get(source_message_id)
        return await running_card_task

    async def _send_running_reply(self, message_id: str, *, metadata: dict[str, Any] | None = None) -> None:
        """Reply to a message in-thread with a running card."""
        try:
            await self._ensure_running_card(message_id, metadata=metadata)
        except Exception:
            logger.exception("[Feishu] failed to send running reply for message %s", message_id)

    async def _bind_card_thread(self, msg: OutboundMessage) -> str | None:
        """Bind answers to their thread without changing the chat's /new route."""
        user_id = self._non_empty_str(msg.metadata.get("user_id"))
        if not (user_id and msg.thread_id and msg.thread_ts):
            return None
        # Provider message IDs cannot address this namespace, and the alias
        # is reused across a thread's cards without exposing callback tokens.
        topic_id = f"feishu-card:{msg.thread_id}"
        if self._haier_crm_enabled and not msg.connection_id and self.config.get("channel_store") is None:
            return topic_id
        try:
            await self._record_thread_alias(msg.chat_id, topic_id, msg.thread_id, user_id, msg.connection_id, msg.owner_user_id)
        except Exception:
            logger.exception("[Feishu] cannot bind clarification card to thread %s; using text fallback", msg.thread_id)
            return None
        return topic_id

    def _register_pending_card(self, msg: OutboundMessage, request: ClarificationCardRequest, card_message_id: str | None, *, topic_id: str) -> None:
        """Register a delivered button/form card so its callbacks can be validated later."""
        user_id = self._non_empty_str(msg.metadata.get("user_id"))
        if not (user_id and msg.thread_id and card_message_id):
            logger.warning("[Feishu] button card delivered without full binding context, clicks will fail closed: request_id=%s", request.request_id)
            return
        self._card_registry.register(
            callback_token=request.callback_token,
            request_id=request.request_id,
            source=request.source,
            thread_id=msg.thread_id,
            chat_id=msg.chat_id,
            originator_open_id=user_id,
            options=request.options,
            option_ids=request.option_ids,
            card_message_id=card_message_id,
            topic_id=topic_id,
            connection_id=msg.connection_id,
            owner_user_id=msg.owner_user_id,
            allow_custom_input=bool(getattr(request, "allow_custom_input", False)),
            question=request.question,
            chat_type=self._lookup_message_chat_type(msg.thread_ts, msg.metadata),
        )

    async def _remember_card_delivery(self, msg: OutboundMessage, request: ClarificationCardRequest | None, card_message_id: str | None, *, topic_id: str | None) -> None:
        """投递期间可能已切换探讨。迟到的旧澄清卡不能重新注册按钮和文字追问入口。"""
        if self._haier_crm_enabled and request and topic_id:
            probe = InboundMessage(self.name, msg.chat_id, msg.metadata.get("user_id", ""), "", topic_id=topic_id, connection_id=msg.connection_id)
            try:
                async with self._haier_session_locks.hold(msg.chat_id):
                    if not await self._haier_card_is_current(probe):
                        return
            except Exception as exc:
                # 卡片已送达，查询失败时不能因重试而重复发卡。
                logger.warning("[Feishu] 无法核实澄清卡所属探讨: chat_id=%s error=%s", msg.chat_id, type(exc).__name__)
                return
        # Admit callbacks immediately after the SDK returns. Auxiliary message
        # aliases may involve slow storage, but the thread alias is already bound.
        if request and topic_id:
            self._register_pending_card(msg, request, card_message_id, topic_id=topic_id)
        self._remember_pending_clarification(msg, card_message_id, topic_id=topic_id)
        await self._remember_thread_mapping(msg, msg.thread_ts, card_message_id)

    def _build_polished_final_cards(self, msg: OutboundMessage, composed_text: str) -> list[str]:
        """构建基于 Card Schema 2.0 可视化 AST 编译、组件级无损分片与底部快捷按钮的终版研判报告卡片列表。"""
        show_reauth = any(
            marker in composed_text
            for marker in ("401", "凭证已过期", "登录态已过期", "重新认证", "重新授权", "未认证")
        )
        chat_type = self._lookup_message_chat_type(msg.thread_ts, msg.metadata)
        topic_id = self._non_empty_str(msg.metadata.get("topic_id") if isinstance(msg.metadata, dict) else None)
        trace_summary: str | None = None
        if isinstance(msg.metadata, dict):
            raw_summary = msg.metadata.get(HAIER_WORK_LOG_SUMMARY_METADATA_KEY)
            if isinstance(raw_summary, dict):
                trace_summary = self._non_empty_str(raw_summary.get("summary_line"))
            elif isinstance(raw_summary, str):
                trace_summary = self._non_empty_str(raw_summary)
        sanitized_composed = _card_markdown(_LONE_SURROGATE.sub("\ufffd", composed_text))
        return split_haier_final_cards_v2(
            sanitized_composed,
            chat_id=msg.chat_id,
            chat_type=chat_type,
            topic_id=topic_id,
            show_reauth_button=show_reauth,
            execution_trace_summary=trace_summary,
            max_card_bytes=FEISHU_CARD_MAX_BYTES,
            max_cards=FEISHU_MAX_CARDS_PER_REPLY,
        )

    async def _send_card_message(self, msg: OutboundMessage, *, delivered: list[str | None] | None = None, monitor_cards: list[str] | None = None) -> None:
        """Send or update the Feishu card tied to the current request.

        A final answer over one card's budget continues in further cards replied
        to the same source message; a streamed update shows only what fits.
        *delivered* collects the IDs of the final answer's cards across retries.
        """
        delivered = [] if delivered is None else delivered
        source_message_id = msg.thread_ts
        reply_in_thread = self._should_reply_in_thread(source_message_id, msg.metadata)
        # 澄清请求在最终出站消息上渲染为交互式卡片（海尔模式下统一渲染支持「候选选项 + 自定义输入框」的 Card 2.0 澄清卡）
        card_request = (
            ClarificationCardRequest.from_metadata(msg.metadata, haier_mode=self._haier_crm_enabled)
            if (self._card_interaction_enabled and msg.is_final)
            else None
        )
        card_topic_id = await self._bind_card_thread(msg) if card_request else None
        if card_topic_id is None:
            card_request = None

        raw_msg_text = (msg.text or "").strip()
        is_haier_new_session_ack = bool(
            self._haier_crm_enabled
            and msg.is_final
            and not card_request
            and raw_msg_text == "New conversation started."
        )
        effective_text = msg.text
        if self._haier_crm_enabled and msg.is_final and not is_haier_new_session_ack:
            effective_text = localize_feishu_system_fallback_text(effective_text)

        use_haier_final_cards = bool(
            self._haier_crm_enabled and msg.is_final and not card_request and not is_haier_new_session_ack
        )
        raw_card_kw: dict[str, bool] = (
            {"raw_card_content": True}
            if (card_request or use_haier_final_cards or is_haier_new_session_ack)
            else {}
        )
        if source_message_id:
            if card_request:
                if self._haier_crm_enabled:
                    cards = [
                        build_haier_clarification_card_v2(
                            card_request,
                            chat_id=msg.chat_id,
                            chat_type=self._lookup_message_chat_type(source_message_id, msg.metadata),
                        )
                    ]
                else:
                    cards = [build_button_card(card_request)]
            elif is_haier_new_session_ack:
                cards = [
                    build_new_session_started_card(
                        chat_type=self._lookup_message_chat_type(source_message_id, msg.metadata),
                    )
                ]
            elif use_haier_final_cards:
                cards = self._build_polished_final_cards(msg, self._compose_card_text(effective_text, msg.metadata))
            elif msg.is_final:
                cards = _split_card_text(self._compose_card_text(effective_text, msg.metadata))
            else:
                cards = [_clip_card_text(self._compose_card_text(effective_text, msg.metadata), _CARD_CONTINUES_MARKER)]
            if monitor_cards is not None:
                # 重试只替换待投递的部分，保留上一轮已确认的各页，发送结束后统一脱敏。
                monitor_cards[len(delivered) :] = cards[len(delivered) :]
            if not delivered:
                await self._send_first_card(msg, cards[0], card_request=card_request, card_topic_id=card_topic_id, delivered=delivered, raw_card_kw=raw_card_kw)
            if msg.is_final:
                for card_text in cards[len(delivered) :]:
                    delivered.append(
                        await self._reply_card(
                            source_message_id,
                            card_text,
                            raw_card_content=(use_haier_final_cards or is_haier_new_session_ack),
                            reply_in_thread=reply_in_thread,
                        )
                    )
                if len(delivered) > 1:
                    # A reply to any of the cards continues this thread.
                    await self._remember_thread_mapping(msg, *delivered[1:])
                self._running_card_ids.pop(source_message_id, None)
                self._remembered_thread_aliases.pop(source_message_id, None)
                await self._add_reaction(source_message_id, "DONE")
            return

        if is_haier_new_session_ack:
            unthreaded_cards = [
                build_new_session_started_card(
                    chat_type=self._lookup_message_chat_type(None, msg.metadata),
                )
            ]
        elif use_haier_final_cards:
            unthreaded_cards = self._build_polished_final_cards(msg, effective_text)
        else:
            unthreaded_cards = _split_card_text(effective_text)
        for card_text in unthreaded_cards[len(delivered) :]:
            await self._create_card(
                msg.chat_id,
                card_text,
                raw_card_content=(use_haier_final_cards or is_haier_new_session_ack),
            )
            delivered.append(None)

    async def _send_first_card(
        self,
        msg: OutboundMessage,
        card_text: str,
        *,
        card_request: ClarificationCardRequest | None,
        card_topic_id: str | None,
        delivered: list[str | None],
        raw_card_kw: dict[str, bool],
    ) -> None:
        """Put *card_text* on the running card, or reply with it; record it in *delivered* when final."""
        source_message_id = msg.thread_ts
        running_card_id = self._running_card_ids.get(source_message_id)
        awaited_running_card_task = False

        if not running_card_id:
            running_card_task = self._running_card_tasks.get(source_message_id)
            if running_card_task:
                awaited_running_card_task = True
                running_card_id = await running_card_task

        if running_card_id:
            update_kw: dict[str, Any] = dict(raw_card_kw)
            if self._haier_crm_enabled and not msg.is_final:
                update_kw["allow_rate_limit_drop"] = True
            try:
                await self._update_card(running_card_id, card_text, **update_kw)
            except Exception:
                if not msg.is_final:
                    raise
                logger.exception(
                    "[Feishu] failed to patch running card %s, falling back to final reply",
                    running_card_id,
                )
                fallback_card_id = await self._reply_card(source_message_id, card_text, **raw_card_kw)
                delivered.append(fallback_card_id)
                await self._remember_card_delivery(msg, card_request, fallback_card_id, topic_id=card_topic_id)
            else:
                if msg.is_final:
                    delivered.append(running_card_id)
                await self._remember_card_delivery(msg, card_request, running_card_id, topic_id=card_topic_id)
                logger.info("[Feishu] running card updated: source=%s card=%s", source_message_id, running_card_id)
        elif msg.is_final:
            final_card_id = await self._reply_card(
                source_message_id,
                card_text,
                **raw_card_kw,
            )
            delivered.append(final_card_id)
            await self._remember_card_delivery(msg, card_request, final_card_id, topic_id=card_topic_id)
        elif awaited_running_card_task:
            logger.warning(
                "[Feishu] running card task finished without message_id for source=%s, skipping duplicate non-final creation",
                source_message_id,
            )
        else:
            created_card_id = await self._ensure_running_card(
                source_message_id,
                msg.text,
                metadata=msg.metadata,
            )
            await self._remember_thread_mapping(msg, source_message_id, created_card_id)

    # -- internal ----------------------------------------------------------

    async def _record_thread_alias(self, chat_id: str, topic_id: str, thread_id: str, user_id: str, connection_id: str | None, owner_id: str | None) -> None:
        if connection_id:
            if self._connection_repo is None or not owner_id:
                raise ValueError("Missing Feishu connection owner or repository")
            # A late reply can add an alias, but /new owns explicit topic rebinding.
            await self._connection_repo.claim_thread_id(connection_id=connection_id, owner_user_id=owner_id, provider=self.name, external_conversation_id=chat_id, external_topic_id=topic_id, thread_id=thread_id)
        else:
            store = self.config["channel_store"]
            await store.set_thread_id(fallback_store_channel(self.name, topic_id, self._connection_repo), chat_id, thread_id, topic_id=topic_id, user_id=user_id)

    async def _remember_thread_mapping(self, msg: OutboundMessage, *topic_ids: str | None) -> None:
        """Map the reply's message, card and topic ids to its DeerFlow thread.

        Every streamed chunk of a reply carries the same aliases, and each write
        is a full ``store.json`` rewrite or a database upsert, so a non-final
        chunk only records new aliases. The final outbound checks them all again
        so a missing alias can be restored.
        """
        if not msg.thread_id or (not msg.connection_id and self.config.get("channel_store") is None):
            return

        topic_id = self._non_empty_str(msg.metadata.get("topic_id"))
        if self._haier_crm_enabled and not (topic_id and topic_id.startswith("feishu-card:")):
            return
        metadata_topic_ids = [msg.metadata.get("message_id"), topic_id]
        if not (topic_id and topic_id.startswith("feishu-card:")):
            metadata_topic_ids.extend([msg.metadata.get("root_id"), msg.metadata.get("parent_id"), msg.metadata.get("thread_id")])
            if self._haier_crm_enabled:
                metadata_topic_ids.extend(
                    self._lookup_reply_thread_anchors(
                        msg.chat_id,
                        msg.thread_ts,
                        msg.metadata.get("message_id"),
                        msg.metadata.get("thread_id"),
                        msg.metadata.get("root_id"),
                        msg.metadata.get("parent_id"),
                        *topic_ids,
                    )
                )
        # A reply to an older card stays in that card's thread. Its inherited
        # root/parent must not overwrite the conversation switched by /new.
        user_id = ""
        raw_user_id = msg.metadata.get("user_id")
        if isinstance(raw_user_id, str):
            user_id = raw_user_id

        source_message_id = self._non_empty_str(msg.thread_ts)
        remembered = self._remembered_thread_aliases.setdefault(source_message_id, set()) if source_message_id and not msg.is_final else set()

        seen: set[str] = set()
        for topic_id in [*topic_ids, *metadata_topic_ids]:
            topic_id = self._non_empty_str(topic_id)
            if not topic_id or topic_id in seen:
                continue
            seen.add(topic_id)
            alias = (msg.chat_id, msg.thread_id, topic_id, user_id, msg.connection_id)
            if alias in remembered:
                continue
            try:
                await self._record_thread_alias(msg.chat_id, topic_id, msg.thread_id, user_id, msg.connection_id, msg.owner_user_id)
            except Exception:
                # Not remembered, so the next chunk retries it.
                logger.exception("[Feishu] failed to remember thread mapping for topic_id=%s", topic_id)
            else:
                remembered.add(alias)

    def _run_store_call(self, make_coroutine: Callable[[], Coroutine[Any, Any, _T]], *, name: str, msg_id: Any) -> _T:
        """Run an async ``channel_store`` call from the synchronous lark callback.

        The store is async (it may be the shared database table). ``_on_message``
        runs on lark-oapi's thread, so the call is submitted to the Gateway loop
        (``_main_loop``) through the tracked threadsafe-future helper (``stop()``
        drains or cancels it) and awaited here for at most
        ``FEISHU_STORE_BRIDGE_TIMEOUT_SECONDS``.

        That callback does run inside an event loop: ``_run_ws`` gives the SDK
        thread its own loop and lark-oapi 1.5.5 calls ``_on_message``
        synchronously from its async frame handler, so ``get_running_loop()``
        succeeds here on every real message. Blocking that loop briefly is fine —
        it is the SDK's private loop in its own thread, the one that used to block
        on the JSON file rewrite the store did inline — because the coroutine runs
        on the Gateway loop, not on it. The only wait that must be refused is one
        issued from the Gateway loop itself (``get_running_loop() is _main_loop``):
        it would block the loop that has to execute the submitted coroutine.

        Every way of *not* getting an answer — no running Gateway loop, called on
        the Gateway loop, channel stopping, bridge wait exhausted, cancelled by
        stop, or the coroutine's own ``StoreLookupUnresolved`` — raises
        ``StoreLookupUnresolved`` so the caller can defer the message; a timed-out
        wait is never reported as "no mapping". Other exceptions the coroutine
        raised propagate unchanged.
        """
        loop = self._resolve_main_loop()
        if loop is None or not loop.is_running():
            logger.warning("[Feishu] main loop not running, cannot %s", name)
            raise StoreLookupUnresolved("main loop not running")
        try:
            current = asyncio.get_running_loop()
        except RuntimeError:
            current = None
        if current is loop:
            logger.warning("[Feishu] %s requested on the Gateway loop itself; a blocking wait here would deadlock it, skipping the channel store call", name)
            raise StoreLookupUnresolved("called on the Gateway loop")
        future = self._submit_threadsafe_coroutine_future(make_coroutine(), loop, name=name, msg_id=msg_id)
        if future is None:
            logger.info("[Feishu] channel stopping, skipped %s", name)
            raise StoreLookupUnresolved("channel stopping")
        try:
            return future.result(timeout=FEISHU_STORE_BRIDGE_TIMEOUT_SECONDS)
        except TimeoutError:
            # Not cancelled: the coroutine carries its own deadline and the
            # deferred path awaits its outcome before retrying.
            logger.warning("[Feishu] %s did not answer within %.0fs; deferring message %s", name, FEISHU_STORE_BRIDGE_TIMEOUT_SECONDS, msg_id)
            raise StoreLookupUnresolved("bridge wait exhausted", future=future) from None
        except FutureCancelledError:
            logger.info("[Feishu] %s cancelled by channel stop", name)
            raise StoreLookupUnresolved("cancelled by channel stop") from None

    def _card_action_toast(
        self,
        content: str,
        *,
        toast_type: str = "info",
        card_dict: dict[str, Any] | None = None,
    ):
        """构建 3 秒内同步返回的卡片交互 Toast 提示（及可选的原地卡片脱敏替换响应）。"""
        self._ensure_sdk_models()
        toast_cls = self._CallBackToast
        resp_cls = self._P2CardActionTriggerResponse
        if toast_cls is None or resp_cls is None:
            from types import SimpleNamespace

            toast = SimpleNamespace(type=toast_type, content=content)
            resp = SimpleNamespace(toast=toast)
        else:
            toast = toast_cls()
            toast.type = toast_type
            toast.content = content
            resp = resp_cls()
            resp.toast = toast

        if isinstance(card_dict, dict):
            card_cls = self._CallBackCard
            if card_cls is not None:
                cb_card = card_cls()
                cb_card.type = "raw"
                cb_card.data = card_dict
            else:
                from types import SimpleNamespace

                cb_card = SimpleNamespace(type="raw", data=card_dict)
            resp.card = cb_card
        return resp

    @staticmethod
    def _extract_operator_open_id(data: Any) -> str | None:
        operator = getattr(getattr(data, "event", None), "operator", None)
        if operator is None:
            return None
        direct = getattr(operator, "open_id", None)
        if isinstance(direct, str) and direct.strip():
            return direct.strip()
        op_id_obj = getattr(operator, "operator_id", None)
        nested = getattr(op_id_obj, "open_id", None) if op_id_obj is not None else None
        if isinstance(nested, str) and nested.strip():
            return nested.strip()
        return None

    async def _resume_pending_haier_query(
        self,
        *,
        operator_open_id: str,
        pending_request_id: str,
    ) -> bool:
        """从 `PendingQueryStore` 取出指定用户的挂起查询并自动续跑；若成功续跑则返回 `True`。"""
        pending_store = haier_get_pending_query_store()
        if pending_store is None:
            return False
        chat_id = pending_store.pending_chat_id(pending_request_id, operator_open_id)
        if not chat_id:
            return False
        # 切换与回调共用同一把锁，避免先取走旧问题，再将它提交给新线程。
        async with self._haier_session_locks.hold(chat_id):
            pending = pending_store.pop(pending_request_id, operator_open_id)
            if not isinstance(pending, dict):
                return False

            msg_id = self._non_empty_str(pending.get("msg_id")) or "resumed-query"
            query_text = pending.get("text")
            if not (isinstance(query_text, str) and query_text.strip()):
                return False

            resumed_metadata = dict(pending.get("metadata") or {})
            if self._haier_crm_enabled:
                resumed_metadata.setdefault(HAIER_ROLLING_WORK_LOG_METADATA_KEY, True)
            resumed_inbound = self._make_inbound(
                chat_id=chat_id,
                user_id=operator_open_id,
                text=query_text,
                msg_type=InboundMessageType.CHAT,
                thread_ts=self._non_empty_str(pending.get("thread_ts")) or msg_id,
                files=[],
                metadata=resumed_metadata,
            )
            resumed_inbound.topic_id = self._non_empty_str(pending.get("topic_id"))
            resumed_inbound.connection_id = self._non_empty_str(pending.get("connection_id"))
            resumed_inbound.owner_user_id = self._non_empty_str(pending.get("owner_user_id"))
            resumed_inbound.workspace_id = self._non_empty_str(pending.get("workspace_id"))
            if isinstance(pending.get("created_at"), (float, int)):
                resumed_inbound.created_at = pending["created_at"]

            logger.info(
                "[Feishu][HaierAuth] 认证完成，自动续跑挂起的商机研判请求: chat_id=%s open_id=%s topic_id=%s",
                chat_id,
                operator_open_id,
                resumed_inbound.topic_id,
            )
            return await self._admit_inbound(
                msg_id,
                resumed_inbound,
                source_message_ids=pending.get("source_message_ids"),
            )

    async def _on_external_haier_auth_completed(self, open_id: str, pending_request_id: str) -> bool:
        """供 `/api/haier-auth/callback` 网页或企业单点登录回调触发的挂起商机查询自动续跑钩子。"""
        if not (isinstance(open_id, str) and open_id.strip()):
            return False
        normalized_open_id = open_id.strip()
        normalized_req_id = pending_request_id.strip() if isinstance(pending_request_id, str) else ""

        loop = self._resolve_main_loop()
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        if loop is not None and loop.is_running() and running_loop is not loop:
            fut = self._submit_threadsafe_coroutine_future(
                self._resume_pending_haier_query(
                    operator_open_id=normalized_open_id,
                    pending_request_id=normalized_req_id,
                ),
                loop,
                name="external_haier_auth_resume",
                msg_id=normalized_req_id or normalized_open_id,
            )
            if fut is None:
                return False
            return bool(await asyncio.wrap_future(fut))

        return await self._resume_pending_haier_query(
            operator_open_id=normalized_open_id,
            pending_request_id=normalized_req_id,
        )

    def _retire_haier_conversation(self, probe: InboundMessage, old_thread_id: str | None) -> None:
        """切换成功后撤销旧问题的续跑权和澄清入口，保留其他连接、个人登录态及历史记录。"""
        if old_thread_id:
            self.on_thread_replaced(old_thread_id)
        pending = haier_get_pending_query_store()
        if pending is not None:
            pending.discard_conversation(probe.chat_id, probe.connection_id)
        for msg_id, (_, inbound) in list(self._haier_active_queries.items()):
            if (inbound.chat_id, inbound.connection_id) == (probe.chat_id, probe.connection_id):
                self._haier_active_queries.pop(msg_id)
        with self._thread_lock:
            for key in list(self._pending_clarifications):
                if key[0] != probe.chat_id:
                    continue
                remaining = [item for item in self._pending_clarifications[key] if item.get("connection_id") != probe.connection_id]
                if remaining:
                    self._pending_clarifications[key] = remaining
                else:
                    del self._pending_clarifications[key]
            for key in list(self._reply_thread_anchors):
                if key[0] == probe.chat_id:
                    del self._reply_thread_anchors[key]

    async def _replace_haier_conversation(self, probe: InboundMessage) -> None:
        """优先通过网关换绑全新线程。独立通道只能解除未绑定身份的路由，必须回读确认。"""
        await self._attach_connection_identity(probe)
        start_conversation = self.config.get("start_new_conversation")
        if start_conversation is not None:
            old_thread_id = await start_conversation(probe)
        else:
            store = self.config.get("channel_store")
            if store is None or probe.connection_id:
                raise RuntimeError("会话管理器不可用")
            old_thread_id = await lookup_thread_id(probe, repo=self._connection_repo, store=store)
            await store.remove(self.name, probe.chat_id)
            if await lookup_thread_id(probe, repo=self._connection_repo, store=store) is not None:
                raise RuntimeError("原会话绑定仍然存在")
        self._retire_haier_conversation(probe, old_thread_id)

    async def _reset_haier_chat_session(
        self,
        *,
        chat_id: str,
        operator_open_id: str,
        chat_type: str | None,
        source_message_id: str | None = None,
        from_card_button: bool = False,
        requested_at: float | None = None,
    ) -> None:
        """隔离重置当前群组或私聊的活跃会话绑定并开启新的探讨（同时支撑回复底部「开启新的探讨」按钮与 `/new` 指令）。"""
        normalized_chat_type = (
            chat_type.strip().lower()
            if isinstance(chat_type, str) and chat_type.strip()
            else (self._lookup_message_chat_type(source_message_id) or "group")
        )
        probe = InboundMessage(
            channel_name=self.name,
            chat_id=chat_id,
            user_id=operator_open_id,
            text="/new",
            msg_type=InboundMessageType.COMMAND,
            topic_id=None,
            metadata={"chat_type": normalized_chat_type},
            created_at=requested_at if requested_at is not None else time.time(),
        )
        try:
            async with self._haier_session_locks.hold(chat_id):
                await self._replace_haier_conversation(probe)
        except Exception as exc:
            logger.warning("[Feishu] 无法确认探讨切换: chat_id=%s error=%s", chat_id, type(exc).__name__)
            confirm_card = self._encode_runtime_card_content("无法确认切换结果。请稍后发送 `/new` 重试，收到确认卡后再提问。", is_streaming=False)
        else:
            confirm_card = build_new_session_started_card(chat_type=normalized_chat_type)
        if from_card_button or not source_message_id:
            await self._create_card(chat_id, confirm_card, raw_card_content=True)
        else:
            await self._reply_card(
                source_message_id,
                confirm_card,
                raw_card_content=True,
                reply_in_thread=False,
            )

    async def _trigger_new_session_from_card(
        self,
        *,
        chat_id: str,
        operator_open_id: str,
        card_message_id: str | None,
        chat_type: str | None,
        topic_id: str | None,
    ) -> None:
        """处理卡片底部 `开启新的探讨` 按钮点击，重置当前群组/私聊会话并发送确认卡片。"""
        del topic_id
        await self._reset_haier_chat_session(
            chat_id=chat_id,
            operator_open_id=operator_open_id,
            chat_type=chat_type,
            source_message_id=card_message_id,
            from_card_button=True,
        )

    def _handle_haier_card_action(
        self,
        *,
        action_name: str,
        value: dict[str, Any],
        operator_open_id: str | None,
        open_message_id: str | None,
        open_chat_id: str | None,
        update_token: str | None = None,
    ):
        """处理海尔政企 CRM Card Schema 2.0 独享卡片认证、新会话、注销按钮回调。"""
        if not (isinstance(operator_open_id, str) and operator_open_id.strip()):
            return self._card_action_toast("无法识别当前操作人身份", toast_type="error")

        if action_name == "continue_haier_query":
            return self._open_haier_exclusive_card(open_message_id, open_chat_id, operator_open_id, update_token)

        if action_name == "logout_haier_token":
            vault = haier_get_token_vault()
            revoked = bool(vault.revoke(operator_open_id)) if vault is not None else False
            msg = "🔒 您的海尔 CRM 内存凭证已立即销毁" if revoked else "当前无活跃的海尔 CRM 内存凭证"
            return self._card_action_toast(msg, toast_type="info")

        if action_name in {"new_opportunity_session", "start_new_discussion"}:
            target_chat_id = open_chat_id or self._non_empty_str(value.get("chat_id")) or ""
            if not target_chat_id and open_message_id:
                with self._thread_lock:
                    target_chat_id = self._message_chat_ids.get(open_message_id, "")
            if not target_chat_id:
                return self._card_action_toast("无法识别当前群组会话", toast_type="warning")
            chat_type_hint = (
                self._non_empty_str(value.get("chat_type"))
                or self._lookup_message_chat_type(open_message_id)
                or "group"
            )
            scheduled = self._schedule_haier_side_effect(
                self._reset_haier_chat_session(
                    chat_id=target_chat_id,
                    operator_open_id=operator_open_id,
                    chat_type=chat_type_hint,
                    source_message_id=open_message_id,
                    from_card_button=True,
                    requested_at=time.time(),
                ),
                name="new_opportunity_session",
                msg_id=open_message_id or target_chat_id,
            )
            if not scheduled:
                return self._card_action_toast("未能开启新探讨，请稍后发送 /new 重试", toast_type="error")
            return self._card_action_toast("正在开启新的探讨，请等确认卡送达后再提问", toast_type="info")

        if action_name == "open_haier_auth":
            # 旧版群卡无法验证独享属性，禁止直接更新个人链接，只允许群内定向卡。
            if not open_chat_id or not open_message_id:
                return self._card_action_toast("请在当前会话发送 /auth", toast_type="warning")
            self._schedule_haier_side_effect(
                self._send_haier_auth_challenge(
                    sender_open_id=operator_open_id,
                    chat_id=open_chat_id,
                    chat_type="group",
                    source_message_id=open_message_id,
                    pending_request_id=None,
                    reason="manual_refresh",
                ),
                name="open_haier_auth",
                msg_id=open_message_id,
            )
            return self._card_action_toast("请在当前会话完成海尔认证", toast_type="info")

        return None

    def _on_card_action(self, data):
        """Sync card-click callback on the lark SDK loop: validate, ack, dispatch.

        Only validation and the toast ack happen on this thread; the state
        change (terminal card update + hidden synthetic inbound) is dispatched
        to the Gateway loop. Registry consumption is one-time, so a validated
        click can never be replayed, and a non-originator click leaves the
        entry intact for the real originator.
        """
        if self._haier_crm_enabled:
            event_id = getattr(getattr(data, "header", None), "event_id", None)
            if self._event_deduplicator.is_duplicate_or_record(event_id):
                return self._card_action_toast("操作已处理", toast_type="info")

        try:
            event_obj = getattr(data, "event", None)
            action_obj = getattr(event_obj, "action", None)
            value = parse_callback_mapping(getattr(action_obj, "value", None))
            form_value = parse_callback_mapping(getattr(action_obj, "form_value", None))
            operator_open_id = self._extract_operator_open_id(data)
            context_obj = getattr(event_obj, "context", None)
            open_message_id = self._non_empty_str(
                getattr(context_obj, "open_message_id", None)
                or getattr(event_obj, "open_message_id", None)
                or value.get("card_message_id")
            )
            open_chat_id = self._non_empty_str(
                getattr(context_obj, "open_chat_id", None)
                or getattr(event_obj, "open_chat_id", None)
                or value.get("chat_id")
            )
        except AttributeError:
            return self._card_action_toast("无法处理的卡片操作", toast_type="warning")

        if self._haier_crm_enabled:
            action_name = self._non_empty_str(value.get("action"))
            if action_name == "submit_haier_token" or (not action_name and getattr(action_obj, "name", None) == "submit_auth_btn"):
                return self._card_action_toast("旧认证卡已停用，请发送 /auth 进行海尔认证", toast_type="warning")
            if not action_name and getattr(action_obj, "name", None) == "logout_haier_btn":
                action_name = "logout_haier_token"
            elif not action_name and getattr(action_obj, "name", None) == "start_new_discussion_btn":
                action_name = "new_opportunity_session"
            elif not action_name and getattr(action_obj, "name", None) == "submit_clarification_btn":
                action_name = "submit_haier_clarification_custom"
            if not action_name and any(k in form_value for k in CLARIFICATION_CUSTOM_INPUT_FIELD_NAMES):
                action_name = "submit_haier_clarification_custom"
            if action_name in {
                "continue_haier_query",
                "logout_haier_token",
                "new_opportunity_session",
                "start_new_discussion",
                "open_haier_auth",
            }:
                haier_resp = self._handle_haier_card_action(
                    action_name=action_name,
                    value=value,
                    operator_open_id=operator_open_id,
                    open_message_id=open_message_id,
                    open_chat_id=open_chat_id,
                    update_token=self._non_empty_str(getattr(event_obj, "token", None)),
                )
                if haier_resp is not None:
                    return haier_resp
            if action_name == "submit_haier_clarification_custom":
                return self._handle_haier_custom_clarification_submit(
                    value=value,
                    form_value=form_value,
                    operator_open_id=operator_open_id,
                )

        callback_token = value.get("callback_token")
        option_id = value.get("option_id")
        option_value = value.get("option_value")
        if not all(isinstance(item, str) and item for item in (callback_token, option_id, option_value, operator_open_id)):
            return self._card_action_toast("无法处理的卡片操作", toast_type="warning")

        entry, reason = self._card_registry.consume_if_originator(callback_token, operator_open_id, option_id=option_id, option_value=option_value)
        if reason == "not_originator":
            return self._card_action_toast("仅提问发起人可操作", toast_type="warning")
        if entry is None:
            return self._card_action_toast("此卡片已失效或已处理", toast_type="warning")

        scheduled = False
        loop = self._resolve_main_loop()
        if loop is not None:
            scheduled = bool(
                self._submit_threadsafe_coroutine(
                    self._resolve_card_click(entry, option_id=option_id, option_value=option_value, operator_open_id=operator_open_id),
                    loop,
                    name="resolve_card_click",
                    msg_id=entry.get("card_message_id") or entry["request_id"],
                )
            )
        if not scheduled:
            # Never ack success for a click we could not dispatch: the entry is
            # already consumed, so an honest warning beats a fake "已选择".
            logger.warning("[Feishu] card click could not be dispatched (no running loop or loop closing): request_id=%s", entry["request_id"])
            return self._card_action_toast("处理失败，请改用文字回复", toast_type="warning")
        return self._card_action_toast(f"已选择：{option_value}", toast_type="success")

    def _handle_haier_custom_clarification_submit(
        self,
        *,
        value: dict[str, Any],
        form_value: dict[str, Any],
        operator_open_id: str | None,
    ):
        """校验并处理海尔 Card Schema 2.0 主动澄清卡片中的自定义文本表单提交。"""
        if not (isinstance(operator_open_id, str) and operator_open_id.strip()):
            return self._card_action_toast("无法识别当前操作人身份", toast_type="error")
        callback_token = self._non_empty_str(value.get("callback_token"))
        if not callback_token:
            return self._card_action_toast("无法处理的卡片操作", toast_type="warning")

        custom_text = extract_submitted_clarification_from_form(form_value, value)
        if custom_text and haier_contains_plaintext_token(custom_text):
            return self._card_action_toast(
                "🛡️ 检测到疑似明文凭证，严禁在澄清框粘贴 Token！请发送 /auth 使用专属认证卡",
                toast_type="warning",
            )

        entry, reason = self._card_registry.consume_custom_if_originator(
            callback_token,
            operator_open_id,
            custom_value=custom_text,
        )
        if reason == "not_originator":
            return self._card_action_toast("仅提问发起人可操作", toast_type="warning")
        if reason == "empty_input":
            return self._card_action_toast("请先输入客户名称、商机ID或补充说明，或直接点击上方候选项", toast_type="warning")
        if entry is None:
            return self._card_action_toast("此卡片已失效或已处理", toast_type="warning")

        scheduled = False
        loop = self._resolve_main_loop()
        if loop is not None:
            scheduled = bool(
                self._submit_threadsafe_coroutine(
                    self._resolve_card_custom_input(
                        entry,
                        custom_value=custom_text,
                        operator_open_id=operator_open_id,
                    ),
                    loop,
                    name="resolve_card_custom_input",
                    msg_id=entry.get("card_message_id") or entry["request_id"],
                )
            )
        if not scheduled:
            logger.warning(
                "[Feishu] custom clarification could not be dispatched (no running loop): request_id=%s",
                entry["request_id"],
            )
            return self._card_action_toast("处理失败，请改用文字回复", toast_type="warning")
        preview = custom_text if len(custom_text) <= 32 else custom_text[:31] + "…"
        return self._card_action_toast(f"已提交：{preview}", toast_type="success")

    async def _resolve_card_click(self, entry: PendingCardEntry, *, option_id: str, option_value: str, operator_open_id: str) -> None:
        """Apply a validated click: inject the hidden human-input response first
        (carrying the routing identity the ChannelManager keys on), then flip the
        card to its terminal state only after the answer is admitted to the bus —
        a dropped inbound must never leave a card claiming a choice was recorded."""
        response = {
            "version": 1,
            "kind": "human_input_response",
            "source": entry["source"],
            "request_id": entry["request_id"],
            "response_kind": "option",
            "option_id": option_id,
            "value": option_value,
        }
        await self._dispatch_resolved_clarification_card(
            entry,
            answer_value=option_value,
            response=response,
            operator_open_id=operator_open_id,
            via_mode="option",
        )

    async def _resolve_card_custom_input(
        self,
        entry: PendingCardEntry,
        *,
        custom_value: str,
        operator_open_id: str,
    ) -> None:
        """分发卡片自定义澄清表单提交结果（`response_kind='text'`），恢复原会话研判。"""
        response = {
            "version": 1,
            "kind": "human_input_response",
            "source": entry["source"],
            "request_id": entry["request_id"],
            "response_kind": "text",
            "value": custom_value,
        }
        await self._dispatch_resolved_clarification_card(
            entry,
            answer_value=custom_value,
            response=response,
            operator_open_id=operator_open_id,
            via_mode="custom",
        )

    async def _dispatch_resolved_clarification_card(
        self,
        entry: PendingCardEntry,
        *,
        answer_value: str,
        response: dict[str, Any],
        operator_open_id: str,
        via_mode: str,
    ) -> None:
        card_message_id = entry.get("card_message_id")
        inbound_meta: dict[str, Any] = {
            "message_id": card_message_id,
            "user_id": operator_open_id,
            "topic_id": entry.get("topic_id"),
            "hide_from_ui": True,
            HUMAN_INPUT_RESPONSE_METADATA_KEY: response,
        }
        if self._haier_crm_enabled:
            inbound_meta[HAIER_ROLLING_WORK_LOG_METADATA_KEY] = True
            if entry.get("chat_type"):
                inbound_meta["chat_type"] = entry.get("chat_type")

        inbound = self._make_inbound(
            chat_id=entry["chat_id"],
            user_id=operator_open_id,
            text=answer_value,
            thread_ts=card_message_id,
            metadata=inbound_meta,
        )
        inbound.topic_id = entry.get("topic_id")
        inbound.connection_id = entry.get("connection_id")
        inbound.owner_user_id = entry.get("owner_user_id")
        # Bound-identity admission re-reads the connection with the message's
        # workspace_id, and Feishu connections are bound with workspace_id =
        # chat_id (see _bind_connection_from_connect_code). Without this the
        # re-read misses and every click is rejected as unbound.
        inbound.workspace_id = entry.get("chat_id")

        async with self._haier_session_locks.hold(inbound.chat_id) if self._haier_crm_enabled else nullcontext():
            if self._haier_crm_enabled:
                # 登录中断时保留原澄清响应和卡片编号，恢复时才收起澄清卡。
                if not card_message_id or not await self._haier_card_is_current(inbound):
                    return
                inbound.metadata[_PENDING_CARD_METADATA_KEY] = card_message_id
                if not await self._require_haier_login(card_message_id, inbound):
                    self._forget_pending_card_clarification(entry)
                    return
                inbound.metadata.pop(_PENDING_CARD_METADATA_KEY, None)

            published = await self._publish_inbound_or_drop(inbound)
            if not published:
                logger.error("[Feishu] card answer dropped by intake queue; card left clickable but the entry is consumed (request_id=%s)", entry["request_id"])
                return

            if self._haier_crm_enabled and card_message_id:
                self._track_haier_query(card_message_id, inbound)
                # 原子预启动后续研判的实时核验进度卡片（回复在澄清卡下方），避免与原澄清卡状态更新互相覆盖
                self._ensure_running_card_started(card_message_id, metadata=inbound_meta)

        self._forget_pending_card_clarification(entry)
        if card_message_id:
            try:
                if self._haier_crm_enabled:
                    resolved_card = build_haier_clarification_resolved_card_v2(
                        answer_text=answer_value,
                        question=str(entry.get("question") or ""),
                        via_mode=via_mode,
                    )
                    await self._update_card(card_message_id, resolved_card, raw_card_content=True)
                else:
                    await self._update_card(card_message_id, f"✅ 已选择：{answer_value}")
            except Exception:
                logger.exception("[Feishu] failed to mark card resolved: %s", card_message_id)

    async def _safe_retire_clarification_card_ui(self, card_message_id: str, resolved_card_json: str) -> None:
        """当用户直接通过会话文字回复完成澄清时，后台静默收起旧澄清卡按钮与输入框。"""
        try:
            await self._update_card(card_message_id, resolved_card_json, raw_card_content=True)
        except Exception:
            logger.debug("[Feishu] failed to retire answered clarification card %s", card_message_id, exc_info=True)

    def _forget_pending_card_clarification(self, entry: PendingCardEntry) -> None:
        """Retire only this accepted card's plain-text continuation hint."""
        key = self._pending_key(entry["chat_id"], entry["originator_open_id"])
        with self._thread_lock:
            pending_items = self._pending_clarifications.get(key, [])
            remaining = [pending for pending in pending_items if not (pending["card_message_id"] == entry.get("card_message_id") and pending["thread_id"] == entry["thread_id"])]
            if remaining:
                self._pending_clarifications[key] = remaining
            else:
                self._pending_clarifications.pop(key, None)

    def _remember_pending_clarification(self, msg: OutboundMessage, card_message_id: str | None, *, topic_id: str | None = None) -> None:
        if not msg.is_final or msg.metadata.get(PENDING_CLARIFICATION_METADATA_KEY) is not True:
            return

        user_id = self._non_empty_str(msg.metadata.get("user_id"))
        topic_id = topic_id or self._non_empty_str(msg.metadata.get("topic_id"))
        source_message_id = self._non_empty_str(msg.thread_ts) or self._non_empty_str(msg.metadata.get("message_id"))
        if not (user_id and topic_id and msg.thread_id and source_message_id and card_message_id):
            return

        key = self._pending_key(msg.chat_id, user_id)
        pending = {
            "thread_id": msg.thread_id,
            "topic_id": topic_id,
            "source_message_id": source_message_id,
            "card_message_id": card_message_id,
            "connection_id": msg.connection_id,
            "owner_user_id": msg.owner_user_id if msg.connection_id else None,
            "created_at": time.time(),
        }
        with self._thread_lock:
            # Plain-message clarification continuity is a short-lived in-memory
            # hint; explicit Feishu replies are still covered by persisted
            # message-id mappings.
            self._pending_clarifications.setdefault(key, []).append(pending)
        logger.info(
            "[Feishu] pending clarification remembered: chat_id=%s user_id=%s topic_id=%s thread_id=%s",
            msg.chat_id,
            user_id,
            topic_id,
            msg.thread_id,
        )

    def _consume_pending_clarification(self, chat_id: str, user_id: str, *, reply_to_ids: list[str] | None = None, connection_id: str | None = None, owner_user_id: str | None = None) -> dict[str, Any] | None:
        key = self._pending_key(chat_id, user_id)
        with self._thread_lock:
            pending_items = self._pending_clarifications.get(key)
            if not pending_items:
                return None

            now = time.time()
            pending_items = [pending for pending in pending_items if isinstance(pending.get("created_at"), (int, float)) and now - pending["created_at"] <= PENDING_CLARIFICATION_TTL_SECONDS]
            candidates = [(i, p) for i, p in enumerate(pending_items) if (p.get("connection_id"), p.get("owner_user_id")) == (connection_id, owner_user_id if connection_id else None)]
            # Explicit replies target a card/source, while accepted ordinary
            # replies use their current thread alias. Shared roots cannot select
            # a card belonging to a conversation replaced by /new.
            if reply_to_ids is None:
                matched = candidates[0][0] if candidates else None
            else:
                matched = next(
                    (index for field in ("card_message_id", "source_message_id", "topic_id") for candidate in reply_to_ids for index, pending in candidates if pending.get(field) == candidate),
                    None,
                )
            pending = pending_items.pop(matched) if matched is not None else None
            if pending_items:
                self._pending_clarifications[key] = pending_items
            else:
                self._pending_clarifications.pop(key, None)
            return pending

    def _route_without_store(self, parsed: _ParsedMessage) -> _Routing:
        """无持久化存储时的内存路由解析（海尔模式下按群组/私聊共享当前活跃会话，`topic_id=None`）。"""
        topic_id: str | None = self._default_topic_id(parsed)
        if parsed.msg_type != InboundMessageType.CHAT:
            return _Routing(topic_id, False, False)
        if self._haier_crm_enabled:
            if self._card_interaction_enabled and parsed.parent_id:
                pending = self._consume_pending_clarification(
                    parsed.chat_id,
                    parsed.sender_id,
                    reply_to_ids=[parsed.parent_id],
                )
                pending_topic_id = self._non_empty_str(pending.get("topic_id")) if pending else None
                if pending_topic_id:
                    return _Routing(pending_topic_id, False, True, self._non_empty_str(pending.get("card_message_id")))
            return _Routing(None, False, False)
        if self._card_interaction_enabled and parsed.chat_type == "p2p" and not (parsed.root_id or parsed.parent_id or parsed.feishu_thread_id):
            return _Routing(None, False, False)
        reply_to_ids = [parsed.parent_id] if self._card_interaction_enabled and parsed.parent_id else None
        pending = self._consume_pending_clarification(parsed.chat_id, parsed.sender_id, reply_to_ids=reply_to_ids)
        pending_topic_id = self._non_empty_str(pending.get("topic_id")) if pending else None
        if not pending_topic_id:
            return _Routing(topic_id, False, False)
        return _Routing(pending_topic_id, False, True, self._non_empty_str(pending.get("card_message_id")))

    async def _resolve_routing(self, attempt: _RoutingAttempt) -> _Routing:
        """在主事件循环中查询会话存储（海尔模式下同一群组内所有 `@` 询问统一共享该群组活跃会话记忆，`topic_id=None`）。"""
        store = self.config.get("channel_store")
        parsed = attempt.parsed
        route = InboundMessage(channel_name=self.name, chat_id=parsed.chat_id, user_id=parsed.sender_id, text="")
        if self._connection_repo is not None:
            await self._attach_connection_identity(route)
        default = _Routing(
            topic_id=self._default_topic_id(parsed),
            from_stored_mapping=False,
            from_pending=False,
            connection_id=route.connection_id,
            owner_user_id=route.owner_user_id,
            workspace_id=route.workspace_id,
        )
        if self._haier_crm_enabled:
            if attempt.pending is None:
                if parsed.msg_type != InboundMessageType.CHAT:
                    return default
                if self._card_interaction_enabled and parsed.parent_id:
                    pending = self._consume_pending_clarification(
                        parsed.chat_id,
                        parsed.sender_id,
                        reply_to_ids=[parsed.parent_id],
                        connection_id=route.connection_id,
                        owner_user_id=route.owner_user_id,
                    )
                    if pending and self._non_empty_str(pending.get("topic_id")):
                        attempt.pending = pending
                    else:
                        return default
                else:
                    return default
            pending_topic_id = self._non_empty_str(attempt.pending.get("topic_id"))
            thread_id = self._non_empty_str(attempt.pending.get("thread_id"))
            if (attempt.pending.get("connection_id"), attempt.pending.get("owner_user_id")) != (route.connection_id, route.owner_user_id):
                attempt.pending = None
                return default
            if thread_id and pending_topic_id and (route.connection_id or store is not None):
                await self._record_thread_alias(parsed.chat_id, pending_topic_id, thread_id, parsed.sender_id, route.connection_id, route.owner_user_id)
            return replace(default, topic_id=pending_topic_id, from_pending=True, clarification_card_id=self._non_empty_str(attempt.pending.get("card_message_id")))

        if attempt.pending is None:
            root_id = self._non_empty_str(parsed.root_id)
            message_ids = (parsed.parent_id, root_id) if route.connection_id and parsed.msg_type == InboundMessageType.CHAT else (root_id, parsed.parent_id)
            ordered_raw = (*message_ids, parsed.feishu_thread_id)
            candidates: list[str] = []
            for item in ordered_raw:
                if item and item not in candidates:
                    candidates.append(item)
            if candidates:
                stored = await self._first_stored_topic(store, route, candidates)
                if stored:
                    pending = (
                        self._consume_pending_clarification(parsed.chat_id, parsed.sender_id, reply_to_ids=[parsed.parent_id], connection_id=route.connection_id, owner_user_id=route.owner_user_id)
                        if self._card_interaction_enabled and parsed.msg_type == InboundMessageType.CHAT and parsed.parent_id
                        else None
                    )
                    if pending:
                        return replace(default, topic_id=pending["topic_id"], from_stored_mapping=True, from_pending=True, clarification_card_id=self._non_empty_str(pending.get("card_message_id")))
                    return replace(default, topic_id=stored, from_stored_mapping=True)
            if parsed.msg_type != InboundMessageType.CHAT:
                return default
            if self._card_interaction_enabled and parsed.chat_type == "p2p" and not candidates:
                return default
            reply_to_ids = [parsed.parent_id] if self._card_interaction_enabled and parsed.parent_id else None
            pending = self._consume_pending_clarification(parsed.chat_id, parsed.sender_id, reply_to_ids=reply_to_ids, connection_id=route.connection_id, owner_user_id=route.owner_user_id)
            if not (pending and self._non_empty_str(pending.get("topic_id"))):
                return default
            attempt.pending = pending
        pending_topic_id = self._non_empty_str(attempt.pending.get("topic_id"))
        thread_id = self._non_empty_str(attempt.pending.get("thread_id"))
        if (attempt.pending.get("connection_id"), attempt.pending.get("owner_user_id")) != (route.connection_id, route.owner_user_id):
            attempt.pending = None
            return default
        if thread_id and (route.connection_id or store is not None):
            await self._record_thread_alias(parsed.chat_id, pending_topic_id, thread_id, parsed.sender_id, route.connection_id, route.owner_user_id)
        return replace(default, topic_id=pending_topic_id, from_pending=True, clarification_card_id=self._non_empty_str(attempt.pending.get("card_message_id")))

    async def _resolve_routing_bounded(self, attempt: _RoutingAttempt) -> _Routing | StoreLookupUnresolved:
        """``_resolve_routing`` under the store deadline; no answer in time (or a store error) is *unresolved*.

        The unresolved outcome is *returned*, not raised: this coroutine runs as a
        tracked submission whose failure the base class reports at ERROR, and an
        unanswered lookup during a store outage is an expected, handled outcome.
        """
        attempt.attempted = True
        try:
            return await asyncio.wait_for(self._resolve_routing(attempt), FEISHU_STORE_LOOKUP_TIMEOUT_SECONDS)
        except TimeoutError:
            return StoreLookupUnresolved(f"channel store did not answer within {FEISHU_STORE_LOOKUP_TIMEOUT_SECONDS:g}s")
        except Exception as exc:
            # A failing store is not "no mapping": routing on it would open a new
            # conversation for a reply whose thread the database still knows.
            logger.warning("[Feishu] channel store call failed for message %s (%s); treating the lookup as unresolved", attempt.parsed.msg_id, exc.__class__.__name__, exc_info=True)
            return StoreLookupUnresolved(f"channel store error: {exc.__class__.__name__}")

    async def _first_stored_topic(self, store: Any, route: InboundMessage, candidates: list[str]) -> str | None:
        """The first candidate topic id the store already maps to a thread, in priority order."""
        for candidate in candidates:
            route.topic_id = candidate
            if await lookup_thread_id(route, repo=self._connection_repo, store=store):
                return candidate
        return None

    def _defer_routing(self, attempt: _RoutingAttempt, unresolved: StoreLookupUnresolved) -> None:
        """Hand an unresolved message to the Gateway loop (lark thread; never blocks).

        The chat gets a FIFO deque and one drain task; later messages for the same
        chat queue behind it in ``_on_message`` so none overtakes a deferred
        predecessor onto a different thread. Without a running Gateway loop the
        message is dropped (logged) — nothing could dispatch it anyway.
        """
        parsed = attempt.parsed
        loop = self._resolve_main_loop()
        if loop is None or not loop.is_running():
            attempt.release_reservation()
            logger.warning("[Feishu] dropping message %s for chat %s: %s and no Gateway loop to defer it to", parsed.msg_id, parsed.chat_id, unresolved.reason)
            return
        queue: deque[_RoutingAttempt] = deque([attempt])
        with self._thread_lock:
            existing = self._deferred_routing.get(parsed.chat_id)
            if existing is not None:
                existing.append(attempt)
                return
            self._deferred_routing[parsed.chat_id] = queue
        scheduled = self._submit_threadsafe_coroutine(
            self._drain_deferred_routing(parsed.chat_id, queue, unresolved.future),
            loop,
            name="deferred_routing",
            msg_id=parsed.msg_id,
        )
        if not scheduled:
            with self._thread_lock:
                if self._deferred_routing.get(parsed.chat_id) is queue:
                    del self._deferred_routing[parsed.chat_id]
            attempt.release_reservation()
            logger.warning("[Feishu] dropping message %s for chat %s: %s and the channel is stopping", parsed.msg_id, parsed.chat_id, unresolved.reason)
            return
        logger.info("[Feishu] deferred message %s for chat %s: %s; retrying on the Gateway loop for up to %.0fs", parsed.msg_id, parsed.chat_id, unresolved.reason, FEISHU_STORE_RESOLVE_TOTAL_BUDGET_SECONDS)

    async def _drain_deferred_routing(self, chat_id: str, queue: deque[_RoutingAttempt], first_future: Future[Any] | None) -> None:
        """Resolve and dispatch a chat's deferred messages in order, then retire the queue."""
        try:
            while True:
                with self._thread_lock:
                    if not queue:
                        if self._deferred_routing.get(chat_id) is queue:
                            del self._deferred_routing[chat_id]
                        return
                    attempt = queue[0]
                routing: _Routing | None = None
                if first_future is not None:
                    # The lark thread's own call may still finish (its deadline is
                    # the coroutine's); use that answer before spending retries.
                    pending_first, first_future = first_future, None
                    try:
                        outcome = await asyncio.shield(asyncio.wrap_future(pending_first))
                    except StoreLookupUnresolved:
                        outcome = None
                    routing = outcome if isinstance(outcome, _Routing) else None
                if routing is None:
                    routing = await self._retry_routing(attempt)
                try:
                    if routing is None:
                        attempt.release_reservation()
                        logger.warning(
                            "[Feishu] dropping message %s for chat %s: the channel store did not answer within %gs of its arrival; not routing it as a new conversation",
                            attempt.parsed.msg_id,
                            chat_id,
                            FEISHU_STORE_RESOLVE_TOTAL_BUDGET_SECONDS,
                        )
                    else:
                        self._dispatch_inbound(attempt.parsed, routing, reservation=attempt.reservation)
                        attempt.reservation = None
                finally:
                    with self._thread_lock:
                        if queue and queue[0] is attempt:
                            queue.popleft()
        finally:
            with self._thread_lock:
                leftovers = list(queue)
                queue.clear()
                if self._deferred_routing.get(chat_id) is queue:
                    del self._deferred_routing[chat_id]
            for leftover in leftovers:
                leftover.release_reservation()
            if leftovers:
                logger.warning("[Feishu] dropping %d deferred messages for chat %s: the channel is stopping", len(leftovers), chat_id)

    async def _retry_routing(self, attempt: _RoutingAttempt) -> _Routing | None:
        """Retry the bounded resolution with backoff until the message's own budget; ``None`` when it never answered.

        The budget is ``FEISHU_STORE_RESOLVE_TOTAL_BUDGET_SECONDS`` from the message's
        arrival, so a message that waited behind others in its chat's queue does not
        start a fresh budget at the head: one whose budget is already spent is dropped
        without another lookup.
        """
        deadline = attempt.arrived_at + FEISHU_STORE_RESOLVE_TOTAL_BUDGET_SECONDS
        backoff = FEISHU_STORE_RESOLVE_RETRY_BACKOFF_SECONDS
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            if attempt.attempted:
                await asyncio.sleep(min(backoff, remaining))
                backoff = min(backoff * 2, FEISHU_STORE_RESOLVE_RETRY_MAX_BACKOFF_SECONDS)
                if time.monotonic() >= deadline:
                    return None
            outcome = await self._resolve_routing_bounded(attempt)
            if isinstance(outcome, _Routing):
                return outcome
            logger.debug("[Feishu] retrying routing for message %s: %s", attempt.parsed.msg_id, outcome.reason)

    def _dispatch_inbound(self, parsed: _ParsedMessage, routing: _Routing, *, reservation: InboundReservation | None = None) -> None:
        """Build the inbound for a routed message and hand it to batching / the Gateway loop.

        ``reservation`` is the intake slot taken before routing; it is handed to
        ``_schedule_prepare_inbound`` (committed or released there) or released on the
        batch path (the batch flush reserves when it publishes) and on failure.
        """
        try:
            source_preview = None
            if self._should_include_source_preview(chat_type=parsed.chat_type, root_id=parsed.root_id, parent_id=parsed.parent_id, thread_id=parsed.feishu_thread_id):
                source_preview = self._compact_source_preview(parsed.text)

            metadata = {
                "message_id": parsed.msg_id,
                "chat_type": parsed.chat_type,
                "root_id": parsed.root_id,
                "parent_id": parsed.parent_id,
                "thread_id": parsed.feishu_thread_id,
                "topic_id": routing.topic_id,
                "user_id": parsed.sender_id,
                RESOLVED_FROM_PENDING_CLARIFICATION_METADATA_KEY: routing.from_pending,
            }
            if source_preview:
                metadata[SOURCE_PREVIEW_METADATA_KEY] = source_preview
            if parsed.sender_name:
                metadata["sender_name"] = parsed.sender_name
            if self._haier_crm_enabled:
                metadata[HAIER_ROLLING_WORK_LOG_METADATA_KEY] = True
            if parsed.stripped_attachment_count > 0:
                metadata["haier_stripped_attachments"] = parsed.stripped_attachment_count
            if parsed.post_file_count:
                metadata[_POST_FILES_COUNT_METADATA_KEY] = parsed.post_file_count
                if parsed.msg_type == InboundMessageType.COMMAND:
                    metadata[_DEFER_POST_FILE_PLACEHOLDERS_METADATA_KEY] = True
            if routing.clarification_card_id:
                metadata[_PENDING_CARD_METADATA_KEY] = routing.clarification_card_id

            inbound = self._make_inbound(
                chat_id=parsed.chat_id,
                user_id=parsed.sender_id,
                text=parsed.text,
                msg_type=parsed.msg_type,
                thread_ts=parsed.msg_id,
                files=parsed.files,
                metadata=metadata,
            )
            inbound.topic_id = routing.topic_id
            if self._haier_crm_enabled:
                inbound.created_at = parsed.received_at
            inbound.connection_id = routing.connection_id
            inbound.owner_user_id = routing.owner_user_id
            inbound.workspace_id = routing.workspace_id
            if self._haier_crm_enabled and routing.topic_id:
                self._remember_reply_thread_anchors(
                    routing.topic_id,
                    parsed.msg_id,
                    parsed.parent_id,
                    chat_id=parsed.chat_id,
                    feishu_thread_id=parsed.feishu_thread_id,
                    root_id=parsed.root_id,
                    canonical=routing.topic_id,
                )

            if self._is_batchable_file_inbound(
                msg_type=parsed.msg_type,
                text=parsed.text,
                files=parsed.files,
                root_id=parsed.root_id,
                parent_id=parsed.parent_id,
                thread_id=parsed.feishu_thread_id,
            ):
                if reservation is not None:
                    reservation.release()
                self._queue_file_inbound_batch(parsed.msg_id, inbound)
                return

            self._schedule_prepare_inbound(parsed.msg_id, inbound, reservation=reservation)
        except Exception:
            if reservation is not None:
                reservation.release()
            logger.exception("[Feishu] error dispatching message %s", parsed.msg_id)

    @staticmethod
    def _is_batchable_file_inbound(
        *,
        msg_type: InboundMessageType,
        text: str,
        files: list[dict[str, Any]],
        root_id: str | None,
        parent_id: str | None,
        thread_id: str | None,
    ) -> bool:
        return msg_type == InboundMessageType.CHAT and text in {"[file]", "[image]"} and len(files) == 1 and not (root_id or parent_id or thread_id)

    def _schedule_prepare_inbound(
        self,
        msg_id: str,
        inbound: InboundMessage,
        *,
        source_message_ids: list[str] | None = None,
        reservation: InboundReservation | None = None,
    ) -> None:
        loop = self._resolve_main_loop()
        if loop is not None and loop.is_running():
            if reservation is None:
                reservation = self._reserve_inbound(inbound)
                if reservation is None:
                    return
            logger.info("[Feishu] publishing inbound message to bus (type=%s, msg_id=%s)", inbound.msg_type.value, msg_id)
            scheduled = self._submit_threadsafe_coroutine(
                self._prepare_inbound(
                    msg_id,
                    inbound,
                    source_message_ids=source_message_ids,
                    reservation=reservation,
                ),
                loop,
                name="prepare_inbound",
                msg_id=msg_id,
                reservation=reservation,
            )
            if not scheduled:
                logger.info("[Feishu] main loop stopped before reserved inbound could be scheduled")
        elif not self._running and self._ws_loop is None and self._haier_crm_enabled and self._api_client is not None:
            if reservation is None:
                reservation = self._reserve_inbound(inbound)
                if reservation is None:
                    return
            self._schedule_haier_side_effect(
                self._prepare_inbound(
                    msg_id,
                    inbound,
                    source_message_ids=source_message_ids,
                    reservation=reservation,
                ),
                name="prepare_inbound_offline",
                msg_id=msg_id,
            )
        else:
            if reservation is not None:
                reservation.release()
            logger.warning("[Feishu] main loop not running, cannot publish inbound message")

    def _schedule_batch_flush(self, key: tuple[str, str], source_message_id: str) -> None:
        if self._main_loop and self._main_loop.is_running():
            scheduled = self._submit_threadsafe_coroutine(
                self._flush_pending_inbound_batch_after(key, source_message_id),
                self._main_loop,
                name="flush_inbound_batch",
                msg_id=source_message_id,
            )
            if not scheduled:
                logger.info("[Feishu] main loop stopped before inbound batch flush could be scheduled")
        else:
            logger.warning("[Feishu] main loop not running, cannot flush inbound batch")

    def _queue_file_inbound_batch(self, msg_id: str, inbound: InboundMessage) -> bool:
        key = self._pending_key(inbound.chat_id, inbound.user_id)
        should_schedule_flush = False
        previous_batch: tuple[str, InboundMessage, list[str]] | None = None

        with self._thread_lock:
            batch = self._pending_inbound_batches.get(key)
            now = time.time()
            if batch:
                batched_inbound = batch["inbound"]
                same_binding = (batched_inbound.connection_id, batched_inbound.owner_user_id) == (inbound.connection_id, inbound.owner_user_id)
                if same_binding and now - batch["created_at"] <= FEISHU_INBOUND_BATCH_WINDOW_SECONDS:
                    batch["message_ids"].append(msg_id)
                    batch["text_parts"].append(inbound.text)
                    batched_inbound.text = "\n\n".join(part for part in batch["text_parts"] if part)
                    batched_inbound.files.extend(inbound.files)
                    batched_inbound.metadata["batched_message_ids"] = list(batch["message_ids"])
                    logger.info(
                        "[Feishu] batched inbound file message: chat_id=%s user_id=%s anchor=%s msg_id=%s files=%d",
                        inbound.chat_id,
                        inbound.user_id,
                        batch["anchor_message_id"],
                        msg_id,
                        len(batched_inbound.files),
                    )
                    return True

                previous_batch = (batch["anchor_message_id"], batch["inbound"], list(batch["message_ids"]))

            self._pending_inbound_batches[key] = {
                "anchor_message_id": msg_id,
                "created_at": now,
                "inbound": inbound,
                "message_ids": [msg_id],
                "text_parts": [inbound.text],
            }
            inbound.metadata["batched_message_ids"] = [msg_id]
            should_schedule_flush = True

        if should_schedule_flush:
            self._schedule_batch_flush(key, msg_id)
        if previous_batch:
            anchor_message_id, previous_inbound, source_message_ids = previous_batch
            self._schedule_prepare_inbound(anchor_message_id, previous_inbound, source_message_ids=source_message_ids)
        return True

    def _pop_pending_inbound_batch(self, key: tuple[str, str], *, anchor_message_id: str | None = None) -> tuple[str, InboundMessage, list[str]] | None:
        with self._thread_lock:
            batch = self._pending_inbound_batches.get(key)
            if not batch:
                return None
            if anchor_message_id is not None and batch["anchor_message_id"] != anchor_message_id:
                return None
            self._pending_inbound_batches.pop(key, None)
            return batch["anchor_message_id"], batch["inbound"], list(batch["message_ids"])

    async def _flush_pending_inbound_batch_after(self, key: tuple[str, str], anchor_message_id: str) -> None:
        await asyncio.sleep(FEISHU_INBOUND_BATCH_WINDOW_SECONDS)
        batch = self._pop_pending_inbound_batch(key, anchor_message_id=anchor_message_id)
        if not batch:
            return
        anchor_message_id, inbound, source_message_ids = batch
        reservation = self._reserve_inbound(inbound)
        if reservation is None:
            return
        logger.info(
            "[Feishu] flushing inbound file batch: chat_id=%s user_id=%s anchor=%s messages=%d files=%d",
            inbound.chat_id,
            inbound.user_id,
            anchor_message_id,
            len(source_message_ids),
            len(inbound.files),
        )
        await self._prepare_inbound(
            anchor_message_id,
            inbound,
            source_message_ids=source_message_ids,
            reservation=reservation,
        )

    @staticmethod
    def _log_task_error(task: asyncio.Task, name: str, msg_id: str) -> None:
        """Callback for background asyncio tasks to surface errors."""
        try:
            exc = task.exception()
            if exc:
                logger.error("[Feishu] %s failed for msg_id=%s: %s", name, msg_id, exc)
        except asyncio.CancelledError:
            logger.info("[Feishu] %s cancelled for msg_id=%s", name, msg_id)
        except Exception:
            pass

    async def _prepare_inbound(
        self,
        msg_id: str,
        inbound,
        *,
        source_message_ids: list[str] | None = None,
        reservation: InboundReservation | None = None,
    ) -> None:
        """在入站消息发布前执行按发言人隔离的海尔单点登录鉴权门禁与飞书交互状态初始化。"""
        try:
            async with self._haier_session_locks.hold(inbound.chat_id) if self._haier_crm_enabled else nullcontext():
                await self._admit_inbound(msg_id, inbound, source_message_ids=source_message_ids, reservation=reservation)
        finally:
            if reservation is not None:
                reservation.release()

    async def _haier_card_is_current(self, inbound: InboundMessage) -> bool:
        """卡片别名只在原探讨内有效。按聊天主绑定核对，防止延迟点击、引用或登录回调复活旧线程。"""
        if not inbound.topic_id or not inbound.topic_id.startswith("feishu-card:"):
            return True
        store = self.config.get("channel_store")
        if store is None and not inbound.connection_id:
            return True
        thread_id = await lookup_thread_id(replace(inbound, topic_id=None), repo=self._connection_repo, store=store)
        return bool(thread_id and inbound.topic_id == f"feishu-card:{thread_id}")

    async def _admit_inbound(
        self,
        msg_id: str,
        inbound: InboundMessage,
        *,
        source_message_ids: list[str] | None = None,
        reservation: InboundReservation | None = None,
    ) -> bool:
        """在当前探讨内核验澄清来源和登录态，仅在实际入队后返回成功。调用方持有聊天锁。"""
        if self._haier_crm_enabled and not await self._haier_card_is_current(inbound):
            return False
        if not await self._require_haier_login(msg_id, inbound, source_message_ids):
            return False

        clarification_card_id = inbound.metadata.pop(_PENDING_CARD_METADATA_KEY, None)
        if self._card_interaction_enabled and not clarification_card_id and inbound.msg_type == InboundMessageType.CHAT:
            # Ordinary answers retire only the current thread's buttons;
            # older cards cannot redirect a fresh /new conversation.
            thread_id = await lookup_thread_id(inbound, repo=self._connection_repo, store=self.config.get("channel_store"))
            pending = self._consume_pending_clarification(inbound.chat_id, inbound.user_id, reply_to_ids=[f"feishu-card:{thread_id}"], connection_id=inbound.connection_id, owner_user_id=inbound.owner_user_id) if thread_id else None
            if pending:
                clarification_card_id = pending.get("card_message_id")
                inbound.metadata[RESOLVED_FROM_PENDING_CLARIFICATION_METADATA_KEY] = True
        reaction_message_ids = source_message_ids or [msg_id]
        for reaction_message_id in reaction_message_ids:
            reaction_task = asyncio.create_task(self._add_reaction(reaction_message_id, "OK"))
            self._track_background_task(reaction_task, name="add_reaction", msg_id=reaction_message_id)
        self._ensure_running_card_started(msg_id, metadata=inbound.metadata)
        if reservation is None:
            await self.bus.publish_inbound(inbound)
            published = True
        else:
            published = self._commit_reserved_inbound(reservation, inbound)
        if published and self._haier_crm_enabled and inbound.msg_type == InboundMessageType.CHAT:
            self._track_haier_query(msg_id, inbound)
        if published and clarification_card_id:
            self._card_registry.discard_card(inbound.chat_id, inbound.user_id, clarification_card_id)
            if self._haier_crm_enabled:
                resolved_via_chat = build_haier_clarification_resolved_card_v2(
                    answer_text=inbound.text,
                    via_mode="chat_reply",
                )
                retire_task = asyncio.create_task(
                    self._safe_retire_clarification_card_ui(clarification_card_id, resolved_via_chat)
                )
                self._track_background_task(retire_task, name="retire_clarification_card", msg_id=clarification_card_id)
        return published

    async def _send_file_shield_notice(self, parsed: _ParsedMessage) -> None:
        """回复本地文件数据源屏蔽合规提示卡片（全程绝不下载任何用户附件）。"""
        await self._reply_card(
            parsed.msg_id,
            build_file_shield_card(),
            raw_card_content=True,
            reply_in_thread=False,
        )

    async def _handle_plaintext_token_blocked(self, parsed: _ParsedMessage) -> None:
        """提醒用户立即撤回聊天框中的明文凭证消息，并同步推送仅本人可见的海尔认证卡片。"""
        await self._reply_card(
            parsed.msg_id,
            build_plaintext_token_warning_card(),
            raw_card_content=True,
            reply_in_thread=False,
        )
        await self._send_haier_auth_challenge(
            sender_open_id=parsed.sender_id,
            chat_id=parsed.chat_id,
            chat_type=parsed.chat_type,
            source_message_id=parsed.msg_id,
            pending_request_id=None,
            reason="plaintext_blocked",
        )

    async def _handle_haier_local_command(self, command: str, parsed: _ParsedMessage, *, pre_revoked: bool | None = None) -> None:
        """在飞书通道层直接响应海尔专属指令（处理 `/new` 开启新的探讨，以及 `/auth`、`/logout`、`/status`、`/compact`、`/help`）。"""
        topic_id = self._default_topic_id(parsed)

        if command == "new":
            await self._reset_haier_chat_session(
                chat_id=parsed.chat_id,
                operator_open_id=parsed.sender_id,
                chat_type=parsed.chat_type,
                source_message_id=parsed.msg_id,
                from_card_button=False,
                requested_at=parsed.received_at,
            )
            return

        if command == "auth":
            vault = haier_get_token_vault()
            if vault is not None:
                vault.claim_expiration(parsed.sender_id)
            pending = haier_get_pending_query_store()
            await self._send_haier_auth_challenge(
                sender_open_id=parsed.sender_id,
                chat_id=parsed.chat_id,
                chat_type=parsed.chat_type,
                source_message_id=parsed.msg_id,
                pending_request_id=pending.latest_request_id(parsed.sender_id, parsed.chat_id) if pending is not None else None,
                reason="manual_refresh",
            )
            return

        if command == "logout":
            self._haier_auth_targets.pop(parsed.sender_id, None)
            if pre_revoked is None:
                vault = haier_get_token_vault()
                revoked = bool(vault.revoke(parsed.sender_id)) if vault is not None else False
            else:
                revoked = pre_revoked
            await self._reply_card(
                parsed.msg_id,
                build_logout_card(revoked=revoked),
                raw_card_content=True,
                reply_in_thread=False,
            )
            return

        if command == "status":
            vault = haier_get_token_vault()
            vault_status = vault.get_status(parsed.sender_id) if vault is not None else {"authenticated": False, "remaining_seconds": 0, "expires_at": None}
            if vault is not None:
                self._remember_haier_auth_target(parsed.sender_id, parsed.chat_id, parsed.chat_type, parsed.msg_id)
                if not vault_status["authenticated"]:
                    self._prompt_expired_haier_queries()
            thread_id: str | None = None
            store = self.config.get("channel_store")
            if store is not None or self._connection_repo is not None:
                try:
                    routing = await self._resolve_routing(_RoutingAttempt(parsed))
                    topic_id = routing.topic_id
                    probe = InboundMessage(
                        channel_name=self.name,
                        chat_id=parsed.chat_id,
                        user_id=parsed.sender_id,
                        text="",
                        topic_id=routing.topic_id,
                        connection_id=routing.connection_id,
                        owner_user_id=routing.owner_user_id,
                        workspace_id=routing.workspace_id,
                    )
                    thread_id = await lookup_thread_id(probe, repo=self._connection_repo, store=store)
                except Exception:
                    logger.debug("[Feishu] 状态查询跳过会话存储读取", exc_info=True)
            await self._reply_card(
                parsed.msg_id,
                build_status_card(
                    vault_status=vault_status,
                    thread_id=thread_id,
                    chat_id=parsed.chat_id,
                    chat_type=parsed.chat_type,
                    topic_id=topic_id,
                ),
                raw_card_content=True,
                reply_in_thread=False,
            )
            return

        if command == "compact":
            thread_id: str | None = None
            owner_uid: str | None = None
            store = self.config.get("channel_store")
            if store is not None or self._connection_repo is not None:
                try:
                    routing = await self._resolve_routing(_RoutingAttempt(parsed))
                    owner_uid = routing.owner_user_id
                    probe = InboundMessage(
                        channel_name=self.name,
                        chat_id=parsed.chat_id,
                        user_id=parsed.sender_id,
                        text="",
                        topic_id=routing.topic_id,
                        connection_id=routing.connection_id,
                        owner_user_id=routing.owner_user_id,
                        workspace_id=routing.workspace_id,
                    )
                    thread_id = await lookup_thread_id(probe, repo=self._connection_repo, store=store)
                except Exception:
                    logger.debug("[Feishu] 上下文压缩跳过会话存储读取", exc_info=True)

            if not thread_id:
                await self._reply_card(
                    parsed.msg_id,
                    build_compact_result_card(status="no_thread", thread_id=None),
                    raw_card_content=True,
                    reply_in_thread=False,
                )
                return

            compact_card_payload = build_compact_result_card(status="auto_active", thread_id=thread_id)
            try:
                import os
                from urllib.parse import quote

                import httpx

                from app.gateway.csrf_middleware import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, generate_csrf_token
                from app.gateway.internal_auth import create_internal_auth_headers
                from deerflow.utils.http_policy import control_plane_trust_env

                gw_port = os.getenv("GATEWAY_PORT", "8001").strip() or "8001"
                gw_url = (
                    str(self.config.get("gateway_url") or "").strip()
                    or os.getenv("DEER_FLOW_CHANNELS_GATEWAY_URL", "").strip()
                    or f"http://127.0.0.1:{gw_port}"
                ).rstrip("/")
                csrf_tok = generate_csrf_token()
                auth_headers = (
                    create_internal_auth_headers(owner_user_id=owner_uid)
                    if owner_uid
                    else create_internal_auth_headers()
                )
                req_headers = {
                    **auth_headers,
                    CSRF_HEADER_NAME: csrf_tok,
                    "Cookie": f"{CSRF_COOKIE_NAME}={csrf_tok}",
                }
                async with httpx.AsyncClient(trust_env=control_plane_trust_env(gw_url), timeout=45.0) as http:
                    resp = await http.post(
                        f"{gw_url}/api/threads/{quote(thread_id, safe='')}/compact",
                        json={"force": True, "deterministic_fallback": True},
                        headers=req_headers,
                    )
                if resp.status_code == 200:
                    data = resp.json() or {}
                    if data.get("compacted"):
                        compact_card_payload = build_compact_result_card(
                            status="compacted",
                            thread_id=thread_id,
                            removed_count=int(data.get("removed_message_count") or 0),
                            preserved_count=int(data.get("preserved_message_count") or 0),
                        )
                    else:
                        compact_card_payload = build_compact_result_card(
                            status="already_compact",
                            thread_id=thread_id,
                        )
                elif resp.status_code == 409:
                    compact_card_payload = build_compact_result_card(status="busy", thread_id=thread_id)
            except Exception:
                logger.warning("[Feishu] 触发网关会话手动压缩失败，降级依赖运行时四级自动压缩: thread_id=%s", thread_id, exc_info=True)

            await self._reply_card(
                parsed.msg_id,
                compact_card_payload,
                raw_card_content=True,
                reply_in_thread=False,
            )
            return

        if command == "help":
            await self._reply_card(
                parsed.msg_id,
                build_help_card(
                    chat_id=parsed.chat_id,
                    chat_type=parsed.chat_type,
                    topic_id=topic_id,
                ),
                raw_card_content=True,
                reply_in_thread=False,
            )

    async def _attach_connection_identity(self, inbound: InboundMessage) -> InboundMessage:
        return await attach_connection_identity(
            inbound,
            repo=self._connection_repo,
            provider="feishu",
            workspace_id=inbound.chat_id,
        )

    async def _get_group_name(self, chat_id: str) -> str | None:
        """Best-effort display name; missing read permission must not break binding."""
        if not self._api_client or not self._GetChatRequest:
            return None
        try:
            request = self._GetChatRequest.builder().chat_id(chat_id).build()
            response = await asyncio.to_thread(self._api_client.im.v1.chat.get, request)
            if response.success():
                return self._non_empty_str(getattr(response.data, "name", None))
        except Exception:
            logger.debug("[Feishu] group name lookup unavailable; binding without a display name")
        return None

    async def _bind_connection_from_connect_code(self, *, message_id: str, chat_id: str, user_id: str, code: str, chat_type: str | None = None) -> bool:
        if self._connection_repo is None or not code:
            return False

        if not user_id or not chat_id:
            await self._reply_card(message_id, await self._connect_reply_text("incomplete"))
            return True

        group = chat_type == "group"
        workspace_name = None
        if group:
            # Keep the optional Feishu lookup outside the write transaction.
            pending = await self._connection_repo.get_pending_binding_metadata(provider="feishu", state=code)
            if pending is not None and not notification_group_display_name(pending):
                workspace_name = await self._get_group_name(chat_id)

        confirmation = await self._connection_repo.confirm_binding(
            provider="feishu",
            state=code,
            external_account_id=user_id,
            workspace_id=chat_id,
            platform_event_id=message_id or None,
            workspace_name=workspace_name,
            workspace_name_from_attempt=notification_group_display_name if group else None,
            metadata={
                "chat_id": chat_id,
                "message_id": message_id,
                "chat_type": chat_type,
            },
        )
        if confirmation is None:
            text = await self._connect_reply_text("invalid_code")
        else:
            text = await self._connect_reply_text("already_processed" if confirmation.replayed else "connected", owner_user_id=confirmation.owner_user_id)
        await self._reply_card(message_id, text)
        return True

    def _parse_message_event(self, event) -> _ParsedMessage | None:
        """从飞书事件中提取文本、会话标识并执行群聊提及与附件屏蔽净化；空消息或未提及消息返回 `None`。"""
        message = event.event.message
        chat_id = message.chat_id
        msg_id = message.message_id
        sender_id = event.event.sender.sender_id.open_id

        raw_root_id = getattr(message, "root_id", None)
        root_id = self._non_empty_str(raw_root_id)
        raw_chat_type = getattr(message, "chat_type", None)
        chat_type = raw_chat_type.strip().lower() if isinstance(raw_chat_type, str) and raw_chat_type.strip() else None
        parent_id = self._non_empty_str(getattr(message, "parent_id", None))
        feishu_thread_id = self._non_empty_str(getattr(message, "thread_id", None))
        self._remember_message_chat_type(msg_id, chat_type, chat_id=chat_id)

        # 安全解析消息 JSON 内容
        raw_content = getattr(message, "content", None)
        try:
            content = json.loads(raw_content) if isinstance(raw_content, str) and raw_content.strip() else {}
        except json.JSONDecodeError:
            content = {}
        if not isinstance(content, dict):
            content = {}

        if self._haier_crm_enabled:
            # 1. 群聊与群话题严格要求 `@机器人` 提及（chat_type != "p2p"）；话题内 `@机器人` 自动通过路由层归入同一会话追问
            if chat_type is not None and chat_type != "p2p":
                if not is_bot_mentioned_in_group(message, content, bot_open_id=self._bot_open_id):
                    logger.debug("[Feishu] 忽略未提及机器人的群聊消息: chat_id=%s msg_id=%s", chat_id, msg_id)
                    return None

            # 2. 严格执行本地文件数据源屏蔽（SKILL.md 数据规则第 5 条）：绝不提取或下载附件，纯附件直接拦截，混排消息剥离附件
            sanitized = inspect_and_sanitize_feishu_content(
                message,
                content,
                post_link_renderer=_post_link_text,
                post_mention_renderer=_post_mention_text,
                post_code_renderer=_post_code_block_text,
            )
            if sanitized.blocked_attachment_only:
                logger.info(
                    "[Feishu][LocalFileShield] blocked inbound local file/media message: chat_id=%s msg_id=%s sender=%s",
                    chat_id,
                    msg_id,
                    sender_id,
                )
                return _ParsedMessage(
                    chat_id=chat_id,
                    msg_id=msg_id,
                    sender_id=sender_id,
                    root_id=root_id,
                    parent_id=parent_id,
                    feishu_thread_id=feishu_thread_id,
                    chat_type=chat_type,
                    text="",
                    files=[],
                    post_file_count=0,
                    blocked_attachment_only=True,
                    stripped_attachment_count=max(1, sanitized.stripped_attachment_count),
                )

            text = sanitized.clean_text
            if chat_type is not None and chat_type != "p2p":
                text = strip_bot_mentions(text, message, bot_open_id=self._bot_open_id)
            else:
                text = text.strip()

            if not text:
                if sanitized.stripped_attachment_count > 0:
                    return _ParsedMessage(
                        chat_id=chat_id,
                        msg_id=msg_id,
                        sender_id=sender_id,
                        root_id=root_id,
                        parent_id=parent_id,
                        feishu_thread_id=feishu_thread_id,
                        chat_type=chat_type,
                        text="",
                        files=[],
                        post_file_count=0,
                        blocked_attachment_only=True,
                        stripped_attachment_count=sanitized.stripped_attachment_count,
                    )
                logger.info("[Feishu] empty text, ignoring message")
                return None

            logger.info(
                "[Feishu] parsed message: chat_id=%s, msg_id=%s, root_id=%s, parent_id=%s, thread_id=%s, chat_type=%s, sender=%s, text_len=%d, stripped_files=%d",
                chat_id,
                msg_id,
                root_id,
                parent_id,
                feishu_thread_id,
                chat_type,
                sender_id,
                len(text),
                sanitized.stripped_attachment_count,
            )
            return _ParsedMessage(
                chat_id=chat_id,
                msg_id=msg_id,
                sender_id=sender_id,
                root_id=root_id,
                parent_id=parent_id,
                feishu_thread_id=feishu_thread_id,
                chat_type=chat_type,
                text=text,
                files=[],
                post_file_count=0,
                blocked_attachment_only=False,
                stripped_attachment_count=sanitized.stripped_attachment_count,
                sender_name=self._non_empty_str(getattr(event.event.sender, "name", None)),
            )

        # 传统非海尔兼容路径（仅在显式配置 haier_crm_enabled=False 时使用）
        files_list = []

        if "text" in content:
            text = content["text"]
        elif "file_key" in content:
            file_key = content.get("file_key")
            if isinstance(file_key, str) and file_key:
                files_list.append({"file_key": file_key})
                text = "[file]"
            else:
                text = ""
        elif "image_key" in content:
            image_key = content.get("image_key")
            if isinstance(image_key, str) and image_key:
                files_list.append({"image_key": image_key})
                text = "[image]"
            else:
                text = ""
        elif "content" in content and isinstance(content["content"], list):
            text_paragraphs: list[str] = []
            title = content.get("title")
            if isinstance(title, str):
                title = title.strip()
                if title:
                    text_paragraphs.append(title)
            for paragraph in content["content"]:
                if isinstance(paragraph, list):
                    paragraph_text_parts: list[str] = []
                    for element in paragraph:
                        if isinstance(element, dict):
                            if element.get("tag") == "text":
                                text_value = element.get("text", "")
                                if text_value:
                                    paragraph_text_parts.append(text_value)
                            elif element.get("tag") == "at":
                                mention_text = _post_mention_text(element)
                                if mention_text:
                                    paragraph_text_parts.append(mention_text)
                            elif element.get("tag") == "a":
                                link_text = _post_link_text(element)
                                if link_text:
                                    paragraph_text_parts.append(link_text)
                            elif element.get("tag") == "code_block":
                                code_block_text = _post_code_block_text(element)
                                if code_block_text:
                                    if paragraph_text_parts:
                                        text_paragraphs.append(" ".join(paragraph_text_parts))
                                        paragraph_text_parts.clear()
                                    text_paragraphs.append(code_block_text)
                            elif element.get("tag") == "img":
                                image_key = element.get("image_key")
                                if isinstance(image_key, str) and image_key:
                                    files_list.append({"image_key": image_key})
                                    paragraph_text_parts.append("[image]")
                            elif element.get("tag") in ("file", "media"):
                                file_key = element.get("file_key")
                                if isinstance(file_key, str) and file_key:
                                    files_list.append({"file_key": file_key})
                                    paragraph_text_parts.append("[file]")
                    if paragraph_text_parts:
                        text_paragraphs.append(" ".join(paragraph_text_parts))
            text = "\n\n".join(text_paragraphs)
        else:
            text = ""
        text = text.strip()

        attachments = content.get("files") if isinstance(content, dict) else None
        if not isinstance(attachments, list):
            attachments = []
        post_file_count = 0
        for attachment in attachments:
            if not isinstance(attachment, dict) or attachment.get("is_folder"):
                continue
            file_key = attachment.get("file_key")
            if not isinstance(file_key, str) or not file_key:
                continue
            if any(existing.get("file_key") == file_key for existing in files_list):
                continue
            files_list.append({"file_key": file_key})
            post_file_count += 1

        logger.info(
            "[Feishu] parsed message: chat_id=%s, msg_id=%s, root_id=%s, parent_id=%s, thread_id=%s, chat_type=%s, sender=%s, text_len=%d",
            chat_id,
            msg_id,
            root_id,
            parent_id,
            feishu_thread_id,
            chat_type,
            sender_id,
            len(text or ""),
        )

        if not (text or files_list):
            logger.info("[Feishu] empty text, ignoring message")
            return None
        return _ParsedMessage(
            chat_id=chat_id,
            msg_id=msg_id,
            sender_id=sender_id,
            root_id=root_id,
            parent_id=parent_id,
            feishu_thread_id=feishu_thread_id,
            chat_type=chat_type,
            text=text,
            files=files_list,
            post_file_count=post_file_count,
        )

    def _on_message(self, event) -> None:
        """Called by lark-oapi when a message is received (runs synchronously on the SDK's loop thread)."""
        try:
            if self._haier_crm_enabled:
                event_id = getattr(getattr(event, "header", None), "event_id", None)
                if self._event_deduplicator.is_duplicate_or_record(event_id):
                    logger.debug("[Feishu] dropping duplicate event_id=%s", event_id)
                    return

            parsed = self._parse_message_event(event)
            if parsed is None:
                return
            msg_id, chat_id, sender_id = parsed.msg_id, parsed.chat_id, parsed.sender_id

            if self._haier_crm_enabled:
                # 1. 本地文件数据源屏蔽：纯附件消息直接回复合规提示卡片（SKILL.md 数据规则第 5 条）
                if getattr(parsed, "blocked_attachment_only", False):
                    self._schedule_haier_side_effect(
                        self._send_file_shield_notice(parsed),
                        name="local_file_shield_notice",
                        msg_id=msg_id,
                    )
                    return

                # 2. 聊天框明文凭证拦截：在任何文本日志、指令解析与大模型入队前即时阻断
                if haier_contains_plaintext_token(parsed.text):
                    parsed.text = ""
                    logger.warning(
                        "[Feishu][PlaintextTokenGuard] 已拦截聊天框明文凭证消息: chat_id=%s msg_id=%s sender=%s",
                        chat_id,
                        msg_id,
                        sender_id,
                    )
                    self._schedule_haier_side_effect(
                        self._handle_plaintext_token_blocked(parsed),
                        name="plaintext_token_blocked",
                        msg_id=msg_id,
                    )
                    return

            text = parsed.text
            connect_code = self._pending_connect_code(text)
            if connect_code:
                loop = self._resolve_main_loop()
                if loop is not None:
                    scheduled = self._submit_threadsafe_coroutine(
                        self._bind_connection_from_connect_code(
                            message_id=msg_id,
                            chat_id=chat_id,
                            user_id=sender_id,
                            code=connect_code,
                            chat_type=parsed.chat_type,
                        ),
                        loop,
                        name="bind_connection",
                        msg_id=msg_id,
                    )
                    if not scheduled:
                        logger.info("[Feishu] main loop stopped before channel connection bind could be scheduled")
                else:
                    logger.warning("[Feishu] main loop not running, cannot bind channel connection")
                return

            if self._haier_crm_enabled:
                haier_cmd = classify_haier_feishu_command(text)
                if haier_cmd in {"new", "auth", "logout", "status", "compact", "help"}:
                    pre_revoked: bool | None = None
                    if haier_cmd == "logout":
                        vault = haier_get_token_vault()
                        pre_revoked = bool(vault.revoke(sender_id)) if vault is not None else False
                    self._schedule_haier_side_effect(
                        self._handle_haier_local_command(haier_cmd, parsed, pre_revoked=pre_revoked),
                        name=f"haier_cmd_{haier_cmd}",
                        msg_id=msg_id,
                    )
                    return

            # Only treat known slash commands as commands; absolute paths and
            # other slash-prefixed text should be handled as normal chat.
            if parsed.msg_type != InboundMessageType.COMMAND:
                command_text = strip_leading_mentions(text)
                if _is_feishu_command(command_text, coordination_tasks_enabled=getattr(self.bus, "coordination_tasks_enabled", False) is True):
                    parsed.msg_type = InboundMessageType.COMMAND
                    parsed.text = command_text
                elif parsed.post_file_count:
                    parsed.text = _append_post_file_placeholders(text, parsed.post_file_count)

            # topic_id determines which LangGraph thread the message maps to.
            # P2P chats: topic_id=None so all messages share one thread (like Telegram DMs).
            # But check stored mappings first for backward compatibility with pre-upgrade P2P threads.
            if self.config.get("channel_store") is None and self._connection_repo is None:
                self._dispatch_inbound(parsed, self._route_without_store(parsed))
                return

            # Reserve bounded intake *before* routing: a message that may be deferred
            # while the store is slow holds a real slot of the inbound queue, so the
            # deferred backlog shares ``inbound_queue_maxsize`` with live messages.
            # The placeholder only feeds the bus's capacity warning.
            placeholder = self._make_inbound(chat_id=chat_id, user_id=sender_id, text=parsed.text, msg_type=parsed.msg_type, thread_ts=msg_id, files=parsed.files)
            reservation = self._reserve_inbound(placeholder)
            if reservation is None:
                logger.warning("[Feishu] dropping message %s for chat %s: inbound intake capacity exhausted", msg_id, chat_id)
                return
            attempt = _RoutingAttempt(parsed, reservation=reservation)
            with self._thread_lock:
                queue = self._deferred_routing.get(chat_id)
                if queue is not None:
                    # Per-chat FIFO: never overtake a deferred predecessor onto another thread.
                    queue.append(attempt)
                    logger.info("[Feishu] queued message %s behind a deferred message for chat %s", msg_id, chat_id)
                    return
            try:
                outcome = self._run_store_call(lambda: self._resolve_routing_bounded(attempt), name="resolve_topic_mapping", msg_id=msg_id)
            except StoreLookupUnresolved as unresolved:
                outcome = unresolved
            if isinstance(outcome, StoreLookupUnresolved):
                self._defer_routing(attempt, outcome)
                return
            self._dispatch_inbound(parsed, outcome, reservation=attempt.reservation)
        except Exception:
            logger.exception("[Feishu] error processing message")
