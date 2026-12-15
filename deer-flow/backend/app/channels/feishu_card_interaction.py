"""Feishu interactive clarification cards — outbound half.

When an ``ask_clarification`` interrupt carries options, the Feishu channel can
render the question as an interactive button card instead of plain text. This
module owns the two pieces of that path:

- :class:`ClarificationCardRequest` — extracts the renderable request from an
  outbound message's ``human_input_request`` metadata (``choice_with_other``
  mode only; free-text and form clarifications keep the plain-text path).
- :class:`PendingCardRegistry` — the in-process pending-request table that the
  inbound half (card-action callbacks) validates clicks against.

Design rules:

- protocol request ids may repeat across runs; each rendered card gets a
  separate random callback token, bound to the originator and consumed once.
- the registry is process-local by design: under multi-worker deployments a
  callback landing on the wrong process finds no entry and must fail closed.
"""

from __future__ import annotations

import json
import logging
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, TypedDict, cast

from app.channels.message_bus import HUMAN_INPUT_REQUEST_METADATA_KEY

logger = logging.getLogger(__name__)

# Feishu renders one action row legibly up to four buttons; beyond that the
# plain-text fallback reads better than a wrapped button pile.
MAX_CARD_OPTIONS = 4
# Haier Card Schema 2.0 stacks longer option buttons cleanly and always pairs
# them with an inline custom-input form, supporting up to 8 quick-pick buttons.
HAIER_MAX_CARD_OPTIONS = 8

# Mirrors PENDING_CLARIFICATION_TTL_SECONDS: a clarification unanswered for 30
# minutes is abandoned, whether the answer path is typed text or a button.
PENDING_CARD_TTL_SECONDS = 30 * 60


class PendingCardEntry(TypedDict, total=False):
    request_id: str
    source: str
    thread_id: str
    chat_id: str
    originator_open_id: str
    options: tuple[str, ...]
    option_ids: tuple[str, ...]
    created_at: float
    card_message_id: str | None
    # Routing identity the ChannelManager keys on; without these the synthetic
    # inbound would open a new thread (groups) or be rejected as unbound.
    topic_id: str | None
    connection_id: str | None
    owner_user_id: str | None
    allow_custom_input: bool
    question: str
    chat_type: str | None


@dataclass(frozen=True, slots=True)
class ClarificationCardRequest:
    """A button/form-renderable clarification extracted from outbound metadata."""

    request_id: str
    source: str
    question: str
    options: tuple[str, ...]
    option_ids: tuple[str, ...]
    callback_token: str
    context: str | None = None
    clarification_type: str = "missing_info"
    allow_custom_input: bool = False
    placeholder: str | None = None
    overflow_options: tuple[str, ...] = ()
    form_field_hints: tuple[str, ...] = ()

    @classmethod
    def from_metadata(
        cls,
        metadata: dict[str, Any] | None,
        *,
        haier_mode: bool = False,
    ) -> ClarificationCardRequest | None:
        if not metadata:
            return None
        payload = metadata.get(HUMAN_INPUT_REQUEST_METADATA_KEY)
        if not isinstance(payload, dict):
            return None
        if payload.get("kind") != "human_input_request":
            return None
        input_mode = payload.get("input_mode")
        if not haier_mode and input_mode != "choice_with_other":
            return None
        if haier_mode and input_mode not in {"choice_with_other", "free_text", "form"}:
            return None

        request_id = payload.get("request_id")
        source = payload.get("source")
        question = payload.get("question")
        context = payload.get("context")
        clarification_type = str(payload.get("clarification_type") or "missing_info").strip() or "missing_info"
        raw_options = payload.get("options")
        if not (isinstance(request_id, str) and request_id):
            return None
        if not (isinstance(source, str) and source):
            return None
        if not (isinstance(question, str) and question):
            return None

        if not haier_mode:
            if not isinstance(raw_options, list) or not raw_options or len(raw_options) > MAX_CARD_OPTIONS:
                return None

            labels: list[str] = []
            option_ids: list[str] = []
            for index, raw in enumerate(raw_options, start=1):
                if not isinstance(raw, dict):
                    return None
                label = raw.get("label")
                if not (isinstance(label, str) and label):
                    return None
                option_id = raw.get("id")
                if not (isinstance(option_id, str) and option_id):
                    option_id = f"option-{index}"
                labels.append(label)
                option_ids.append(option_id)

            return cls(
                request_id=request_id,
                source=source,
                question=question,
                options=tuple(labels),
                option_ids=tuple(option_ids),
                callback_token=secrets.token_urlsafe(32),
                context=context if isinstance(context, str) and context.strip() else None,
                clarification_type=clarification_type,
            )

        # Haier Card Schema 2.0 mode: supports choice_with_other, free_text, and form,
        # pairing quick-pick option buttons (up to HAIER_MAX_CARD_OPTIONS) with a custom text input form.
        haier_labels: list[str] = []
        haier_option_ids: list[str] = []
        overflow_labels: list[str] = []
        field_hints: list[str] = []
        placeholder_hint: str | None = None

        if input_mode == "choice_with_other" and isinstance(raw_options, list):
            for index, raw in enumerate(raw_options, start=1):
                if not isinstance(raw, dict):
                    continue
                label = raw.get("label")
                if not (isinstance(label, str) and label.strip()):
                    continue
                clean_label = label.strip()
                option_id = raw.get("id")
                if not (isinstance(option_id, str) and option_id.strip()):
                    option_id = f"option-{index}"
                if len(haier_labels) < HAIER_MAX_CARD_OPTIONS:
                    haier_labels.append(clean_label)
                    haier_option_ids.append(option_id.strip())
                else:
                    overflow_labels.append(clean_label)
        elif input_mode == "form":
            raw_fields = payload.get("fields")
            if isinstance(raw_fields, list):
                select_fields = [
                    f
                    for f in raw_fields
                    if isinstance(f, dict)
                    and f.get("type") in {"select", "multi_select"}
                    and isinstance(f.get("options"), list)
                    and f.get("options")
                ]
                # Surface quick-pick buttons when there is a single select field
                if len(select_fields) == 1 and select_fields[0].get("type") == "select":
                    for index, raw in enumerate(select_fields[0].get("options") or [], start=1):
                        if not isinstance(raw, dict):
                            continue
                        label = raw.get("label")
                        if not (isinstance(label, str) and label.strip()):
                            continue
                        clean_label = label.strip()
                        option_id = raw.get("id")
                        if not (isinstance(option_id, str) and option_id.strip()):
                            option_id = f"option-{index}"
                        if len(haier_labels) < HAIER_MAX_CARD_OPTIONS:
                            haier_labels.append(clean_label)
                            haier_option_ids.append(option_id.strip())
                        else:
                            overflow_labels.append(clean_label)

                for f in raw_fields:
                    if not isinstance(f, dict):
                        continue
                    f_label = str(f.get("label") or f.get("name") or "").strip()
                    f_placeholder = str(f.get("placeholder") or "").strip()
                    f_opts = [
                        str(o.get("label")).strip()
                        for o in (f.get("options") or [])
                        if isinstance(o, dict) and isinstance(o.get("label"), str) and o.get("label").strip()
                    ]
                    if placeholder_hint is None and f_placeholder:
                        placeholder_hint = f_placeholder[:120]
                    if f_label:
                        hint_line = f"**{f_label}**"
                        if f_opts and len(select_fields) != 1:
                            hint_line += f"（可选：{' / '.join(f_opts[:8])}）"
                        elif f_placeholder:
                            hint_line += f"（{f_placeholder}）"
                        field_hints.append(hint_line)

        return cls(
            request_id=request_id,
            source=source,
            question=question,
            options=tuple(haier_labels),
            option_ids=tuple(haier_option_ids),
            callback_token=secrets.token_urlsafe(32),
            context=context if isinstance(context, str) and context.strip() else None,
            clarification_type=clarification_type,
            allow_custom_input=True,
            placeholder=placeholder_hint,
            overflow_options=tuple(overflow_labels),
            form_field_hints=tuple(field_hints),
        )


def build_button_card(request: ClarificationCardRequest) -> str:
    """Render the clarification as a Feishu interactive card with one button per option."""
    # Imported here because feishu.py imports this module, and the markdown rewrite
    # lives beside the card it was written for.
    from app.channels.feishu import _card_markdown

    content = f"{request.context}\n\n{request.question}" if request.context else request.question
    content = _card_markdown(content)
    card = {
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {"title": {"tag": "plain_text", "content": "需要你的选择"}},
        "elements": [
            {"tag": "markdown", "content": content},
            {
                "tag": "action",
                "actions": [
                    {
                        "tag": "button",
                        "text": {"tag": "plain_text", "content": label},
                        "type": "primary" if index == 1 else "default",
                        "value": {
                            "callback_token": request.callback_token,
                            "option_id": option_id,
                            "option_value": label,
                        },
                    }
                    for index, (option_id, label) in enumerate(zip(request.option_ids, request.options), start=1)
                ],
            },
        ],
    }
    return json.dumps(card, ensure_ascii=False)


class PendingCardRegistry:
    """Process-local table of unanswered button cards, keyed by callback token.

    Consumption is one-time: a resolved (or expired) entry is removed before
    the caller acts on it, so replays see "unknown" and fail closed.
    """

    def __init__(self, *, ttl_seconds: float = PENDING_CARD_TTL_SECONDS, max_entries: int = 1000) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be positive")
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._entries: dict[str, PendingCardEntry] = {}
        self._lock = threading.Lock()

    def register(
        self,
        *,
        callback_token: str,
        request_id: str,
        source: str,
        thread_id: str,
        chat_id: str,
        originator_open_id: str,
        options: tuple[str, ...],
        option_ids: tuple[str, ...],
        card_message_id: str | None = None,
        topic_id: str | None = None,
        connection_id: str | None = None,
        owner_user_id: str | None = None,
        allow_custom_input: bool = False,
        question: str = "",
        chat_type: str | None = None,
    ) -> None:
        entry: PendingCardEntry = {
            "request_id": request_id,
            "source": source,
            "thread_id": thread_id,
            "chat_id": chat_id,
            "originator_open_id": originator_open_id,
            "options": options,
            "option_ids": option_ids,
            "created_at": time.time(),
            "card_message_id": card_message_id,
            "topic_id": topic_id,
            "connection_id": connection_id,
            "owner_user_id": owner_user_id,
            "allow_custom_input": bool(allow_custom_input),
            "question": question,
            "chat_type": chat_type,
        }
        with self._lock:
            expired = [token for token, pending in self._entries.items() if entry["created_at"] - pending["created_at"] > self._ttl_seconds]
            for token in expired:
                del self._entries[token]
            if callback_token in self._entries:
                raise ValueError("A pending card already owns this callback token")
            if len(self._entries) >= self._max_entries:
                del self._entries[next(iter(self._entries))]
            self._entries[callback_token] = entry

    def consume_if_originator(
        self,
        callback_token: str,
        operator_open_id: str,
        *,
        option_id: str,
        option_value: str,
        now: float | None = None,
    ) -> tuple[PendingCardEntry | None, str | None]:
        """Atomically validate a click and consume the entry on success.

        Returns ``(entry, None)`` for the originator clicking a registered
        option; ``(None, "not_originator")`` for anyone else (entry kept — the
        real originator may still click); ``(None, "unknown")`` for unknown or
        expired tokens (entry dropped) and for option ID/value pairs the registry
        never issued (entry kept — the card payload itself is not trusted).
        """
        with self._lock:
            entry = self._entries.get(callback_token)
            if entry is None:
                return None, "unknown"
            created_at = entry.get("created_at")
            now = time.time() if now is None else now
            if not isinstance(created_at, (int, float)) or now - created_at > self._ttl_seconds:
                del self._entries[callback_token]
                logger.info("[Feishu] pending card request expired: request_id=%s", entry["request_id"])
                return None, "unknown"
            if entry.get("originator_open_id") != operator_open_id:
                return None, "not_originator"
            if (option_id, option_value) not in zip(entry["option_ids"], entry["options"]):
                return None, "unknown"
            del self._entries[callback_token]
            return entry, None

    def consume_custom_if_originator(
        self,
        callback_token: str,
        operator_open_id: str,
        *,
        custom_value: str,
        now: float | None = None,
    ) -> tuple[PendingCardEntry | None, str | None]:
        """Atomically validate a custom-input submission and consume the entry on success.

        Empty input or non-originator attempts leave the entry intact so the
        originator can still submit valid text or click an option button.
        """
        with self._lock:
            entry = self._entries.get(callback_token)
            if entry is None:
                return None, "unknown"
            created_at = entry.get("created_at")
            now = time.time() if now is None else now
            if not isinstance(created_at, (int, float)) or now - created_at > self._ttl_seconds:
                del self._entries[callback_token]
                logger.info("[Feishu] pending card request expired: request_id=%s", entry["request_id"])
                return None, "unknown"
            if entry.get("originator_open_id") != operator_open_id:
                return None, "not_originator"
            if not entry.get("allow_custom_input"):
                return None, "custom_not_allowed"
            if not isinstance(custom_value, str) or not custom_value.strip():
                return None, "empty_input"
            del self._entries[callback_token]
            return entry, None

    def discard_card(self, chat_id: str, originator_open_id: str, card_message_id: str) -> None:
        """Retire a card answered through the accepted plain-text path."""
        with self._lock:
            tokens = [token for token, entry in self._entries.items() if (entry["chat_id"], entry["originator_open_id"], entry["card_message_id"]) == (chat_id, originator_open_id, card_message_id)]
            for token in tokens:
                del self._entries[token]

    def discard_thread(self, thread_id: str) -> int:
        """Retire all pending cards registered for a given thread."""
        with self._lock:
            tokens = [token for token, entry in self._entries.items() if entry.get("thread_id") == thread_id]
            for token in tokens:
                del self._entries[token]
            return len(tokens)

    def prune_expired(self, now: float | None = None) -> int:
        """Prune all expired entries from the registry and return the count."""
        now = time.time() if now is None else now
        with self._lock:
            expired = [token for token, pending in self._entries.items() if now - pending.get("created_at", 0) > self._ttl_seconds]
            for token in expired:
                del self._entries[token]
            return len(expired)

    def get_pending_entry(self, callback_token: str) -> PendingCardEntry | None:
        """Read-only lookup of a pending entry without consuming it.

        .. note::

            The lookup does **not** check the entry's TTL.  An expired-but-not-
            yet-pruned entry is still reported as pending.  Callers that need
            strict freshness should call :meth:`prune_expired` first or compare
            ``created_at`` themselves.
        """
        with self._lock:
            entry = self._entries.get(callback_token)
            return cast(PendingCardEntry, dict(entry)) if entry is not None else None

    def __len__(self) -> int:
        """Return the number of tracked pending cards."""
        with self._lock:
            return len(self._entries)
