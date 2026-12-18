"""Shared command definitions used by all channel implementations.

Keeping the authoritative command set in one place ensures that channel
parsers (e.g. Feishu) and the ChannelManager dispatcher stay in sync
automatically — adding or removing a command here is the single edit
required.
"""

from __future__ import annotations

from typing import Literal

FEISHU_TASK_COMMAND = "/task"
FEISHU_TASK_START_SUBCOMMAND = "start"

HaierFeishuCommandKind = Literal["new", "auth", "logout", "status", "compact", "help"]

HAIER_FEISHU_NEW_SESSION_COMMANDS: frozenset[str] = frozenset(
    {
        "/new",
        "/reset",
        "新建",
        "新建会话",
        "新商机",
        "新探讨",
        "开启新的探讨",
        # 兼容输入法转换后的完整口令，所有回复仍使用简体中文。
        "\u958b\u555f新的探\u8a0e",
        "开启新商机分析",
    }
)

HAIER_FEISHU_AUTH_COMMANDS: frozenset[str] = frozenset(
    {
        "/auth",
        "绑定凭证",
        "更新token",
        "更新凭证",
        "登录",
    }
)

HAIER_FEISHU_LOGOUT_COMMANDS: frozenset[str] = frozenset(
    {
        "/logout",
        "退出登录",
        "注销凭证",
        "清除凭证",
    }
)

HAIER_FEISHU_STATUS_COMMANDS: frozenset[str] = frozenset(
    {
        "/status",
        "状态",
    }
)

HAIER_FEISHU_COMPACT_COMMANDS: frozenset[str] = frozenset(
    {
        "/compact",
        "压缩上下文",
        "压缩会话",
    }
)

HAIER_FEISHU_HELP_COMMANDS: frozenset[str] = frozenset(
    {
        "/help",
        "帮助",
    }
)

KNOWN_CHANNEL_COMMANDS: frozenset[str] = frozenset(
    {
        "/agent",
        "/bootstrap",
        "/goal",
        "/new",
        "/status",
        "/models",
        "/model",
        "/memory",
        "/help",
    }
)


def _is_leading_mention_token(token: str) -> bool:
    """Return whether *token* looks like a platform bot/user mention.

    Group chats often require ``@bot`` before the message is delivered. Slack
    and Discord strip those tokens before connect parsing; Feishu / DingTalk
    leave them in the text (``@_user_1``, ``@bot``, ``<@id>``). Treat them as
    transport noise only when they lead the message so
    ``@bot /connect <code>`` still binds.
    """
    if not token:
        return False
    # Slack / Discord style: <@U123> or <@!U123> or <@U123|name>
    if token.startswith("<@") and token.endswith(">"):
        return True
    # Feishu / DingTalk / generic: @_user_1, @bot, @nickname
    if token.startswith("@") and len(token) > 1:
        return True
    return False


def strip_leading_mentions(text: str) -> str:
    """Drop leading platform mention tokens (``@bot``, ``<@id>``) so a group-chat
    ``@bot /goal`` reads as ``/goal`` for command classification and dispatch.

    A mention must be flush at the start (no preceding whitespace), mirroring the
    "a control command must be at position 0" rule in :func:`is_known_channel_command`:
    text with a leading space or no leading mention is returned unchanged, so
    ``" /new"`` stays a non-command. Whitespace is otherwise preserved (unlike
    :func:`extract_connect_code`, which is deliberately whitespace-lenient for the
    bind path). Channels that resolve their own bot id (Slack/Discord) strip only
    the bot's mention upstream; this is for adapters that leave the mention in the
    text and cannot tell the bot's mention from another user's (Feishu/DingTalk).
    """
    remainder = text
    while True:
        parts = remainder.split(maxsplit=1)
        if not parts or remainder[0].isspace() or not _is_leading_mention_token(parts[0]):
            break
        remainder = parts[1] if len(parts) > 1 else ""
    return remainder


def extract_connect_code(text: str) -> str | None:
    """Extract the one-time channel binding code from a connect command.

    Accepts a leading platform mention so group ``@bot /connect <code>``
    messages bind the same way as bare ``/connect <code>`` (Slack/Discord
    already strip mentions before calling this helper).
    """
    parts = text.strip().split()
    index = 0
    while index < len(parts) and _is_leading_mention_token(parts[index]):
        index += 1
    if index + 1 >= len(parts):
        return None
    command = parts[index].lower()
    if command == "/connect":
        return parts[index + 1]
    return None


def is_known_channel_command(text: str) -> bool:
    """Return whether text starts with a registered channel control command."""
    if not text.startswith("/"):
        return False
    return text.split(maxsplit=1)[0].lower() in KNOWN_CHANNEL_COMMANDS


def is_feishu_task_command(text: str) -> bool:
    """Return whether text starts with the Feishu ``/task start`` control command."""
    if not text.startswith("/"):
        return False
    parts = text.split(maxsplit=2)
    return len(parts) >= 2 and parts[0].lower() == FEISHU_TASK_COMMAND and parts[1].lower() == FEISHU_TASK_START_SUBCOMMAND


def classify_haier_feishu_command(text: str) -> HaierFeishuCommandKind | None:
    """识别海尔政企 CRM 飞书会话与凭证控制指令（支持斜杠指令及精确中文口令）。

    自动剥离群聊前导 `@机器人` 提及标记；中文口令要求整句精确匹配，防止将
    “帮助分析山东重工”或“新商机 SJ2026001 研判”等正常业务提问误判为控制指令。
    """
    if not isinstance(text, str):
        return None
    stripped = strip_leading_mentions(text.strip()).strip()
    if not stripped:
        return None
    lowered = stripped.lower()

    if stripped.startswith("/"):
        head = lowered.split(maxsplit=1)[0]
        if head in {"/new", "/reset"}:
            return "new"
        if head == "/auth":
            return "auth"
        if head == "/logout":
            return "logout"
        if head == "/status":
            return "status"
        if head == "/compact":
            return "compact"
        if head == "/help":
            return "help"
        return None

    if lowered in HAIER_FEISHU_NEW_SESSION_COMMANDS:
        return "new"
    if lowered in HAIER_FEISHU_AUTH_COMMANDS:
        return "auth"
    if lowered in HAIER_FEISHU_LOGOUT_COMMANDS:
        return "logout"
    if lowered in HAIER_FEISHU_STATUS_COMMANDS:
        return "status"
    if lowered in HAIER_FEISHU_COMPACT_COMMANDS:
        return "compact"
    if lowered in HAIER_FEISHU_HELP_COMMANDS:
        return "help"
    return None
