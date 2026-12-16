"""飞书咨询台账。只记录通过鉴权和去重的提问，以及终版卡片中可见的答复。"""

from __future__ import annotations

import asyncio
import logging
import os
import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from zoneinfo import ZoneInfo

from sqlalchemy import BigInteger, Boolean, Column, DateTime, Identity, Index, Integer, MetaData, Table, Text, UniqueConstraint, func, select, text, update
from sqlalchemy.dialects.postgresql import insert

from app.channels.message_bus import HUMAN_INPUT_RESPONSE_METADATA_KEY, RESOLVED_FROM_PENDING_CLARIFICATION_METADATA_KEY, InboundMessage, OutboundMessage
from app.haier_crm.secret import contains_plaintext_token, redact_sensitive_text
from deerflow.persistence.engine import get_session_factory

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from deerflow.config.database_config import DatabaseConfig

logger = logging.getLogger(__name__)
# 只在站内消息总线上传递行号和失败标记，不把问答原文放进运行配置、日志或回调。
RECORD_ID = "_feishu_consultation_id"
RUN_FAILED = "_feishu_run_failed"
_CREDENTIAL = re.compile(
    r"""(?ix)(?P<key>\b(?:access_token|refresh_token|id_token|token|api[_-]?key|password|client_secret|ticket|authorization|cookie)\b|[?&](?:code|state)|密码)"""
    r"""["']?\s*[:=：]\s*(?:"[^"\n]*"|'[^'\n]*'|[^\s&，；]+)"""
)


def _safe_text(value: str) -> str:
    """沿用凭证脱敏规则，额外移除用户粘贴的登录参数和 PostgreSQL 不支持的字符。"""
    clean = redact_sensitive_text(value).replace("\x00", "").encode("utf-8", "replace").decode()
    password = os.environ.get("DATABASE_PASSWORD")
    if password:
        clean = clean.replace(password, "[已隐藏]")
    return _CREDENTIAL.sub(r"\g<key>=[已隐藏]", clean)


class ConsultationStore:
    """使用网关已有连接池和明确限定的项目表，不向通用 DeerFlow ORM 注册业务表。"""

    def __init__(self, sessions: async_sessionmaker[AsyncSession], schema: str, zone: ZoneInfo) -> None:
        """按部署配置绑定时区和完整表名，避免搜索路径回退到 public。"""
        if not schema or schema in {"public", "information_schema"} or schema.startswith("pg_"):
            raise ValueError("需要独立的项目 Schema")
        self.sessions = sessions
        self.zone = zone
        self.table = Table(
            "feishurobot_consultations",
            MetaData(schema=schema),
            Column("id", BigInteger, Identity(), primary_key=True),
            Column("chat_id", Text, nullable=False),
            Column("message_id", Text, nullable=False),
            Column("sender_id", Text, nullable=False),
            Column("sender_name", Text),
            Column("chat_type", Text, nullable=False),
            Column("is_followup", Boolean, nullable=False),
            Column("question", Text, nullable=False),
            Column("asked_at", DateTime(timezone=True), nullable=False),
            Column("status", Text, nullable=False),
            Column("reply", Text),
            Column("finished_at", DateTime(timezone=True)),
            Column("thread_id", Text),
            Column("card_count", Integer),
            Column("steps", Integer),
            UniqueConstraint("chat_id", "message_id", "sender_id"),
            Index("feishurobot_consultations_time", "asked_at", "id"),
            Index("feishurobot_consultations_sender_time", "sender_id", "asked_at"),
        )

    async def prepare(self) -> None:
        """仅在已连接的项目 PostgreSQL 内串行检查并创建私有表与索引，多个进程启动时可重复执行。"""
        async with self.sessions.begin() as session:
            connection = await session.connection()
            if connection.dialect.name != "postgresql" or await session.scalar(select(func.current_schema())) != self.table.schema:
                raise RuntimeError("飞书咨询监控数据库或 Schema 不匹配")
            await session.execute(text("SELECT pg_advisory_xact_lock(hashtext(current_schema()), hashtext('feishurobot_consultations'))"))
            await connection.run_sync(self.table.create, checkfirst=True)

    async def begin(self, msg: InboundMessage) -> None:
        """按飞书会话、消息和发言人幂等登记。只允许重试未完成或失败的记录，保留首次提问时间。"""
        if not msg.thread_ts or not msg.user_id or not msg.text.strip() or contains_plaintext_token(msg.text):
            return
        metadata = msg.metadata
        kind = metadata.get("chat_type")
        stmt = insert(self.table).values(
            chat_id=msg.chat_id,
            message_id=msg.thread_ts,
            sender_id=msg.user_id,
            sender_name=_safe_text(metadata.get("sender_name") or "")[:128] or None,
            chat_type="p2p" if kind == "p2p" else ("group" if kind else "unknown"),
            is_followup=bool(metadata.get(RESOLVED_FROM_PENDING_CLARIFICATION_METADATA_KEY) or metadata.get(HUMAN_INPUT_RESPONSE_METADATA_KEY)),
            question=_safe_text(msg.text),
            asked_at=datetime.fromtimestamp(msg.created_at, UTC),
            status="pending",
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=["chat_id", "message_id", "sender_id"],
            set_={"status": "pending", "finished_at": None, "reply": None, "card_count": None, "steps": None, "thread_id": None},
            where=self.table.c.status.in_(("pending", "failed", "undelivered")),
        ).returning(self.table.c.id)
        async with self.sessions.begin() as session:
            row_id = await session.scalar(stmt)
        if row_id is not None:
            metadata[RECORD_ID] = row_id

    async def finish(self, msg: OutboundMessage, *, reply: str | None, status: str, cards: int, steps: int | None) -> None:
        """只更新同一条咨询，保留发送确认时间和已成功发送的卡片数，迟到的失败不能覆盖成功。"""
        c = self.table.c
        stmt = (
            update(self.table)
            .where(c.id == msg.metadata[RECORD_ID], c.chat_id == msg.chat_id, c.message_id == msg.thread_ts, c.status.not_in(("answered", "clarifying")))
            .values(
                status=status,
                reply=_safe_text(reply) if reply else None,
                finished_at=datetime.now(UTC),
                thread_id=msg.thread_id or None,
                card_count=cards,
                steps=steps,
            )
        )
        async with self.sessions.begin() as session:
            await session.execute(stmt)


# 网关与通道共用进程及数据库连接池。此处只保存当前生命周期内的表定义，不缓存问答。
store: ConsultationStore | None = None


async def initialize(database: DatabaseConfig) -> None:
    """在通道启动前校验持久化配置。监控不可用时保留原机器人服务，查询接口单独报告故障。"""
    global store
    store = None
    try:
        sessions = get_session_factory()
        if database.backend != "postgres" or sessions is None:
            raise RuntimeError("咨询监控需要项目 PostgreSQL 连接")
        zone = await asyncio.to_thread(ZoneInfo, os.getenv("DEER_FLOW_DATE_TIMEZONE") or "Asia/Shanghai")
        candidate = ConsultationStore(sessions, database.postgres_schema, zone)
        async with asyncio.timeout(8):
            await candidate.prepare()
        store = candidate
    except Exception as exc:
        logger.error("飞书咨询监控初始化失败 (%s)", type(exc).__name__)


async def record_question(msg: InboundMessage) -> None:
    """限时登记真实入站问题，监控库异常不会阻止业务处理，也不输出带参数的异常详情。"""
    if store is None:
        return
    try:
        async with asyncio.timeout(2):
            await store.begin(msg)
    except Exception as exc:
        logger.warning("飞书咨询登记失败 (%s)", type(exc).__name__)


async def record_delivery(msg: OutboundMessage, *, cards: list[str], delivered: int, success: bool) -> None:
    """在飞书重试结束后提取已确认卡片的可见文字。跳过进度帧，绝不保存按钮令牌或未送出的答案。"""
    if store is None or not msg.is_final or not msg.metadata.get(RECORD_ID):
        return
    try:
        from app.channels.feishu_haier import HAIER_WORK_LOG_SUMMARY_METADATA_KEY, extract_card_v2_text
        from app.channels.message_bus import PENDING_CLARIFICATION_METADATA_KEY

        status = "answered"
        if not success:
            status = "undelivered"
        elif msg.metadata.get(RUN_FAILED) or msg.text.strip() == "(No response from agent)":
            status = "failed"
        elif msg.metadata.get(PENDING_CLARIFICATION_METADATA_KEY):
            status = "clarifying"
        summary = msg.metadata.get(HAIER_WORK_LOG_SUMMARY_METADATA_KEY)
        steps = summary.get("steps") if isinstance(summary, dict) else None
        reply = "\n\n".join(extract_card_v2_text(card, include_choices=True) for card in cards[:delivered])
        async with asyncio.timeout(2):
            await store.finish(msg, reply=reply, status=status, cards=delivered, steps=steps)
    except Exception as exc:
        logger.warning("飞书咨询结果登记失败 (%s)", type(exc).__name__)
