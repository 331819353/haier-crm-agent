"""按会话 ``thread_id`` 严格隔离的进程内实时运行日志总线（``ThreadExecutionLogBus``）。

在单进程异步网关（``--workers 1``）内，将智能体执行期产生的真实技术日志（``[llm]`` 模型推理、
``[tool]`` 工具调用入参与耗时、``[mcp]`` 政企 CRM Streamable-HTTP 握手与返回字节/记录数、
``[cn_search]`` 国内多搜索引擎并发请求状态与海外拦截统计、``[cn_fetch]`` 网页抓取编码与字节数）
按 ``thread_id`` 实时推送至飞书流式卡片订阅队列：

1. **零预置假阶段**：仅传输运行期实际发生的事件、真实参数、真实 HTTP 状态码、字节数与毫秒耗时。
2. **全量敏感凭证脱敏**：所有日志入队前强制经过 :func:`redact_sensitive_text` 脱敏并折叠换行符。
3. **跨线程与跨事件循环安全**：支持从主事件循环协程及 ``ThreadPoolExecutor`` 并发工作线程安全发射，
   有界队列（默认 256 条）满载时自动淘汰最旧日志，绝不反向阻塞工具网络执行。
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
import re
import threading
from typing import Any
from zoneinfo import ZoneInfo

from app.haier_crm.secret import redact_sensitive_text

DEFAULT_LIVE_LOG_QUEUE_MAXSIZE = 256
DEFAULT_LIVE_LOG_MAX_MESSAGE_CHARS = 320

# 当前协程或子线程绑定的会话 thread_id 上下文变量（asyncio.create_task 与 copy_context 自动继承）。
current_haier_thread_id: ContextVar[str | None] = ContextVar(
    "haier_crm_current_thread_id",
    default=None,
)

_WHITESPACE_LINE_RE = re.compile(r"[\r\n\t]+")


@contextmanager
def bind_haier_thread_id(thread_id: str | None) -> Iterator[None]:
    """在当前协程或线程上下文中绑定活跃的 DeerFlow 会话 ``thread_id``。"""
    cleaned = thread_id.strip() if isinstance(thread_id, str) and thread_id.strip() else None
    token = current_haier_thread_id.set(cleaned)
    try:
        yield
    finally:
        current_haier_thread_id.reset(token)


# 兼容大小写拼写别名
bind_haier_Log_thread_id = bind_haier_thread_id


def _extract_thread_id_from_mapping(mapping: Any) -> str | None:
    if not isinstance(mapping, Mapping):
        return None
    direct = mapping.get("thread_id")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    for sub_key in ("configurable", "context", "metadata"):
        sub = mapping.get(sub_key)
        if isinstance(sub, Mapping):
            val = sub.get("thread_id")
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def _extract_thread_id_from_runtime(runtime: Any) -> str | None:
    if runtime is None:
        return None
    if isinstance(runtime, Mapping):
        found = _extract_thread_id_from_mapping(runtime)
        if found:
            return found
    for attr in ("context", "config"):
        sub = getattr(runtime, attr, None)
        found = _extract_thread_id_from_mapping(sub)
        if found:
            return found
    return None


def resolve_active_haier_thread_id(
    thread_id: str | None = None,
    *,
    runtime: Any | None = None,
    config: Any | None = None,
) -> str | None:
    """按确定性优先级解析当前智能体执行上下文所属的 ``thread_id``。

    解析优先级：
    1. 显式传入的 ``thread_id`` 参数；
    2. ``current_haier_thread_id`` ``ContextVar``；
    3. 显式传入的 ``runtime``（``runtime.context`` / ``runtime.config``）或 ``config``；
    4. LangGraph 环境态 ``langgraph.runtime.get_runtime()``；
    5. LangGraph 环境态 ``langgraph.config.get_config()``（``configurable.thread_id``）。
    """
    if isinstance(thread_id, str) and thread_id.strip():
        return thread_id.strip()

    ctx_tid = current_haier_thread_id.get()
    if isinstance(ctx_tid, str) and ctx_tid.strip():
        return ctx_tid.strip()

    from_runtime = _extract_thread_id_from_runtime(runtime)
    if from_runtime:
        return from_runtime

    from_config = _extract_thread_id_from_mapping(config)
    if from_config:
        return from_config

    try:
        from langgraph.runtime import get_runtime

        ambient_rt = get_runtime()
        from_ambient_rt = _extract_thread_id_from_runtime(ambient_rt)
        if from_ambient_rt:
            return from_ambient_rt
    except Exception:
        pass

    try:
        from langgraph.config import get_config

        ambient_cfg = get_config()
        from_ambient_cfg = _extract_thread_id_from_mapping(ambient_cfg)
        if from_ambient_cfg:
            return from_ambient_cfg
    except Exception:
        pass

    return None


def format_live_log_timestamp(epoch_seconds: float | None = None) -> str:
    """格式化本地时区（默认 ``Asia/Shanghai``）墙钟时间戳 ``[HH:MM:SS]``。"""
    tz_name = os.getenv("DEER_FLOW_DATE_TIMEZONE", "Asia/Shanghai").strip() or "Asia/Shanghai"
    try:
        tz = ZoneInfo(tz_name)
    except Exception:
        tz = None

    if epoch_seconds is not None:
        dt_utc = datetime.fromtimestamp(epoch_seconds, tz=timezone.utc)
        dt_local = dt_utc.astimezone(tz) if tz is not None else dt_utc.astimezone()
    else:
        dt_now = datetime.now(timezone.utc)
        dt_local = dt_now.astimezone(tz) if tz is not None else dt_now.astimezone()
    return dt_local.strftime("[%H:%M:%S]")


def sanitize_live_log_message(
    raw_message: Any,
    *,
    max_chars: int = DEFAULT_LIVE_LOG_MAX_MESSAGE_CHARS,
) -> str:
    """将日志正文清洗为单行文本、替换三反引号围栏并执行全量敏感凭证脱敏。"""
    text = "" if raw_message is None else str(raw_message)
    single_line = _WHITESPACE_LINE_RE.sub(" ", text).strip()
    # 防止原始返回片段中包含 ``` 提前闭合飞书卡片的 ```text 代码块
    single_line = single_line.replace("```", "'''")
    redacted = redact_sensitive_text(single_line)
    if max_chars > 16 and len(redacted) > max_chars:
        redacted = redacted[: max_chars - 3].rstrip() + "..."
    return redacted


def format_compact_tool_args(args: Any, *, max_chars: int = 180) -> str:
    """将工具调用入参序列化为紧凑单行 JSON 并执行敏感凭证脱敏。"""
    if args is None or args == {} or args == "":
        return "{}"
    if isinstance(args, str):
        raw = args.strip() or "{}"
    else:
        try:
            raw = json.dumps(args, ensure_ascii=False, separators=(",", ":"), default=str)
        except Exception:
            raw = str(args)
    return sanitize_live_log_message(raw, max_chars=max_chars)


def _sanitize_live_log_meta(raw_meta: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """对结构化日志元数据中的所有文本字段递归执行敏感凭证脱敏，确保零明文凭证入队。"""
    if not isinstance(raw_meta, Mapping) or not raw_meta:
        return None

    def _scrub(val: Any) -> Any:
        if isinstance(val, str):
            return sanitize_live_log_message(val, max_chars=240)
        if isinstance(val, (int, float, bool)) or val is None:
            return val
        if isinstance(val, (list, tuple)):
            return [_scrub(item) for item in list(val)[:20]]
        if isinstance(val, Mapping):
            return {str(k): _scrub(v) for k, v in list(val.items())[:20]}
        return sanitize_live_log_message(str(val), max_chars=180)

    return {str(k): _scrub(v) for k, v in raw_meta.items()}


@dataclass(frozen=True, slots=True)
class LiveLogEvent:
    """单条真实运行期执行日志事件（同时携带技术文本与可选结构化业务语义元数据）。"""

    timestamp: str
    tag: str
    message: str
    formatted: str
    seq: int
    thread_id: str = ""
    tool_call_id: str | None = None
    tool_name: str | None = None
    phase: str | None = None
    meta: dict[str, Any] | None = None


@dataclass(slots=True)
class _SubscriberSlot:
    queue: asyncio.Queue[LiveLogEvent]
    loop: asyncio.AbstractEventLoop | None


def _enqueue_drop_oldest(queue: asyncio.Queue[LiveLogEvent], event: LiveLogEvent) -> None:
    """在绑定的事件循环线程内执行非阻塞入队；若队列已满则丢弃最旧一条日志。"""
    while queue.full():
        try:
            queue.get_nowait()
        except asyncio.QueueEmpty:
            break
    try:
        queue.put_nowait(event)
    except asyncio.QueueFull:
        pass


class ThreadExecutionLogBus:
    """按 ``thread_id`` 路由隔离的进程内存态实时执行日志发布/订阅总线。"""

    def __init__(
        self,
        *,
        max_queue_size: int = DEFAULT_LIVE_LOG_QUEUE_MAXSIZE,
        max_message_chars: int = DEFAULT_LIVE_LOG_MAX_MESSAGE_CHARS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if max_queue_size < 1:
            raise ValueError("max_queue_size 必须大于等于 1")
        self._max_queue_size = int(max_queue_size)
        self._max_message_chars = int(max_message_chars)
        self._clock = clock
        self._lock = threading.RLock()
        self._seq = 0
        self._subscribers: dict[str, list[_SubscriberSlot]] = {}

    def subscribe(self, thread_id: str) -> asyncio.Queue[LiveLogEvent]:
        """订阅指定会话 ``thread_id`` 的实时运行日志流并返回专属有界异步队列。"""
        if not isinstance(thread_id, str) or not thread_id.strip():
            raise ValueError("thread_id 必须为非空字符串")
        tid = thread_id.strip()
        try:
            running_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        queue: asyncio.Queue[LiveLogEvent] = asyncio.Queue(maxsize=self._max_queue_size)
        slot = _SubscriberSlot(queue=queue, loop=running_loop)
        with self._lock:
            self._subscribers.setdefault(tid, []).append(slot)
        return queue

    def unsubscribe(self, thread_id: str, queue: asyncio.Queue[LiveLogEvent]) -> None:
        """解除指定会话 ``thread_id`` 的队列订阅（幂等安全）。"""
        if not isinstance(thread_id, str) or not thread_id.strip():
            return
        tid = thread_id.strip()
        with self._lock:
            slots = self._subscribers.get(tid)
            if not slots:
                return
            remaining = [s for s in slots if s.queue is not queue]
            if remaining:
                self._subscribers[tid] = remaining
            else:
                self._subscribers.pop(tid, None)

    def subscriber_count(self, thread_id: str | None = None) -> int:
        """返回指定 ``thread_id``（或全局）当前活跃的日志订阅队列数量。"""
        with self._lock:
            if thread_id is not None:
                return len(self._subscribers.get(thread_id.strip(), ()))
            return sum(len(v) for v in self._subscribers.values())

    def emit(
        self,
        tag: str,
        message: str,
        *,
        thread_id: str | None = None,
        runtime: Any | None = None,
        config: Any | None = None,
        tool_call_id: str | None = None,
        tool_name: str | None = None,
        phase: str | None = None,
        meta: Mapping[str, Any] | None = None,
    ) -> LiveLogEvent | None:
        """向当前或指定 ``thread_id`` 的所有订阅者广播一条经脱敏的真实运行日志。

        若当前无活跃 ``thread_id`` 或该 ``thread_id`` 无任何订阅者，则零开销静默丢弃并返回 ``None``。
        """
        resolved_tid = resolve_active_haier_thread_id(thread_id, runtime=runtime, config=config)
        if not resolved_tid:
            return None

        cleaned_tag = re.sub(r"[\s\[\]]+", "", str(tag or "")).strip() or "agent"
        cleaned_msg = sanitize_live_log_message(message, max_chars=self._max_message_chars)
        if not cleaned_msg:
            return None

        with self._lock:
            slots = list(self._subscribers.get(resolved_tid, ()))
            if not slots:
                return None
            self._seq += 1
            seq = self._seq

        epoch = self._clock() if self._clock is not None else None
        ts = format_live_log_timestamp(epoch)
        formatted = f"{ts} [{cleaned_tag}] {cleaned_msg}"
        event = LiveLogEvent(
            timestamp=ts,
            tag=cleaned_tag,
            message=cleaned_msg,
            formatted=formatted,
            seq=seq,
            thread_id=resolved_tid,
            tool_call_id=tool_call_id.strip() if isinstance(tool_call_id, str) and tool_call_id.strip() else None,
            tool_name=tool_name.strip() if isinstance(tool_name, str) and tool_name.strip() else None,
            phase=phase.strip() if isinstance(phase, str) and phase.strip() else None,
            meta=_sanitize_live_log_meta(meta),
        )

        try:
            caller_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            caller_loop = None

        for slot in slots:
            target_loop = slot.loop
            if target_loop is not None:
                if target_loop.is_closed():
                    continue
                if caller_loop is target_loop:
                    _enqueue_drop_oldest(slot.queue, event)
                else:
                    try:
                        target_loop.call_soon_threadsafe(_enqueue_drop_oldest, slot.queue, event)
                    except RuntimeError:
                        continue
            else:
                _enqueue_drop_oldest(slot.queue, event)

        return event

    def clear(self) -> None:
        """清空所有会话订阅槽位（供单元测试重置隔离状态使用）。"""
        with self._lock:
            self._subscribers.clear()


_BUS_SINGLETON_LOCK = threading.Lock()
_LIVE_LOG_BUS: ThreadExecutionLogBus | None = None


def get_live_log_bus() -> ThreadExecutionLogBus:
    """获取进程级单例 :class:`ThreadExecutionLogBus`。"""
    global _LIVE_LOG_BUS
    if _LIVE_LOG_BUS is None:
        with _BUS_SINGLETON_LOCK:
            if _LIVE_LOG_BUS is None:
                _LIVE_LOG_BUS = ThreadExecutionLogBus()
    return _LIVE_LOG_BUS


def emit_live_log(
    tag: str,
    message: str,
    *,
    thread_id: str | None = None,
    runtime: Any | None = None,
    config: Any | None = None,
    tool_call_id: str | None = None,
    tool_name: str | None = None,
    phase: str | None = None,
    meta: Mapping[str, Any] | None = None,
) -> LiveLogEvent | None:
    """安全发射一条真实运行日志（吞吐内部异常，确保日志探针绝不影响主业务链路）。"""
    try:
        return get_live_log_bus().emit(
            tag,
            message,
            thread_id=thread_id,
            runtime=runtime,
            config=config,
            tool_call_id=tool_call_id,
            tool_name=tool_name,
            phase=phase,
            meta=meta,
        )
    except Exception:
        return None
