"""进程内存态个人海尔单点登录凭证保险箱、待续跑商机查询暂存池与协程上下文绑定模块。

所有凭证严格按飞书发言人 ``open_id``（``sender_open_id``）索引隔离，自动绑定 JWT ``exp``
与最大存活时长上限，在用户发送 ``/logout`` 或远端返回 HTTP 401 时立即从内存物理擦除，
绝不写入磁盘、SQLite/Postgres 数据库、配置文件或 LangGraph Checkpoint。
"""

from __future__ import annotations

import base64
import json
import math
import os
import secrets
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from app.haier_crm.secret import SecretToken
from deerflow.mcp.headers import illegal_header_value_reason

DEFAULT_TOKEN_TTL_SECONDS = 20 * 3600  # 非 JWT / IAM 令牌默认内存存活 20 小时
MAX_TOKEN_TTL_SECONDS = 20 * 3600  # 内存凭证最长存活 20 小时硬上限
DEFAULT_PENDING_QUERY_TTL_SECONDS = 600.0  # 待认证挂起查询默认保留 10 分钟

# 脱离 LangGraph ToolNode 运行时（如独立异步调用或单元测试）的协程级飞书用户标识上下文变量。
current_feishu_open_id: ContextVar[str | None] = ContextVar(
    "haier_crm_current_feishu_open_id",
    default=None,
)


@contextmanager
def bind_feishu_open_id(open_id: str | None) -> Iterator[None]:
    """在当前代码块/协程上下文中临时绑定飞书发言人 ``open_id``。"""
    cleaned = open_id.strip() if isinstance(open_id, str) and open_id.strip() else None
    token = current_feishu_open_id.set(cleaned)
    try:
        yield
    finally:
        current_feishu_open_id.reset(token)


def resolve_active_feishu_open_id(runtime: Any | None = None) -> str | None:
    """从本轮运行上下文解析实际发言人，绝不使用群组会话归属人。"""
    return resolve_feishu_request(runtime)[0]


def resolve_feishu_request(runtime: Any | None = None) -> tuple[str | None, str | None]:
    """严格解析当前轮次实际发言人的飞书 ``open_id``，绝不回退至群聊共享会话归属人。

    解析优先级：
    1. 显式传入的 *runtime* ``context["feishu_open_id"]`` 或 ``context["channel_user_id"]``
    2. 当前协程的 ``langgraph.runtime.get_runtime().context``
    3. ``current_feishu_open_id`` ContextVar（用于直接工具调用与单元测试）

    严禁读取跨轮次持久化的 ``configurable`` 或通道全局 ``owner_user_id``，从而确保群聊同一话题下
    不同成员追问时 100% 使用各自本人的海尔凭证。
    """
    candidates: list[Any] = []
    if runtime is not None:
        candidates.append(getattr(runtime, "context", None))
        if isinstance(runtime, Mapping):
            candidates.append(runtime)

    try:
        from langgraph.runtime import get_runtime

        ambient = get_runtime()
        if ambient is not None:
            candidates.append(getattr(ambient, "context", None))
    except Exception:
        pass

    for ctx in candidates:
        if not isinstance(ctx, Mapping):
            continue
        for key in ("feishu_open_id", "channel_user_id"):
            val = ctx.get(key)
            if isinstance(val, str) and val.strip():
                message_id = ctx.get("channel_message_id")
                return val.strip(), message_id.strip() if isinstance(message_id, str) and message_id.strip() else None

    ctx_var_val = current_feishu_open_id.get()
    if isinstance(ctx_var_val, str) and ctx_var_val.strip():
        return ctx_var_val.strip(), None
    return None, None


@dataclass(frozen=True, slots=True, eq=False)
class ExpirationNotice:
    """失效提醒仅携带原问题编号和清理时限，以对象身份区分同一用户的不同登录。"""

    message_id: str | None
    deadline: float


@dataclass(frozen=True, slots=True)
class TokenMetadata:
    """凭证存入内存保险箱后返回的脱敏生命周期元数据。"""

    expires_at: float
    ttl_seconds: int


def _env_positive_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if not raw:
        return default
    try:
        parsed = int(raw.strip())
        return parsed if parsed > 0 else default
    except ValueError:
        return default


def _extract_jwt_exp(token: str) -> float | None:
    """在内存中解析三段式 JWT 载荷并提取 ``exp`` 过期时间戳（绝不记录任何声明字段）。"""
    parts = token.split(".")
    if len(parts) != 3 or not all(parts):
        return None
    payload_segment = parts[1]
    # 排除包含非 Base64URL/Base64 字符的伪分段令牌。
    if not all(c.isalnum() or c in "-_+/" or c == "=" for c in payload_segment):
        return None
    padding = "=" * (-len(payload_segment) % 4)
    try:
        decoded = base64.urlsafe_b64decode((payload_segment + padding).encode("ascii"))
        payload = json.loads(decoded.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict) or "exp" not in payload:
        return None
    exp_val = payload["exp"]
    if isinstance(exp_val, bool) or not isinstance(exp_val, (int, float)):
        raise ValueError("JWT 'exp' 声明格式非法")
    exp_float = float(exp_val)
    if not math.isfinite(exp_float):
        raise ValueError("JWT 'exp' 声明不是有限数值")
    return exp_float


def normalize_bearer_token(raw_token: str) -> str:
    """剥离首尾空白与可选的 ``Bearer `` 前缀，并校验 HTTP 请求头合法性。

    若凭证为空或包含非法字符，抛出不含任何原始凭证内容的 ``ValueError``。
    """
    if not isinstance(raw_token, str):
        raise ValueError("Token 必须为字符串")
    cleaned = raw_token.strip()
    if cleaned[:7].lower() == "bearer ":
        cleaned = cleaned[7:].strip()
    elif cleaned.lower() == "bearer":
        cleaned = ""
    if not cleaned:
        raise ValueError("Token 不能为空")

    reason = illegal_header_value_reason(cleaned) or illegal_header_value_reason(f"Bearer {cleaned}")
    if reason is not None:
        raise ValueError(f"Token 包含非法 HTTP 请求头字符（{reason}）")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("Token 内部不能包含空白或控制字符")
    return cleaned


class InMemoryTokenVault:
    """按飞书 ``open_id`` 严格隔离的进程内零持久化内存凭证保险箱。"""

    def __init__(
        self,
        *,
        default_ttl_seconds: int | None = None,
        max_ttl_seconds: int | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._default_ttl_seconds = (
            default_ttl_seconds
            if default_ttl_seconds is not None and default_ttl_seconds > 0
            else _env_positive_int("HAIER_TOKEN_DEFAULT_TTL_SECONDS", DEFAULT_TOKEN_TTL_SECONDS)
        )
        self._max_ttl_seconds = (
            max_ttl_seconds
            if max_ttl_seconds is not None and max_ttl_seconds > 0
            else _env_positive_int("HAIER_TOKEN_MAX_TTL_SECONDS", MAX_TOKEN_TTL_SECONDS)
        )
        self._clock = clock
        self._lock = threading.RLock()
        self._entries: dict[str, tuple[SecretToken, float]] = {}
        # 通知只保留接收人和一次性标记。不同登录周期使用不同对象，不延长凭证生命周期。
        self._pending_expirations: dict[str, ExpirationNotice] = {}

    @property
    def default_ttl_seconds(self) -> int:
        """返回当前配置的默认内存凭证存活秒数（默认 20 小时 = 72000 秒）。"""
        return self._default_ttl_seconds

    @property
    def max_ttl_seconds(self) -> int:
        """返回当前配置的内存凭证最大存活秒数上限（默认 20 小时 = 72000 秒）。"""
        return self._max_ttl_seconds

    def put(
        self,
        open_id: str,
        raw_token: str,
        *,
        ttl_seconds: int | float | None = None,
    ) -> TokenMetadata:
        """校验并将 *raw_token* 封装为 ``SecretToken`` 存入 *open_id* 专属内存槽位。"""
        if not isinstance(open_id, str) or not open_id.strip():
            raise ValueError("open_id 必须为非空字符串")
        normalized_open_id = open_id.strip()
        cleaned_token = normalize_bearer_token(raw_token)

        now = float(self._clock())
        expires_at = now + min(self._default_ttl_seconds, self._max_ttl_seconds)
        jwt_exp = _extract_jwt_exp(cleaned_token)
        if jwt_exp is not None:
            if jwt_exp <= now:
                raise ValueError("该凭证已过期（JWT exp 早于当前时间）")
            expires_at = min(expires_at, jwt_exp)
        if ttl_seconds is not None:
            lifetime = float(ttl_seconds)
            if not math.isfinite(lifetime) or lifetime <= 0:
                raise ValueError("ttl_seconds 必须为正数")
            expires_at = min(expires_at, now + lifetime)

        remaining_ttl = max(1, int(math.ceil(expires_at - now)))
        secret = SecretToken(cleaned_token)

        with self._lock:
            self._pending_expirations.pop(normalized_open_id, None)
            self._entries[normalized_open_id] = (secret, expires_at)

        return TokenMetadata(expires_at=expires_at, ttl_seconds=remaining_ttl)

    def get_secret(self, open_id: str, *, message_id: str | None = None) -> SecretToken | None:
        """读取 *open_id* 当前有效的 ``SecretToken``；若未认证或已过期则返回 ``None``。"""
        if not isinstance(open_id, str) or not open_id.strip():
            return None
        normalized_open_id = open_id.strip()
        now = float(self._clock())
        with self._lock:
            entry = self._entries.get(normalized_open_id)
            if entry is None:
                return None
            secret, expires_at = entry
            if now >= expires_at:
                self._expire_locked(normalized_open_id, message_id)
                return None
            return secret

    # 兼容架构设计文档中的别名方法。
    get_valid_token = get_secret

    def get_status(self, open_id: str) -> dict[str, Any]:
        """返回供 ``/status`` 状态卡片展示的脱敏认证状态字典（绝不回显 Token 内容）。"""
        if not isinstance(open_id, str) or not open_id.strip():
            return {"authenticated": False, "remaining_seconds": 0, "expires_at": None}
        normalized_open_id = open_id.strip()
        now = float(self._clock())
        with self._lock:
            entry = self._entries.get(normalized_open_id)
            if entry is None:
                return {"authenticated": False, "remaining_seconds": 0, "expires_at": None}
            _, expires_at = entry
            if now >= expires_at:
                self._expire_locked(normalized_open_id)
                return {"authenticated": False, "remaining_seconds": 0, "expires_at": None}
            remaining = max(0, int(expires_at - now))
            return {
                "authenticated": True,
                "remaining_seconds": remaining,
                "expires_at": expires_at,
            }

    def _expire_locked(self, open_id: str, message_id: str | None = None) -> None:
        """持锁清除失效会话并登记一次原会话通知，读取时发现超期与后台清理共用这一路径。"""
        if self._entries.pop(open_id, None) is not None:
            self._pending_expirations[open_id] = ExpirationNotice(message_id, self._clock() + DEFAULT_PENDING_QUERY_TTL_SECONDS)

    def invalidate(self, open_id: str, rejected: SecretToken, message_id: str | None = None) -> bool:
        """只吊销服务端拒绝的那次登录，防止并发旧请求的 401 误删重新登录的凭证。"""
        with self._lock:
            entry = self._entries.get(open_id)
            if entry is None or entry[0] is not rejected:
                return False
            self._expire_locked(open_id, message_id)
            return True

    def pending_expirations(self) -> dict[str, ExpirationNotice]:
        """清理闲置用户的过期会话，向飞书通道返回待提醒用户和标记的快照。"""
        with self._lock:
            now = self._clock()
            self._purge_expired_locked(now)
            for uid, notice in list(self._pending_expirations.items()):
                if now >= notice.deadline:
                    del self._pending_expirations[uid]
            return self._pending_expirations.copy()

    def claim_expiration(self, open_id: str, marker: ExpirationNotice | None = None) -> bool:
        """发送前原子认领提醒。已登录、已注销或已通过查询门禁提醒的用户跳过旧通知。"""
        with self._lock:
            if marker is not None and self._pending_expirations.get(open_id) is not marker:
                return False
            return self._pending_expirations.pop(open_id, None) is not None

    def revoke(self, open_id: str) -> bool:
        """用户主动注销时取消未发送的提醒，同时清除当前凭证。"""
        if not isinstance(open_id, str) or not open_id.strip():
            return False
        normalized_open_id = open_id.strip()
        with self._lock:
            self._pending_expirations.pop(normalized_open_id, None)
            return self._entries.pop(normalized_open_id, None) is not None

    def purge_expired(self) -> int:
        """清理所有已过期的内存凭证并返回清理数量。"""
        now = float(self._clock())
        with self._lock:
            return self._purge_expired_locked(now)

    def _purge_expired_locked(self, now: float) -> int:
        """持锁收集超时用户，统一移除凭证并登记登录提醒。"""
        expired_keys = [uid for uid, (_, exp) in self._entries.items() if now >= exp]
        for uid in expired_keys:
            self._expire_locked(uid)
        return len(expired_keys)

    def clear(self) -> None:
        """清空进程内存中的所有用户凭证。"""
        with self._lock:
            self._entries.clear()
            self._pending_expirations.clear()

    def __len__(self) -> int:
        self.purge_expired()
        with self._lock:
            return len(self._entries)


@dataclass(slots=True)
class _PendingQueryEntry:
    request_id: str
    open_id: str
    payload: dict[str, Any]
    expires_at: float


class PendingQueryStore:
    """纯内存待续跑查询暂存池：保存因未认证而挂起的商机查询，在用户完成认证后自动恢复执行。"""

    def __init__(
        self,
        *,
        ttl_seconds: float = DEFAULT_PENDING_QUERY_TTL_SECONDS,
        max_entries: int = 1024,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds 必须为正数")
        if max_entries < 1:
            raise ValueError("max_entries 必须大于等于 1")
        self._ttl_seconds = float(ttl_seconds)
        self._max_entries = max_entries
        self._clock = clock
        self._lock = threading.RLock()
        self._entries: dict[str, _PendingQueryEntry] = {}

    def put(self, open_id: str, payload: dict[str, Any]) -> str:
        """暂存绑定至 *open_id* 的查询上下文并返回一次性 ``pending_request_id``。"""
        if not isinstance(open_id, str) or not open_id.strip():
            raise ValueError("open_id 必须为非空字符串")
        if not isinstance(payload, dict):
            raise ValueError("payload 必须为字典")
        normalized_open_id = open_id.strip()
        now = float(self._clock())
        request_id = secrets.token_urlsafe(24)

        with self._lock:
            self._purge_expired_locked(now)
            while len(self._entries) >= self._max_entries:
                oldest_key = next(iter(self._entries))
                del self._entries[oldest_key]
            self._entries[request_id] = _PendingQueryEntry(
                request_id=request_id,
                open_id=normalized_open_id,
                payload=dict(payload),
                expires_at=now + self._ttl_seconds,
            )
        return request_id

    def pending_chat_id(self, pending_request_id: str, expected_open_id: str) -> str | None:
        """先定位登录回调所属的聊天，等待该聊天的切换完成后再通过 pop 校验并消费。"""
        with self._lock:
            entry = self._entries.get(pending_request_id)
            if entry is None or entry.open_id != expected_open_id or self._clock() >= entry.expires_at:
                return None
            chat_id = entry.payload.get("chat_id")
            return chat_id if isinstance(chat_id, str) and chat_id else None

    def pop(self, pending_request_id: str, expected_open_id: str) -> dict[str, Any] | None:
        """原子校验归属人与有效期并取出挂起查询。

        若群内其他成员误触/提交不属于自己的 *pending_request_id*，返回 ``None`` 且绝不误删原发起人的记录。
        """
        if not isinstance(pending_request_id, str) or not pending_request_id.strip():
            return None
        if not isinstance(expected_open_id, str) or not expected_open_id.strip():
            return None
        req_id = pending_request_id.strip()
        exp_uid = expected_open_id.strip()
        now = float(self._clock())

        with self._lock:
            entry = self._entries.get(req_id)
            if entry is None:
                return None
            if now >= entry.expires_at:
                self._entries.pop(req_id, None)
                return None
            if entry.open_id != exp_uid:
                return None
            self._entries.pop(req_id, None)
            return dict(entry.payload)

    def latest_request_id(self, open_id: str, chat_id: str) -> str | None:
        """刷新登录链接时只关联同一用户在同一会话的最近挂起问题，完成认证前不消费它。"""
        with self._lock:
            self._purge_expired_locked(self._clock())
            for entry in reversed(self._entries.values()):
                if entry.open_id == open_id and entry.payload.get("chat_id") == chat_id:
                    return entry.request_id
        return None

    def discard_conversation(self, chat_id: str, connection_id: str | None) -> None:
        """在与登录回调取件相同的锁内撤销旧探讨的挂起问题，保留其他群组、连接及个人登录态。"""
        with self._lock:
            stale = [
                key for key, entry in self._entries.items()
                if entry.payload.get("chat_id") == chat_id and entry.payload.get("connection_id") == connection_id
            ]
            for key in stale:
                del self._entries[key]

    def _purge_expired_locked(self, now: float) -> int:
        expired = [k for k, v in self._entries.items() if now >= v.expires_at]
        for k in expired:
            self._entries.pop(k, None)
        return len(expired)

    def clear(self) -> None:
        """清空所有内存态挂起查询。"""
        with self._lock:
            self._entries.clear()

    def __len__(self) -> int:
        now = float(self._clock())
        with self._lock:
            self._purge_expired_locked(now)
            return len(self._entries)


_SINGLETON_LOCK = threading.Lock()
_TOKEN_VAULT: InMemoryTokenVault | None = None
_PENDING_QUERY_STORE: PendingQueryStore | None = None


def get_token_vault() -> InMemoryTokenVault:
    """获取进程级单例 ``InMemoryTokenVault`` 实例。"""
    global _TOKEN_VAULT
    if _TOKEN_VAULT is None:
        with _SINGLETON_LOCK:
            if _TOKEN_VAULT is None:
                _TOKEN_VAULT = InMemoryTokenVault()
    return _TOKEN_VAULT


def get_pending_query_store() -> PendingQueryStore:
    """获取进程级单例 ``PendingQueryStore`` 实例。"""
    global _PENDING_QUERY_STORE
    if _PENDING_QUERY_STORE is None:
        with _SINGLETON_LOCK:
            if _PENDING_QUERY_STORE is None:
                _PENDING_QUERY_STORE = PendingQueryStore()
    return _PENDING_QUERY_STORE
