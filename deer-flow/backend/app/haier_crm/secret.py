"""零持久化 SecretToken 不可序列化凭证封装、明文防呆检测与全局日志脱敏模块。

严格落实《战略用户商机智能分析》（``SKILL.md`` 第 2.1 节）安全红线：
海尔政企 CRM 个人单点登录 Bearer Token、飞书自建应用密钥（``FEISHU_APP_SECRET``）、企业统一身份认证应用密钥
（``HAIER_IAM_CLIENT_SECRET`` / ``HAIER_SSO_CLIENT_SECRET``）以及大模型网关访问密钥（``AI_API_KEY`` /
``LLM_API_KEY`` / ``OPENAI_API_KEY``）严禁出现在任何日志正文、格式化参数或异常堆栈中；个人 Bearer Token
仅允许驻留于进程运行内存中，严禁任何形式的序列化、落盘（配置文件/数据库/Checkpoint）或聊天回显。
"""

from __future__ import annotations

import hmac
import logging
import os
import re
import threading
import traceback
from collections.abc import Callable
from typing import Any

REDACTED_TOKEN_PLACEHOLDER = "[REDACTED_HAIER_TOKEN]"
_SECRET_REPR = "SecretToken(***REDACTED***)"

# 匹配以 eyJ（即 `{"` 的 Base64URL 前缀）开头的三段式 JWT 令牌。
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b"
)

# 匹配 `Authorization: Bearer <token>` 或独立的 `Bearer <token>`，同时忽略文档中的尖括号占位符。
_AUTH_BEARER_HEADER_RE = re.compile(
    r"(?i)\b(Authorization\s*:\s*)Bearer\s+[A-Za-z0-9._~+/=-]{8,}"
)
_BEARER_TOKEN_RE = re.compile(
    r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"
)
_PLAINTEXT_BEARER_GUARD_RE = re.compile(
    r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"
)

_RUNTIME_SECRET_ENV_KEYS: tuple[str, ...] = (
    "FEISHU_APP_SECRET",
    "HAIER_IAM_CLIENT_SECRET",
    "HAIER_SSO_CLIENT_SECRET",
    "AI_API_KEY",
    "LLM_API_KEY",
    "OPENAI_API_KEY",
)


class SecretToken:
    """不可序列化的内存态敏感凭证值对象。

    底层真实 Token 保存在私有闭包中而非普通字符串属性，从而杜绝通过 ``vars()``、
    ``__dict__``、``repr()``、``str()``、``format()``、``pickle`` 或 ``json.dumps()``
    意外泄露原始凭证字节。
    """

    __slots__ = ("_getter",)

    def __init__(self, raw_value: str) -> None:
        if not isinstance(raw_value, str) or not raw_value:
            raise ValueError("SecretToken 需要非空字符串凭证")
        secret_copy = str(raw_value)
        self._getter: Callable[[], str] = lambda _v=secret_copy: _v

    def get_secret_value(self) -> str:
        """返回原始凭证字符串（不含 ``Bearer `` 前缀），仅供底层 HTTP 传输层使用。"""
        return self._getter()

    def as_bearer_header(self) -> str:
        """返回 ``Bearer <token>`` 格式的 HTTP ``Authorization`` 请求头值。"""
        return f"Bearer {self._getter()}"

    def __str__(self) -> str:
        return _SECRET_REPR

    def __repr__(self) -> str:
        return _SECRET_REPR

    def __format__(self, format_spec: str) -> str:
        return _SECRET_REPR

    def __bytes__(self) -> bytes:
        raise TypeError("禁止对 SecretToken 进行字节序列化")

    def __reduce__(self) -> Any:
        raise TypeError("禁止对 SecretToken 进行 pickle 序列化")

    def __reduce_ex__(self, protocol: Any) -> Any:
        raise TypeError("禁止对 SecretToken 进行 pickle 序列化")

    def __getstate__(self) -> Any:
        raise TypeError("禁止读取 SecretToken 序列化状态")

    def __setstate__(self, state: Any) -> None:
        raise TypeError("禁止恢复 SecretToken 序列化状态")

    def __copy__(self) -> Any:
        raise TypeError("禁止浅拷贝 SecretToken")

    def __deepcopy__(self, memo: Any) -> Any:
        raise TypeError("禁止深拷贝 SecretToken")

    def __bool__(self) -> bool:
        return bool(self._getter())

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SecretToken):
            return False
        return hmac.compare_digest(self._getter(), other._getter())

    __hash__ = None  # type: ignore[assignment]


def contains_plaintext_token(text: str) -> bool:
    """检测输入文本中是否包含误粘贴的明文 ``Bearer`` 令牌或三段式 JWT。

    由飞书接入层 ``PlaintextTokenGuard`` 在写日志、持久化及送入大模型之前调用；
    检测过程绝不记录原始输入内容。
    """
    if not isinstance(text, str) or not text:
        return False
    if _JWT_RE.search(text):
        return True
    if _PLAINTEXT_BEARER_GUARD_RE.search(text):
        return True
    return False


def _active_runtime_secrets() -> tuple[str, ...]:
    """动态读取当前运行环境中配置的非空飞书应用密钥、海尔 IAM 密钥与大模型密钥（忽略模板与离线占位符）。"""
    secrets_found: list[str] = []
    for env_key in _RUNTIME_SECRET_ENV_KEYS:
        raw = os.getenv(env_key, "").strip()
        if len(raw) < 6:
            continue
        if raw.startswith("<") and raw.endswith(">"):
            continue
        if raw.startswith("sk-offline-placeholder"):
            continue
        # 忽略 .env.example 中的纯 x 占位符（如 xxxxxxxxxxxxxxxx 或 sk-xxxxxxxx）
        stripped_prefix = raw[3:] if raw.lower().startswith("sk-") else raw
        if stripped_prefix and set(stripped_prefix.lower()) == {"x"}:
            continue
        secrets_found.append(raw)
    return tuple(secrets_found)


def redact_sensitive_text(text: str) -> str:
    """将文本中的 ``Bearer`` 令牌、三段式 JWT 以及运行期飞书/IAM/模型网关密钥统一脱敏为 ``[REDACTED_HAIER_TOKEN]``。"""
    if not isinstance(text, str) or not text:
        return text
    redacted = _AUTH_BEARER_HEADER_RE.sub(rf"\1{REDACTED_TOKEN_PLACEHOLDER}", text)
    redacted = _BEARER_TOKEN_RE.sub(REDACTED_TOKEN_PLACEHOLDER, redacted)
    redacted = _JWT_RE.sub(REDACTED_TOKEN_PLACEHOLDER, redacted)
    for runtime_secret in _active_runtime_secrets():
        if runtime_secret in redacted:
            redacted = redacted.replace(runtime_secret, REDACTED_TOKEN_PLACEHOLDER)
    return redacted


def _scrub_arg(value: Any) -> Any:
    """递归清洗日志格式化参数中的敏感凭证，同时保留数值类型以免破坏 ``%d`` 等占位符。"""
    if isinstance(value, SecretToken):
        return _SECRET_REPR
    if isinstance(value, str):
        return redact_sensitive_text(value)
    if isinstance(value, BaseException):
        return redact_sensitive_text(str(value))
    if isinstance(value, tuple):
        return tuple(_scrub_arg(item) for item in value)
    if isinstance(value, list):
        return [_scrub_arg(item) for item in value]
    if isinstance(value, dict):
        return {k: _scrub_arg(v) for k, v in value.items()}
    return value


class SensitiveTokenRedactionFilter(logging.Filter):
    """全局日志脱敏过滤器：自动抹除日志正文、格式化参数及异常堆栈中的海尔个人凭证、飞书密钥与模型密钥。"""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, SecretToken):
            record.msg = _SECRET_REPR
        elif isinstance(record.msg, str):
            record.msg = redact_sensitive_text(record.msg)
        elif record.msg is not None and not record.args:
            record.msg = redact_sensitive_text(str(record.msg))

        if record.args:
            if isinstance(record.args, dict):
                record.args = {k: _scrub_arg(v) for k, v in record.args.items()}
            elif isinstance(record.args, tuple):
                record.args = tuple(_scrub_arg(item) for item in record.args)
            else:
                record.args = (_scrub_arg(record.args),)

        if record.exc_info and isinstance(record.exc_info, tuple) and len(record.exc_info) == 3:
            formatted = "".join(traceback.format_exception(*record.exc_info)).rstrip("\n")
            record.exc_text = redact_sensitive_text(formatted)
            record.exc_info = None
        elif isinstance(record.exc_text, str) and record.exc_text:
            record.exc_text = redact_sensitive_text(record.exc_text)

        return True


_REDACTION_LOCK = threading.Lock()
_REDACTION_FILTER = SensitiveTokenRedactionFilter()
_RECORD_FACTORY_INSTALLED = False
_TARGET_LOGGER_NAMES = (
    "",
    "lark",
    "lark_oapi",
    "httpx",
    "httpcore",
    "mcp",
    "deerflow",
    "app",
)


def _attach_filter_once(target: Any) -> None:
    filters = getattr(target, "filters", None)
    if isinstance(filters, list) and any(isinstance(f, SensitiveTokenRedactionFilter) for f in filters):
        return
    target.addFilter(_REDACTION_FILTER)


def install_log_redaction() -> None:
    """幂等安装全局日志脱敏工厂与过滤器，并将 ``httpx``/``httpcore`` 日志级别钳制为 ``WARNING`` 及以上。

    由于 Python ``logging`` 在子 Logger 直接挂载新 Handler 时不会触发父 Logger 的 ``Filter``，
    此处同步包装 ``logging.setLogRecordFactory``，确保进程内创建的每一条 ``LogRecord``
    在构造阶段即完成敏感凭证、飞书密钥、应用密钥与模型网关密钥脱敏。
    """
    global _RECORD_FACTORY_INSTALLED
    with _REDACTION_LOCK:
        if not _RECORD_FACTORY_INSTALLED:
            previous_factory = logging.getLogRecordFactory()

            def _redacting_log_record_factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
                record = previous_factory(*args, **kwargs)
                _REDACTION_FILTER.filter(record)
                return record

            logging.setLogRecordFactory(_redacting_log_record_factory)
            _RECORD_FACTORY_INSTALLED = True

        for name in _TARGET_LOGGER_NAMES:
            target_logger = logging.getLogger(name) if name else logging.getLogger()
            _attach_filter_once(target_logger)
            for handler in list(getattr(target_logger, "handlers", ())):
                _attach_filter_once(handler)

        for noisy_http_logger in ("httpx", "httpcore"):
            http_logger = logging.getLogger(noisy_http_logger)
            if http_logger.level == logging.NOTSET or http_logger.level < logging.WARNING:
                http_logger.setLevel(logging.WARNING)
