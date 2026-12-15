"""海尔政企 CRM 大模型上下文精准计量、四级渐进式自动压缩、动态窗口自学习与超限自愈引擎。

彻底根治大模型上下文超限（Context Window Overflow / HTTP 400 `context_length_exceeded`）的五大核心机制：
1. **零阻塞中文/JSON 精准 Token 计量（消除 LangChain `len/4` 在中文场景 3～4 倍低估盲区）**：
   - 优先复用进程已预热的内存态 ``tiktoken``（``cl100k_base``）分词器（绝不在事件循环触发网络下载或磁盘阻塞），
     并叠加中文 CJK 字符与 JSON 结构字节校准下界，全量计入 ``system_message``、绑定 ``tools`` Schema、
     消息正文、``tool_calls`` 参数及 ``reasoning_content``。
2. **模型网关真实上下文窗口动态自学习（Learned Provider Window Registry）**：
   - 支持 ``HAIER_LLM_CONTEXT_WINDOW`` 显式配置；同时一旦远端网关（如 ``modelapi.haier.net``）首次在报错中披露真实
     ``maximum context length``（例如配置声明 128k 但网关实例实际为 64k 或 32k），立即线程安全地记忆该真实上限，
     后续全进程请求自动按真实窗口前置压缩，不再重复撞墙。
3. **动态输出预算（``max_tokens``）余量自适应钳制**：
   - OpenAI/vLLM/DeepSeek 兼容网关普遍校验 ``prompt_tokens + max_tokens <= context_window``；当输入 Token 逼近窗口时，
     自动按剩余窗口安全钳制单次请求的 ``max_tokens``，避免因固定预留 ``12288`` 输出额度导致本可容纳的请求被网关拒绝。
4. **四级无损结构渐进式请求自动压缩（同时覆盖跨轮次多轮追问与单轮重度工具调用）**：
   - **第 1 级（历史轮次工具输出摘要化）**：优先压缩历史轮次的 ``ToolMessage``，完整保留政企CRM-MCP快照日期/统计头与公开信源渠道名/可信度元数据。
   - **第 2 级（历史旧轮次成组折叠淘汰）**：按 ``AIMessage(tool_calls)+ToolMessage`` 原子配对淘汰最早历史轮次，并自动提炼注入
     ``[历史多轮研讨自动压缩摘要]``，兼顾「一话题一会话」多人连续追问记忆与窗口安全。
   - **第 3 级（当前轮次长工具结果渐进压缩与旧批次折叠）**：当单轮 15 次工具调用（大型集团数百条商机 + 多篇长网页）本身超出窗口时，
     从旧到新分档压缩本轮 ``ToolMessage``（3600 -> 1400 -> 520 -> 260 字符），必要时折叠本轮最早已完成工具批次并保留已查证摘要（防重复死循环调用），严格维持 ``tool_call_id`` 成对合法。
   - **第 4 级（极端超长单条用户输入安全首尾截断）**：即便用户单次粘贴十余万字超长文本，也自动在请求副本中二分截取首尾核心内容以适配窗口。
5. **全网关错误格式识别与多轮渐进应急自愈重试**：
   - 覆盖 OpenAI、DeepSeek、新旧版 vLLM、SGLang、OneAPI、DashScope、MindIE 及中文企业模型网关（含 HTTP 400/413/422 及网关包装的 500 上下文超限错误）。
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import threading
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage

from deerflow.agents.middlewares.context_window import parse_provider_limit, parse_provider_usage
from deerflow.agents.middlewares.message_utils import is_genuine_user_message
from deerflow.agents.middlewares.tool_call_args import without_response_chain_id

logger = logging.getLogger(__name__)

DEFAULT_FALLBACK_CONTEXT_WINDOW = 128_000
DEFAULT_INPUT_SAFETY_RATIO = 0.86
DEFAULT_PRE_LLM_TOKEN_THRESHOLD = 52_000
DEFAULT_STATE_COMPACT_TRIGGER_TOKENS = 14_000
DEFAULT_STATE_COMPACT_TARGET_TOKENS = 9_200
DEFAULT_STATE_COMPACT_TRIGGER_MESSAGES = 14
DEFAULT_STATE_COMPACT_MAX_KEPT_MESSAGES = 11
DEFAULT_MANUAL_DETERMINISTIC_FASTPATH_TOKENS = 20_000
DEFAULT_MANUAL_DETERMINISTIC_FASTPATH_MESSAGES = 28
MIN_REPORT_OUTPUT_RESERVE_TOKENS = 4_096
MIN_TOOL_STEP_OUTPUT_RESERVE_TOKENS = 2_048
MIN_EMERGENCY_OUTPUT_TOKENS = 1_024

_HAIER_COMPACT_NOTE_KEY = "haier_auto_compaction_note"
_FRAMEWORK_NON_USER_NAMES: frozenset[str] = frozenset(
    {
        "summary",
        "progress_hint",
        "loop_warning",
        "budget_warning",
        "todo_reminder",
    }
)

_CJK_AND_FULLWIDTH_RE = re.compile(r"[\u2e80-\u9fff\uf900-\ufaff\uff00-\uffef\u3000-\u303f]")

_HAIER_OVERFLOW_CODES: frozenset[str] = frozenset(
    {
        "context_length_exceeded",
        "context_overflow",
        "context_limit_exceeded",
        "model_context_window_exceeded",
        "prompt_too_long",
        "input_too_long",
        "invalid_prompt_length",
        "max_tokens_exceeded",
        "token_limit_exceeded",
        "tokens_exceeded",
        "request_too_large",
        "string_above_max_length",
    }
)

_HAIER_OVERFLOW_PHRASES: tuple[str, ...] = (
    "maximum context length",
    "context window of",
    "context length exceeded",
    "model's context length is",
    "longer than the model's context length",
    "maximum input length",
    "prompt is too long",
    "input length exceeds",
    "range of input length should be",
    "exceeds the context window",
    "exceeds maximum context",
    "exceeded maximum context",
    "exceeds the model's maximum",
    "exceed max",
    "exceeds max",
    "payload too large",
    "entity too large",
    "too many tokens",
    "reduce the length of the messages",
    "reduce the length of the input",
    "max_model_len",
    "max_seq_len",
    "max_position_embeddings",
    "超出上下文",
    "超出最大上下文",
    "上下文长度超",
    "上下文超限",
    "超过最大上下文",
    "超过上下文",
    "超过模型最大",
    "输入长度超",
    "长度超限",
    "输入token超",
    "token超限",
    "token数超",
    "最大token限制",
    "请求内容过长",
)

_LEARNED_WINDOW_LOCK = threading.Lock()
_LEARNED_CONTEXT_WINDOWS: dict[str, int] = {}


@dataclass(frozen=True, slots=True)
class CompactionOutcome:
    """单次请求上下文预算校验与自动压缩结果元数据。"""

    request: Any
    compacted: bool
    clamped_max_tokens: int | None
    original_tokens: int
    final_tokens: int
    effective_window: int
    target_input_budget: int
    stages_applied: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class StateCompactionOutcome:
    """存量超大 Thread 持久化状态（``state['messages']``）零阻塞主动压缩结果元数据。"""

    messages: list[BaseMessage]
    summary_text: str | None
    compacted: bool
    original_tokens: int
    final_tokens: int
    original_message_count: int
    final_message_count: int
    removed_message_count: int
    stages_applied: tuple[str, ...] = ()


def reset_learned_provider_context_windows() -> None:
    """清空进程内已学习的模型网关真实上下文窗口缓存（供单元测试隔离使用）。"""
    with _LEARNED_WINDOW_LOCK:
        _LEARNED_CONTEXT_WINDOWS.clear()


def record_learned_provider_context_window(model_label: str, provider_limit: int) -> int | None:
    """线程安全地记录模型网关报错中披露的真实最大上下文窗口（取已观测到的最小正整数上限）。"""
    if not isinstance(provider_limit, int) or isinstance(provider_limit, bool) or provider_limit < 256:
        return None
    key = (model_label or "default").strip().lower() or "default"
    with _LEARNED_WINDOW_LOCK:
        existing = _LEARNED_CONTEXT_WINDOWS.get(key)
        effective = min(existing, provider_limit) if existing is not None else provider_limit
        _LEARNED_CONTEXT_WINDOWS[key] = effective
        return effective


def get_learned_provider_context_window(model_label: str) -> int | None:
    key = (model_label or "default").strip().lower() or "default"
    with _LEARNED_WINDOW_LOCK:
        return _LEARNED_CONTEXT_WINDOWS.get(key)


def _get_warmed_tiktoken_encoding() -> Any | None:
    """仅当进程内存已预热 ``cl100k_base`` 时零 I/O 读取实例；绝不发起阻塞式网络下载或磁盘加载。"""
    try:
        from deerflow.agents.memory.backends.deermem.deermem.core.prompt import (
            _TIKTOKEN_ENCODING_LOADING,
            _TIKTOKEN_ENCODING_MISSING,
            _tiktoken_encoding_cache,
        )

        cached = _tiktoken_encoding_cache.get("cl100k_base", _TIKTOKEN_ENCODING_MISSING)
        if cached is _TIKTOKEN_ENCODING_MISSING or cached is _TIKTOKEN_ENCODING_LOADING or isinstance(cached, tuple):
            return None
        if hasattr(cached, "encode"):
            return cached
    except Exception:
        return None
    return None


def estimate_text_tokens(text: str) -> int:
    """零阻塞高精度估算中英文混合文本与 JSON 载荷在 DeepSeek/OpenAI 分词器下的 Token 数。

    同时结合已预热内存 ``cl100k_base`` BPE 计数（×1.08 DeepSeek 安全系数）与纯 Python CJK/JSON 密度下界，
    确保离线内网环境与高密度中文商机台账场景绝不低估真实 Token 消耗。
    """
    if not text:
        return 0
    cjk_count = len(_CJK_AND_FULLWIDTH_RE.findall(text))
    non_cjk_count = len(text) - cjk_count
    # 中文字符在 DeepSeek/Qwen/cl100k 下约 0.75～1.15 token/字，JSON 结构符号与数字约 0.42 token/字符
    heuristic_tokens = math.ceil(cjk_count * 1.15 + non_cjk_count * 0.42)

    enc = _get_warmed_tiktoken_encoding()
    if enc is not None:
        try:
            bpe_tokens = math.ceil(len(enc.encode(text, disallowed_special=())) * 1.08)
            return max(bpe_tokens, heuristic_tokens)
        except Exception:
            return heuristic_tokens
    return heuristic_tokens


def _extract_content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, Mapping):
                b_type = item.get("type")
                if b_type in {"image", "image_url"}:
                    parts.append(" [IMAGE_BLOCK] " * 24)
                elif isinstance(item.get("text"), str):
                    parts.append(item["text"])
                else:
                    try:
                        parts.append(json.dumps(dict(item), ensure_ascii=False))
                    except Exception:
                        parts.append(str(item))
            else:
                parts.append(str(item))
        return "\n".join(parts)
    if content is None:
        return ""
    return str(content)


def estimate_message_tokens(msg: Any) -> int:
    """估算单条 LangChain 消息（或原始 OpenAI dict 消息）的完整传输 Token 开销。"""
    tokens = 6  # ChatML 角色与边界帧固定开销
    if isinstance(msg, Mapping):
        tokens += estimate_text_tokens(_extract_content_text(msg.get("content")))
        tcs = msg.get("tool_calls")
        if isinstance(tcs, Sequence) and not isinstance(tcs, (str, bytes)):
            try:
                tokens += estimate_text_tokens(json.dumps(list(tcs), ensure_ascii=False))
            except Exception:
                tokens += estimate_text_tokens(str(tcs))
        rc = msg.get("reasoning_content")
        if isinstance(rc, str) and rc:
            tokens += estimate_text_tokens(rc)
        tc_id = msg.get("tool_call_id")
        if isinstance(tc_id, str) and tc_id:
            tokens += estimate_text_tokens(tc_id)
        return tokens

    tokens += estimate_text_tokens(_extract_content_text(getattr(msg, "content", "")))
    name = getattr(msg, "name", None)
    if isinstance(name, str) and name:
        tokens += estimate_text_tokens(name) + 2

    if isinstance(msg, AIMessage):
        tool_calls = getattr(msg, "tool_calls", None)
        if tool_calls:
            try:
                tokens += estimate_text_tokens(json.dumps(tool_calls, ensure_ascii=False, default=str))
            except Exception:
                tokens += estimate_text_tokens(str(tool_calls))
        extra = getattr(msg, "additional_kwargs", None) or {}
        if isinstance(extra, Mapping):
            rc = extra.get("reasoning_content")
            if isinstance(rc, str) and rc:
                tokens += estimate_text_tokens(rc)
            if not tool_calls and extra.get("tool_calls"):
                tokens += estimate_text_tokens(str(extra.get("tool_calls")))
    elif isinstance(msg, ToolMessage):
        tc_id = getattr(msg, "tool_call_id", None)
        if isinstance(tc_id, str) and tc_id:
            tokens += estimate_text_tokens(tc_id) + 2
    return tokens


def estimate_tools_tokens(tools: Sequence[Any] | None) -> int:
    """估算绑定至本次模型请求的全部工具 JSON Schema 占用的输入 Token 数。"""
    if not tools:
        return 0
    total = 16
    for tool in tools:
        if isinstance(tool, Mapping):
            try:
                total += estimate_text_tokens(json.dumps(dict(tool), ensure_ascii=False, default=str)) + 8
            except Exception:
                total += estimate_text_tokens(str(tool)) + 8
            continue
        t_name = str(getattr(tool, "name", "") or "")
        t_desc = str(getattr(tool, "description", "") or "")
        total += estimate_text_tokens(t_name) + estimate_text_tokens(t_desc) + 12
        args_schema = getattr(tool, "args_schema", None)
        if args_schema is not None:
            try:
                if hasattr(args_schema, "model_json_schema"):
                    schema_dict = args_schema.model_json_schema()
                elif isinstance(args_schema, Mapping):
                    schema_dict = dict(args_schema)
                else:
                    schema_dict = None
                if schema_dict is not None:
                    total += estimate_text_tokens(json.dumps(schema_dict, ensure_ascii=False, default=str))
            except Exception:
                total += 120
    return total


def estimate_model_request_tokens(request: Any) -> int:
    """估算即将发往模型网关的完整 ``ModelRequest``（系统提示词 + 工具 Schema + 消息序列）总输入 Token。"""
    total = 12
    sys_msg = getattr(request, "system_message", None)
    if sys_msg is not None:
        total += estimate_message_tokens(sys_msg)
    tools = getattr(request, "tools", None)
    if isinstance(tools, Sequence):
        total += estimate_tools_tokens(tools)
    messages = getattr(request, "messages", None) or ()
    for msg in messages:
        total += estimate_message_tokens(msg)
    return total


def resolve_declared_output_cap(request_or_model: Any) -> int | None:
    """提取请求或模型实例上声明的单次输出上限 ``max_tokens``。"""
    settings = getattr(request_or_model, "model_settings", None)
    if isinstance(settings, Mapping):
        for key in ("max_tokens", "max_completion_tokens", "max_output_tokens"):
            val = settings.get(key)
            if isinstance(val, int) and not isinstance(val, bool) and val > 0:
                return val
    model = getattr(request_or_model, "model", request_or_model)
    for attr in ("max_tokens", "max_completion_tokens", "max_output_tokens", "num_predict"):
        val = getattr(model, attr, None)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return val
    profile = getattr(model, "profile", None)
    if isinstance(profile, Mapping):
        val = profile.get("max_output_tokens")
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return val
    return None


def resolve_effective_context_window(
    model: Any,
    *,
    model_label: str = "",
    fallback_default: int = DEFAULT_FALLBACK_CONTEXT_WINDOW,
) -> int:
    """解析当前模型生效的上下文窗口上限（融合环境变量覆盖、模型 Profile 声明与运行时网关自学习真实上限）。"""
    candidates: list[int] = []

    raw_env = os.getenv("HAIER_LLM_CONTEXT_WINDOW", "").strip()
    if raw_env:
        try:
            env_val = int(raw_env)
            if env_val >= 512:
                candidates.append(env_val)
        except ValueError:
            pass

    profile = getattr(model, "profile", None)
    if isinstance(profile, Mapping):
        declared = profile.get("max_input_tokens")
        if isinstance(declared, int) and not isinstance(declared, bool) and declared >= 512:
            candidates.append(declared)

    learned = get_learned_provider_context_window(model_label)
    if learned is not None and learned >= 512:
        candidates.append(learned)

    if not candidates:
        return max(512, fallback_default)
    return min(candidates)


def _extract_exception_code_and_status(exc: BaseException) -> tuple[int | None, str | None, str]:
    status: int | None = None
    for attr in ("status_code", "status"):
        val = getattr(exc, attr, None)
        if isinstance(val, int) and not isinstance(val, bool):
            status = val
            break
    if status is None:
        resp = getattr(exc, "response", None)
        r_status = getattr(resp, "status_code", None)
        if isinstance(r_status, int) and not isinstance(r_status, bool):
            status = r_status

    code: str | None = None
    for attr in ("code", "error_code"):
        val = getattr(exc, attr, None)
        if isinstance(val, str) and val.strip():
            code = val.strip().casefold()
            break

    body = getattr(exc, "body", None)
    body_text = ""
    if isinstance(body, Mapping):
        body_text = json.dumps(dict(body), ensure_ascii=False, default=str)
        if code is None:
            for key in ("code", "type"):
                val = body.get(key)
                if isinstance(val, str) and val.strip():
                    code = val.strip().casefold()
                    break
            err_obj = body.get("error")
            if code is None and isinstance(err_obj, Mapping):
                for key in ("code", "type"):
                    val = err_obj.get(key)
                    if isinstance(val, str) and val.strip():
                        code = val.strip().casefold()
                        break
    elif body is not None:
        body_text = str(body)

    detail = f"{exc} {getattr(exc, 'message', '') or ''} {body_text}".strip()
    return status, code, detail


def is_haier_context_overflow_error(exc: BaseException) -> bool:
    """判断异常是否由大模型网关拒绝上下文超限引起（兼容企业网关 HTTP 400/413/422 及包装型 500 报错）。"""
    status, code, detail = _extract_exception_code_and_status(exc)
    if status in {401, 403, 429}:
        return False
    # HTTP 413 (Payload / Request Entity Too Large) 在反向代理与大模型网关中直接代表请求体/上下文超限
    if status == 413:
        return True
    if code is not None and code in _HAIER_OVERFLOW_CODES:
        return True
    lowered = detail.casefold()
    if any(phrase in lowered for phrase in _HAIER_OVERFLOW_PHRASES):
        return status in {None, 400, 413, 422, 500, 502}
    if parse_provider_limit(exc, detail) is not None and status in {None, 400, 413, 422, 500}:
        return True
    return False


def extract_overflow_limit_and_usage(exc: BaseException) -> tuple[int | None, int | None, int | None]:
    """从上下文超限异常中提取 ``(provider_limit, reported_prompt_tokens, reported_completion_tokens)``。"""
    _, _, detail = _extract_exception_code_and_status(exc)
    limit = parse_provider_limit(exc, detail)
    prompt_toks, completion_toks = parse_provider_usage(exc, detail)
    return limit, prompt_toks, completion_toks


def _snap_newline_before(text: str, pos: int) -> int:
    if pos <= 0 or pos >= len(text):
        return pos
    nl = text.rfind("\n", max(0, pos - 400), pos)
    return nl + 1 if nl > pos // 2 else pos


def _snap_newline_after(text: str, pos: int) -> int:
    if pos <= 0 or pos >= len(text):
        return pos
    nl = text.find("\n", pos, min(len(text), pos + 400))
    return nl + 1 if nl >= 0 else pos


def _digest_plain_tool_text(raw_text: str, *, tool_name: str, max_chars: int) -> str | None:
    if len(raw_text) <= max_chars:
        return None
    max_chars = max(160, max_chars)
    omitted_placeholder_reserve = 64
    usable = max(96, max_chars - omitted_placeholder_reserve)

    # 政企 CRM-MCP 快照与国内权威情报结果头部集中存放快照日期、全量聚合统计、渠道名与可信度，头部配比 78% / 尾部 22%
    head_ratio = 0.78 if tool_name in {"opportunity_mcp_query", "web_search", "web_fetch"} else 0.68
    head_budget = max(64, int(usable * head_ratio))
    tail_budget = max(32, usable - head_budget)

    head_end = _snap_newline_before(raw_text, min(len(raw_text), head_budget))
    tail_start = _snap_newline_after(raw_text, max(head_end, len(raw_text) - tail_budget))
    elided = max(0, tail_start - head_end)
    if elided == 0:
        return None
    return (
        f"{raw_text[:head_end].rstrip()}\n"
        f"[...已自动压缩中间 {elided} 字符明细以适配模型上下文窗口，关键统计头与首尾事实已完整保留...]\n"
        f"{raw_text[tail_start:].lstrip()}"
    )


def digest_tool_message_smart(tool_msg: ToolMessage, *, max_chars: int) -> ToolMessage:
    """在严守业务溯源元数据与 ``ToolErrorHandlingMiddleware`` JSON 信封结构完整性的前提下压缩 ``ToolMessage``。"""
    raw_text = _extract_content_text(tool_msg.content)
    if len(raw_text) <= max_chars:
        return tool_msg

    tool_name = str(getattr(tool_msg, "name", "") or "")
    # 兼容 ToolErrorHandlingMiddleware 包装后的 {"deerflow_tool_meta": ..., "content": "..."} 信封，避免截断破坏合法 JSON
    if raw_text.startswith('{"deerflow_tool_meta":'):
        try:
            parsed = json.loads(raw_text)
        except Exception:
            parsed = None
        if isinstance(parsed, dict) and "deerflow_tool_meta" in parsed and isinstance(parsed.get("content"), str):
            inner_raw = parsed["content"]
            shell_copy = {**parsed, "content": ""}
            shell_overhead = len(json.dumps(shell_copy, ensure_ascii=False)) + 32
            inner_budget = max(160, max_chars - shell_overhead)
            compacted_inner = _digest_plain_tool_text(inner_raw, tool_name=tool_name, max_chars=inner_budget)
            if compacted_inner is None:
                return tool_msg
            rebuilt_envelope = json.dumps({**parsed, "content": compacted_inner}, ensure_ascii=False)
            content_cls = type(tool_msg.content) if isinstance(tool_msg.content, str) and type(tool_msg.content) is not str else str
            wrapped_content = content_cls(rebuilt_envelope) if content_cls is not str else rebuilt_envelope
            return tool_msg.model_copy(update={"content": wrapped_content})

    compacted_text = _digest_plain_tool_text(raw_text, tool_name=tool_name, max_chars=max_chars)
    if compacted_text is None:
        return tool_msg
    return tool_msg.model_copy(update={"content": compacted_text})


def _group_atomic_units(messages: Sequence[BaseMessage]) -> list[list[BaseMessage]]:
    """将 ``AIMessage(tool_calls)`` 与紧随其后的 ``ToolMessage`` 绑定为不可拆分的原子消息组。"""
    units: list[list[BaseMessage]] = []
    idx = 0
    total = len(messages)
    while idx < total:
        msg = messages[idx]
        unit: list[BaseMessage] = [msg]
        idx += 1
        if isinstance(msg, AIMessage) and (
            getattr(msg, "tool_calls", None) or (getattr(msg, "additional_kwargs", None) or {}).get("tool_calls")
        ):
            while idx < total and isinstance(messages[idx], ToolMessage):
                unit.append(messages[idx])
                idx += 1
        units.append(unit)
    return units


def _is_durable_context_snapshot(msg: BaseMessage) -> bool:
    if not isinstance(msg, HumanMessage):
        return False
    kwargs = getattr(msg, "additional_kwargs", None) or {}
    txt = _extract_content_text(msg.content).lstrip()
    if txt.startswith("<durable_context_update>"):
        return False
    if kwargs.get("durable_context_data") and txt.startswith("<durable_context_data>"):
        return True
    return txt.startswith("<durable_context_data>")


def _is_durable_context_update(msg: BaseMessage) -> bool:
    if not isinstance(msg, HumanMessage):
        return False
    txt = _extract_content_text(msg.content).lstrip()
    return txt.startswith("<durable_context_update>")


def _strip_ai_reasoning_content(msg: BaseMessage) -> tuple[BaseMessage, bool]:
    """剥离历史轮次 ``AIMessage`` 中无需跨轮重放的 ``reasoning_content`` 思维链字段，释放大量无效 Token。"""
    if not isinstance(msg, AIMessage):
        return msg, False
    extra = getattr(msg, "additional_kwargs", None)
    if not isinstance(extra, Mapping) or not extra.get("reasoning_content"):
        return msg, False
    cleaned_extra = dict(extra)
    cleaned_extra.pop("reasoning_content", None)
    return msg.model_copy(update={"additional_kwargs": cleaned_extra}), True


def _compact_oversized_tool_call_args_on_ai(msg: AIMessage, *, max_arg_chars: int = 800) -> AIMessage:
    """当历史或前序 ``AIMessage.tool_calls`` 携带异常冗长的字符串参数时，安全裁剪请求副本中的参数值。"""
    tcs = getattr(msg, "tool_calls", None)
    if not isinstance(tcs, list) or not tcs:
        return msg

    def _shrink_val(val: Any) -> tuple[Any, bool]:
        if isinstance(val, str) and len(val) > max_arg_chars:
            return val[: max_arg_chars - 32] + f"...[已省略{len(val) - max_arg_chars}字]", True
        if isinstance(val, Mapping):
            changed_any = False
            out: dict[str, Any] = {}
            for k, v in val.items():
                nv, ch = _shrink_val(v)
                out[str(k)] = nv
                changed_any = changed_any or ch
            return (out, True) if changed_any else (val, False)
        if isinstance(val, list):
            changed_any = False
            out_list: list[Any] = []
            for item in val:
                ni, ch = _shrink_val(item)
                out_list.append(ni)
                changed_any = changed_any or ch
            return (out_list, True) if changed_any else (val, False)
        return val, False

    any_tc_changed = False
    new_tcs: list[dict[str, Any]] = []
    for tc in tcs:
        if not isinstance(tc, Mapping):
            continue
        args = tc.get("args")
        new_args, ch = _shrink_val(args)
        if ch:
            any_tc_changed = True
            new_tcs.append({**dict(tc), "args": new_args})
        else:
            new_tcs.append(dict(tc))

    if not any_tc_changed:
        return msg
    update_dict: dict[str, Any] = {"tool_calls": new_tcs}
    extra = getattr(msg, "additional_kwargs", None)
    if isinstance(extra, Mapping) and "tool_calls" in extra:
        cleaned_extra = dict(extra)
        cleaned_extra.pop("tool_calls", None)
        update_dict["additional_kwargs"] = cleaned_extra
    return msg.model_copy(update=update_dict)


def digest_ai_report_message_smart(ai_msg: AIMessage, *, max_chars: int = 1200) -> AIMessage:
    """对历史轮次中已完成输出的长篇四模块 ``AIMessage`` 研判报告提取骨架与核心定级结论摘要。

    仅作用于不携带 ``tool_calls`` 的历史文本回复，使多轮话题研讨在淘汰整轮前能够多保留 3～4 倍历史结论脉络。
    """
    if getattr(ai_msg, "tool_calls", None) or (getattr(ai_msg, "additional_kwargs", None) or {}).get("tool_calls"):
        return ai_msg
    raw = _extract_content_text(ai_msg.content)
    if len(raw) <= max_chars:
        return ai_msg

    # 提取关键标题行、商机定级行与口径说明行作为高信息密度骨架
    key_lines: list[str] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        if (
            s.startswith(("#", "> **口径说明"))
            or "商机定级" in s
            or any(g in s for g in ("战略深耕", "重点跟进", "长期培育", "审慎控制投入"))
        ):
            key_lines.append(s[:180])
        if sum(len(x) for x in key_lines) >= max_chars // 2:
            break

    skeleton = "\n".join(key_lines)
    remain = max(240, max_chars - len(skeleton) - 96)
    head_part = raw[: int(remain * 0.55)].rstrip()
    tail_part = raw[-int(remain * 0.45) :].lstrip()
    compacted = (
        f"{head_part}\n"
        + (f"\n【历史报告核心章节与定级脉络提取】\n{skeleton}\n" if skeleton else "")
        + f"[...历史报告中间明细已自动折叠...]\n{tail_part}"
    )
    return ai_msg.model_copy(update={"content": compacted})


def _repair_tool_call_pairing(messages: Sequence[BaseMessage]) -> list[BaseMessage]:
    """后置校验并自愈请求副本中的 ``AIMessage.tool_calls`` 与 ``ToolMessage`` 严格一一对应关系。

    彻底消除因中间穿插框架隐藏消息或极端压缩裁剪引起的孤立 ``ToolMessage`` / 悬空 ``tool_call_id``，
    从协议层面杜绝 DeepSeek / OpenAI 网关返回 HTTP 400 ``tool_call_id mismatch``。
    """
    repaired: list[BaseMessage] = []
    idx = 0
    n = len(messages)
    while idx < n:
        msg = messages[idx]
        if isinstance(msg, AIMessage) and getattr(msg, "tool_calls", None):
            declared_ids: list[str] = []
            declared_names: dict[str, str] = {}
            for tc in msg.tool_calls:
                if isinstance(tc, Mapping):
                    tc_id = str(tc.get("id") or "").strip()
                    if tc_id and tc_id not in declared_names:
                        declared_ids.append(tc_id)
                        declared_names[tc_id] = str(tc.get("name") or "tool")
            if not declared_ids:
                repaired.append(msg)
                idx += 1
                continue

            repaired.append(msg)
            idx += 1
            # 收集紧随其后（允许跨过非真实用户的隐藏提醒消息并后移该提醒）的匹配 ToolMessages
            matched_tools: dict[str, ToolMessage] = {}
            deferred_non_tools: list[BaseMessage] = []
            while idx < n:
                nxt = messages[idx]
                if isinstance(nxt, ToolMessage):
                    t_id = str(getattr(nxt, "tool_call_id", "") or "").strip()
                    if t_id in declared_names and t_id not in matched_tools:
                        matched_tools[t_id] = nxt
                    # 不属于当前 AIMessage 的孤儿/重复 ToolMessage 自动丢弃
                    idx += 1
                    continue
                if isinstance(nxt, HumanMessage) and not is_genuine_user_message(nxt) and len(matched_tools) < len(declared_ids):
                    deferred_non_tools.append(nxt)
                    idx += 1
                    continue
                break

            for tc_id in declared_ids:
                if tc_id in matched_tools:
                    repaired.append(matched_tools[tc_id])
                else:
                    repaired.append(
                        ToolMessage(
                            content="[该工具历史输出已随上下文窗口自动归档压缩]",
                            tool_call_id=tc_id,
                            name=declared_names[tc_id],
                        )
                    )
            repaired.extend(deferred_non_tools)
            continue

        if isinstance(msg, ToolMessage):
            # 没有任何前导 AIMessage(tool_calls) 认领的孤立 ToolMessage，直接安全剥离
            idx += 1
            continue

        repaired.append(msg)
        idx += 1
    return repaired


def _is_compaction_note(msg: BaseMessage) -> bool:
    if not isinstance(msg, HumanMessage):
        return False
    return bool((getattr(msg, "additional_kwargs", None) or {}).get(_HAIER_COMPACT_NOTE_KEY))


def _summarize_dropped_units_brief(units: Sequence[Sequence[BaseMessage]], *, label: str, max_chars: int = 1200) -> HumanMessage | None:
    """将即将从请求视图中淘汰的旧轮次或旧工具批次提炼为紧凑结构化中文摘要，避免丢失关键脉络或重复死循环调用。"""
    bullets: list[str] = []
    for unit in units:
        for msg in unit:
            if _is_compaction_note(msg):
                prev_txt = _extract_content_text(msg.content).strip()
                if prev_txt:
                    bullets.append(prev_txt[:360])
                continue
            if isinstance(msg, HumanMessage) and is_genuine_user_message(msg):
                q = " ".join(_extract_content_text(msg.content).split())
                if q:
                    bullets.append(f"- 历史提问：{q[:120]}")
            elif isinstance(msg, AIMessage):
                tcs = getattr(msg, "tool_calls", None) or []
                if tcs:
                    tc_summaries: list[str] = []
                    for tc in tcs[:5]:
                        if isinstance(tc, Mapping):
                            t_name = str(tc.get("name") or "tool")
                            t_args = tc.get("args") or {}
                            arg_str = json.dumps(t_args, ensure_ascii=False, default=str) if isinstance(t_args, Mapping) else str(t_args)
                            tc_summaries.append(f"{t_name}({arg_str[:60]})")
                    if tc_summaries:
                        bullets.append(f"- 已执行工具：{', '.join(tc_summaries)}")
                else:
                    ans = " ".join(_extract_content_text(msg.content).split())
                    if ans:
                        bullets.append(f"- 前序结论要点：{ans[:180]}")
            elif isinstance(msg, ToolMessage):
                first_line = ""
                for ln in _extract_content_text(msg.content).splitlines():
                    s = ln.strip()
                    if s:
                        first_line = s[:140]
                        break
                if first_line:
                    t_name = str(getattr(msg, "name", "") or "tool")
                    bullets.append(f"  · {t_name} 返回摘要：{first_line}")

    if not bullets:
        return None
    joined = "\n".join(bullets)
    if len(joined) > max_chars:
        joined = joined[: max_chars - 24].rstrip() + "\n  · ...(更早记录已折叠)"
    content = (
        f"<{_HAIER_COMPACT_NOTE_KEY}>\n"
        f"【{label}（系统已自动压缩前序上下文以保障窗口余量，请勿对已执行工具重复循环调用）】\n"
        f"{joined}\n"
        f"</{_HAIER_COMPACT_NOTE_KEY}>"
    )
    return HumanMessage(
        content=content,
        additional_kwargs={"hide_from_ui": True, _HAIER_COMPACT_NOTE_KEY: True},
    )


def _truncate_message_text_to_token_budget(msg: BaseMessage, *, target_tokens: int) -> BaseMessage:
    """第 4 级极端兜底：通过二分搜索对超长单条消息执行首尾保留截断，从数学上保证单消息必可塞入目标预算。"""
    raw = _extract_content_text(msg.content)
    if not raw or estimate_message_tokens(msg) <= target_tokens:
        return msg
    notice = "\n[...单条消息内容超出模型上下文窗口预算，系统已自动保留核心首尾片段...]\n"
    low, high = 32, len(raw) - 1
    best_text = raw[:64] + notice if len(raw) > 64 else raw[: max(1, target_tokens // 2)]
    while low <= high:
        mid = (low + high) // 2
        head_len = int(mid * 0.72)
        tail_len = max(0, mid - head_len)
        candidate_txt = (raw[:head_len].rstrip() + notice + (raw[-tail_len:].lstrip() if tail_len > 0 else "")).strip()
        candidate_msg = msg.model_copy(update={"content": candidate_txt})
        if estimate_message_tokens(candidate_msg) <= target_tokens:
            best_text = candidate_txt
            low = mid + 1
        else:
            high = mid - 1
    return msg.model_copy(update={"content": best_text})


def is_haier_genuine_user_turn_message(msg: Any) -> bool:
    """严格判定消息是否为真实用户发起的会话轮次消息（排除一切框架提示、循环警告、记忆与压缩摘要块）。"""
    if not isinstance(msg, HumanMessage):
        return False
    if getattr(msg, "name", None) in _FRAMEWORK_NON_USER_NAMES:
        return False
    if _is_compaction_note(msg) or _is_durable_context_snapshot(msg) or _is_durable_context_update(msg):
        return False
    kwargs = getattr(msg, "additional_kwargs", None) or {}
    if kwargs.get("dynamic_context_reminder") or kwargs.get("slash_skill_activation") or kwargs.get("tool_receipt_context"):
        return False
    return is_genuine_user_message(msg)


def _find_active_user_index(messages: Sequence[BaseMessage], *, start_from: int) -> int:
    for idx in range(len(messages) - 1, start_from - 1, -1):
        if is_haier_genuine_user_turn_message(messages[idx]):
            return idx
    for idx in range(len(messages) - 1, start_from - 1, -1):
        msg = messages[idx]
        if (
            isinstance(msg, HumanMessage)
            and getattr(msg, "name", None) not in _FRAMEWORK_NON_USER_NAMES
            and not _is_compaction_note(msg)
            and not _is_durable_context_snapshot(msg)
            and not _is_durable_context_update(msg)
        ):
            return idx
    return start_from


def resolve_pre_llm_input_token_threshold(
    effective_window: int,
    *,
    desired_out_reserve: int = 0,
) -> int:
    """计算每次 LLM 调用前的输入 Token 预检压缩阈值。

    支持通过环境变量 ``HAIER_PRE_LLM_TOKEN_THRESHOLD``（或 ``HAIER_PRE_LLM_MAX_INPUT_TOKENS``）显式配置；
    未显式配置时，对声明 ``>64k`` 的大模型默认以 ``52000`` tokens 作为前置主动压缩水位线
    （既避免 10 万+ Token 慢首字延迟与注意力稀释，又天然兼容实际部署为 64k 窗口的企业网关），
    对中小窗口模型则按 ``min(window * 0.86, window - desired_out_reserve)`` 精确卡控。
    """
    window_budget = max(256, min(int(effective_window * DEFAULT_INPUT_SAFETY_RATIO), effective_window - desired_out_reserve))
    for env_key in ("HAIER_PRE_LLM_TOKEN_THRESHOLD", "HAIER_PRE_LLM_MAX_INPUT_TOKENS"):
        raw = os.getenv(env_key, "").strip()
        if raw:
            try:
                parsed = int(raw)
                if parsed >= 256:
                    return max(256, min(window_budget, parsed))
            except ValueError:
                pass
    if effective_window > 64_000:
        return max(256, min(window_budget, DEFAULT_PRE_LLM_TOKEN_THRESHOLD))
    return window_budget


def compute_safe_output_max_tokens(
    *,
    input_tokens: int,
    effective_window: int,
    declared_max_tokens: int | None,
    has_tools_bound: bool,
) -> int | None:
    """当 ``input_tokens + declared_max_tokens`` 逼近或超过网关窗口时，计算安全钳制后的 ``max_tokens``。

    仅在确实需要收缩 ``max_tokens`` 以避免网关 ``prompt + completion > context_window`` 报错时返回整数覆盖值；
    常规窗口充裕时返回 ``None``（完全保持原模型配置的 ``max_tokens``）。
    """
    cap = declared_max_tokens or 8_192
    safe_ceiling = max(512, int(effective_window * 0.95))
    available_for_output = safe_ceiling - input_tokens
    if available_for_output >= cap:
        return None
    min_floor = MIN_TOOL_STEP_OUTPUT_RESERVE_TOKENS if has_tools_bound else MIN_EMERGENCY_OUTPUT_TOKENS
    # 确保即便在极小测试窗口下也不会请求超过 effective_window - input_tokens 的输出额度
    hard_remaining = max(64, effective_window - input_tokens - 32)
    clamped = max(64, min(cap, max(min_floor, available_for_output), hard_remaining))
    return clamped if clamped < cap else None


def compact_model_request_to_budget(
    request: Any,
    *,
    effective_window: int | None = None,
    target_input_budget: int | None = None,
    model_label: str = "",
) -> CompactionOutcome:
    """对 ``ModelRequest`` 执行预算评估与四级渐进式无损结构自动压缩（绝不修改图状态中原消息对象）。"""
    model = getattr(request, "model", None)
    window = effective_window if (isinstance(effective_window, int) and effective_window >= 256) else resolve_effective_context_window(
        model,
        model_label=model_label,
    )
    declared_max_out = resolve_declared_output_cap(request)
    tools = getattr(request, "tools", None) or ()
    has_tools = bool(tools)

    desired_out_reserve = min(
        declared_max_out or MIN_REPORT_OUTPUT_RESERVE_TOKENS,
        MIN_TOOL_STEP_OUTPUT_RESERVE_TOKENS if has_tools else max(MIN_REPORT_OUTPUT_RESERVE_TOKENS, (declared_max_out or 8192) // 2),
    )
    desired_out_reserve = min(desired_out_reserve, max(128, int(window * 0.28)))

    if target_input_budget is None:
        budget = resolve_pre_llm_input_token_threshold(window, desired_out_reserve=desired_out_reserve)
    else:
        budget = max(128, target_input_budget)

    original_tokens = estimate_model_request_tokens(request)
    raw_messages = list(getattr(request, "messages", None) or ())

    if original_tokens <= budget or not raw_messages:
        clamped_out = compute_safe_output_max_tokens(
            input_tokens=original_tokens,
            effective_window=window,
            declared_max_tokens=declared_max_out,
            has_tools_bound=has_tools,
        )
        if clamped_out is not None and callable(getattr(request, "override", None)):
            existing_settings = dict(getattr(request, "model_settings", None) or {})
            existing_settings["max_tokens"] = clamped_out
            updated_req = request.override(model_settings=existing_settings)
            return CompactionOutcome(
                request=updated_req,
                compacted=False,
                clamped_max_tokens=clamped_out,
                original_tokens=original_tokens,
                final_tokens=original_tokens,
                effective_window=window,
                target_input_budget=budget,
                stages_applied=("clamp_max_tokens",),
            )
        return CompactionOutcome(
            request=request,
            compacted=False,
            clamped_max_tokens=None,
            original_tokens=original_tokens,
            final_tokens=original_tokens,
            effective_window=window,
            target_input_budget=budget,
        )

    sys_msg = getattr(request, "system_message", None)
    fixed_overhead = 12 + (estimate_message_tokens(sys_msg) if sys_msg is not None else 0) + estimate_tools_tokens(tools)
    msg_budget = max(96, budget - fixed_overhead)

    head_end = 0
    while head_end < len(raw_messages) and isinstance(raw_messages[head_end], SystemMessage):
        head_end += 1
    head_msgs: list[BaseMessage] = list(raw_messages[:head_end])

    # 识别紧随 leading SystemMessages 之后的 DurableContext 快照（若存在则尽量保留）
    durable_prefix: list[BaseMessage] = []
    conv_start = head_end
    if conv_start < len(raw_messages) and _is_durable_context_snapshot(raw_messages[conv_start]):
        durable_prefix = [raw_messages[conv_start]]
        conv_start += 1

    active_idx = _find_active_user_index(raw_messages, start_from=conv_start)
    history_msgs: list[BaseMessage] = list(raw_messages[conv_start:active_idx])
    active_msgs: list[BaseMessage] = list(raw_messages[active_idx:])

    def _calc_msgs_tokens(msgs: Sequence[BaseMessage]) -> int:
        return sum(estimate_message_tokens(m) for m in msgs)

    stages: list[str] = []

    # ── 第 0 级：剥离历史思维链（reasoning_content）与冗余重复的 durable_context_update ──
    if _calc_msgs_tokens([*head_msgs, *durable_prefix, *history_msgs, *active_msgs]) > msg_budget:
        stage0_changed = False
        for i, m in enumerate(history_msgs):
            stripped_m, ch = _strip_ai_reasoning_content(m)
            if ch:
                history_msgs[i] = stripped_m
                stage0_changed = True
        # 仅保留最后 1 条 <durable_context_update>，折叠更早的冗余更新块
        update_indices = [i for i, m in enumerate(history_msgs) if _is_durable_context_update(m)]
        if len(update_indices) > 1:
            drop_set = set(update_indices[:-1])
            history_msgs = [m for i, m in enumerate(history_msgs) if i not in drop_set]
            stage0_changed = True
        if stage0_changed:
            stages.append("stage0_strip_stale_reasoning_and_updates")

    # ── 第 1 级：优先压缩历史轮次中的长 ToolMessage 与长篇历史 AIMessage 报告 ──
    if history_msgs and _calc_msgs_tokens([*head_msgs, *durable_prefix, *history_msgs, *active_msgs]) > msg_budget:
        for cap_chars in (1000, 420):
            changed = False
            for i, m in enumerate(history_msgs):
                if _calc_msgs_tokens([*head_msgs, *durable_prefix, *history_msgs, *active_msgs]) <= msg_budget:
                    break
                if isinstance(m, ToolMessage):
                    d = digest_tool_message_smart(m, max_chars=cap_chars)
                    if d is not m:
                        history_msgs[i] = d
                        changed = True
                elif isinstance(m, AIMessage) and getattr(m, "tool_calls", None):
                    shrunk_ai = _compact_oversized_tool_call_args_on_ai(m, max_arg_chars=600)
                    if shrunk_ai is not m:
                        history_msgs[i] = shrunk_ai
                        changed = True
            if changed and "stage1_history_tool_digest" not in stages:
                stages.append("stage1_history_tool_digest")
            if _calc_msgs_tokens([*head_msgs, *durable_prefix, *history_msgs, *active_msgs]) <= msg_budget:
                break

        # 1b) 对历史轮次中超长的四模块终版 AIMessage 报告提炼章节骨架与定级摘要（避免过早整轮丢弃）
        if _calc_msgs_tokens([*head_msgs, *durable_prefix, *history_msgs, *active_msgs]) > msg_budget:
            ai_digested = False
            for i, m in enumerate(history_msgs):
                if _calc_msgs_tokens([*head_msgs, *durable_prefix, *history_msgs, *active_msgs]) <= msg_budget:
                    break
                if isinstance(m, AIMessage) and not getattr(m, "tool_calls", None):
                    d_ai = digest_ai_report_message_smart(m, max_chars=1100)
                    if d_ai is not m:
                        history_msgs[i] = d_ai
                        ai_digested = True
            if ai_digested:
                stages.append("stage1b_history_ai_report_digest")

    # ── 第 2 级：按原子配对淘汰最早历史轮次并生成紧凑历史研讨摘要 ─────────
    if history_msgs and _calc_msgs_tokens([*head_msgs, *durable_prefix, *history_msgs, *active_msgs]) > msg_budget:
        hist_units = _group_atomic_units(history_msgs)
        dropped_hist_units: list[list[BaseMessage]] = []
        while hist_units and _calc_msgs_tokens(
            [*head_msgs, *durable_prefix, *[m for u in hist_units for m in u], *active_msgs]
        ) > msg_budget:
            dropped_hist_units.append(hist_units.pop(0))

        remaining_hist = [m for u in hist_units for m in u]
        if dropped_hist_units:
            stages.append("stage2_history_turn_eviction")
            hist_note = _summarize_dropped_units_brief(dropped_hist_units, label="历史多轮研讨自动压缩摘要")
            if hist_note is not None:
                with_note = [*head_msgs, *durable_prefix, hist_note, *remaining_hist, *active_msgs]
                if _calc_msgs_tokens(with_note) <= msg_budget or remaining_hist:
                    remaining_hist = [hist_note, *remaining_hist]
                    # 若加入摘要后略超预算，继续弹出一条旧单元腾出摘要空间
                    if len(remaining_hist) > 1 and _calc_msgs_tokens([*head_msgs, *durable_prefix, *remaining_hist, *active_msgs]) > msg_budget:
                        extra_units = _group_atomic_units(remaining_hist[1:])
                        while extra_units and _calc_msgs_tokens(
                            [*head_msgs, *durable_prefix, hist_note, *[m for u in extra_units for m in u], *active_msgs]
                        ) > msg_budget:
                            extra_units.pop(0)
                        remaining_hist = [hist_note, *[m for u in extra_units for m in u]]
        history_msgs = remaining_hist

    # ── 第 3 级：当前轮次长工具结果多档渐进压缩 + 最早已完成工具批次折叠 ─────
    if len(active_msgs) > 1 and _calc_msgs_tokens([*head_msgs, *durable_prefix, *history_msgs, *active_msgs]) > msg_budget:
        # 若历史消息仍占空间且本轮已超预算，先清空残余历史（仅留极简历史摘要若放得下）
        if history_msgs:
            history_msgs = [m for m in history_msgs[:1] if _is_compaction_note(m)]
            if history_msgs and _calc_msgs_tokens([*head_msgs, *durable_prefix, *history_msgs, *active_msgs]) > msg_budget:
                history_msgs = []

        # 3a) 剥离本轮更早工具轮次的 reasoning_content 与冗长工具入参，并从旧到新分四档渐进压缩本轮 ToolMessage
        for i in range(1, max(1, len(active_msgs) - 2)):
            m = active_msgs[i]
            if isinstance(m, AIMessage):
                stripped_m, ch = _strip_ai_reasoning_content(m)
                if ch:
                    active_msgs[i] = stripped_m
                    m = stripped_m
                shrunk_m = _compact_oversized_tool_call_args_on_ai(m, max_arg_chars=800)
                if shrunk_m is not m:
                    active_msgs[i] = shrunk_m

        for cap_chars in (3600, 1400, 520, 240):
            changed = False
            for i in range(1, len(active_msgs)):
                if _calc_msgs_tokens([*head_msgs, *durable_prefix, *history_msgs, *active_msgs]) <= msg_budget:
                    break
                m = active_msgs[i]
                if isinstance(m, ToolMessage):
                    d = digest_tool_message_smart(m, max_chars=cap_chars)
                    if d is not m:
                        active_msgs[i] = d
                        changed = True
            if changed and "stage3a_active_tool_digest" not in stages:
                stages.append("stage3a_active_tool_digest")
            if _calc_msgs_tokens([*head_msgs, *durable_prefix, *history_msgs, *active_msgs]) <= msg_budget:
                break

        # 3b) 若本轮工具批次极多仍超预算，成组折叠本轮最早已完成的 (AIMessage+ToolMessages) 批次
        if _calc_msgs_tokens([*head_msgs, *durable_prefix, *history_msgs, *active_msgs]) > msg_budget:
            user_prompt_msg = active_msgs[0]
            tail_units = _group_atomic_units(active_msgs[1:])
            dropped_active_units: list[list[BaseMessage]] = []
            while len(tail_units) > 1 and _calc_msgs_tokens(
                [*head_msgs, *durable_prefix, *history_msgs, user_prompt_msg, *[m for u in tail_units for m in u]]
            ) > msg_budget:
                dropped_active_units.append(tail_units.pop(0))
            if tail_units and _calc_msgs_tokens(
                [*head_msgs, *durable_prefix, *history_msgs, user_prompt_msg, *[m for u in tail_units for m in u]]
            ) > msg_budget:
                # 连最后一个工具批次也放不下时，将其折叠为已采集文本摘要以便模型直接收敛作答
                dropped_active_units.append(tail_units.pop(0))

            if dropped_active_units:
                stages.append("stage3b_active_batch_fold")
                fold_note = _summarize_dropped_units_brief(
                    dropped_active_units,
                    label="本轮前序已采集内部台账与公开情报折叠摘要",
                    max_chars=min(1600, max(240, msg_budget)),
                )
                rebuilt_tail = [m for u in tail_units for m in u]
                if fold_note is not None and _calc_msgs_tokens(
                    [*head_msgs, *durable_prefix, user_prompt_msg, fold_note, *rebuilt_tail]
                ) <= msg_budget:
                    active_msgs = [user_prompt_msg, fold_note, *rebuilt_tail]
                else:
                    active_msgs = [user_prompt_msg, *rebuilt_tail]

    # ── 第 4 级：极端超长 Durable 快照或超长单条用户粘贴文本二分首尾截断 ─────
    assembled = [*head_msgs, *durable_prefix, *history_msgs, *active_msgs]
    if _calc_msgs_tokens(assembled) > msg_budget:
        if durable_prefix:
            # 压缩或移除过大的 durable_context_snapshot 副本
            shrunk_dp = _truncate_message_text_to_token_budget(durable_prefix[0], target_tokens=max(48, msg_budget // 5))
            durable_prefix = [shrunk_dp]
            assembled = [*head_msgs, *durable_prefix, *history_msgs, *active_msgs]
            if _calc_msgs_tokens(assembled) > msg_budget:
                durable_prefix = []
                assembled = [*head_msgs, *history_msgs, *active_msgs]
            stages.append("stage4a_durable_snapshot_trim")

        if _calc_msgs_tokens(assembled) > msg_budget and active_msgs:
            other_tokens = _calc_msgs_tokens(head_msgs) + _calc_msgs_tokens(durable_prefix) + _calc_msgs_tokens(history_msgs) + _calc_msgs_tokens(active_msgs[1:])
            user_target = max(32, msg_budget - other_tokens)
            active_msgs[0] = _truncate_message_text_to_token_budget(active_msgs[0], target_tokens=user_target)
            assembled = [*head_msgs, *durable_prefix, *history_msgs, *active_msgs]
            stages.append("stage4b_oversized_user_input_trim")

    repaired_messages = _repair_tool_call_pairing(assembled)
    cleaned_messages = [without_response_chain_id(m) for m in repaired_messages]

    overrides: dict[str, Any] = {"messages": cleaned_messages}
    if callable(getattr(request, "override", None)):
        candidate_req = request.override(**overrides)
    else:
        from types import SimpleNamespace

        data = dict(getattr(request, "__dict__", {}) or {})
        data.update(overrides)
        candidate_req = SimpleNamespace(**data)

    final_tokens = estimate_model_request_tokens(candidate_req)
    clamped_out = compute_safe_output_max_tokens(
        input_tokens=final_tokens,
        effective_window=window,
        declared_max_tokens=declared_max_out,
        has_tools_bound=has_tools,
    )
    if clamped_out is not None:
        existing_settings = dict(getattr(candidate_req, "model_settings", None) or {})
        existing_settings["max_tokens"] = clamped_out
        if callable(getattr(candidate_req, "override", None)):
            candidate_req = candidate_req.override(model_settings=existing_settings)
        else:
            candidate_req.model_settings = existing_settings
        stages.append("clamp_max_tokens")

    return CompactionOutcome(
        request=candidate_req,
        compacted=True,
        clamped_max_tokens=clamped_out,
        original_tokens=original_tokens,
        final_tokens=final_tokens,
        effective_window=window,
        target_input_budget=budget,
        stages_applied=tuple(stages),
    )


def build_emergency_overflow_retry_request(
    request: Any,
    exc: BaseException,
    *,
    retry_step: int,
    model_label: str = "",
) -> CompactionOutcome:
    """在捕获网关上下文超限异常后，自学习真实窗口并按递进收缩比生成应急重试请求（支持最多 3 轮递进压缩）。"""
    provider_limit, reported_prompt, reported_completion = extract_overflow_limit_and_usage(exc)
    if provider_limit is not None:
        record_learned_provider_context_window(model_label, provider_limit)

    current_est = max(1, estimate_model_request_tokens(request))
    effective_win = resolve_effective_context_window(
        getattr(request, "model", None),
        model_label=model_label,
    )
    if provider_limit is not None:
        effective_win = min(effective_win, provider_limit)

    # 递进收缩系数：第 1 次重试保留 68%，第 2 次保留 42%，第 3 次极限保留 22%
    step_ratios = (0.68, 0.42, 0.22)
    ratio = step_ratios[min(max(0, retry_step - 1), len(step_ratios) - 1)]

    target_by_ratio = max(96, int(current_est * ratio))
    candidates = [target_by_ratio]

    if provider_limit is not None:
        out_reserve = min(
            max(MIN_EMERGENCY_OUTPUT_TOKENS, reported_completion or 0),
            max(128, int(provider_limit * 0.22)),
        )
        allowed_provider_input = max(96, int(provider_limit * 0.85) - out_reserve)
        if reported_prompt is not None and reported_prompt > 0:
            # 按远端真实分词比例校准本地估算预算
            scaled_budget = max(96, int(current_est * allowed_provider_input / reported_prompt))
            candidates.append(scaled_budget)
        else:
            candidates.append(allowed_provider_input)

    # 额外在每轮递进重试施加收缩安全边际
    tight_target = max(96, int(min(candidates) * (1.0 if retry_step == 1 else (0.72 if retry_step == 2 else 0.48))))
    if tight_target >= current_est:
        tight_target = max(64, int(current_est * ratio))

    outcome = compact_model_request_to_budget(
        request,
        effective_window=effective_win,
        target_input_budget=tight_target,
        model_label=model_label,
    )

    # 应急重试时同步收紧 max_tokens，彻底杜绝因输出预留过大再次触发 prompt + max_tokens > limit
    final_req = outcome.request
    declared_out = resolve_declared_output_cap(final_req) or 8_192
    has_tools = bool(getattr(final_req, "tools", None))
    emergency_cap_ceiling = 3_072 if has_tools else (6_144 if retry_step == 1 else 4_096)
    safe_remaining = max(128, int(effective_win * 0.93) - outcome.final_tokens)
    emergency_max_tokens = max(128, min(declared_out, emergency_cap_ceiling, safe_remaining))

    if emergency_max_tokens < declared_out:
        settings = dict(getattr(final_req, "model_settings", None) or {})
        settings["max_tokens"] = emergency_max_tokens
        if callable(getattr(final_req, "override", None)):
            final_req = final_req.override(model_settings=settings)
        else:
            final_req.model_settings = settings
        return CompactionOutcome(
            request=final_req,
            compacted=True,
            clamped_max_tokens=emergency_max_tokens,
            original_tokens=outcome.original_tokens,
            final_tokens=outcome.final_tokens,
            effective_window=effective_win,
            target_input_budget=tight_target,
            stages_applied=(*outcome.stages_applied, f"emergency_retry_{retry_step}"),
        )

    return CompactionOutcome(
        request=final_req,
        compacted=True,
        clamped_max_tokens=outcome.clamped_max_tokens,
        original_tokens=outcome.original_tokens,
        final_tokens=outcome.final_tokens,
        effective_window=effective_win,
        target_input_budget=tight_target,
        stages_applied=(*outcome.stages_applied, f"emergency_retry_{retry_step}"),
    )


def precheck_and_compact_model_request(
    request: Any,
    *,
    effective_window: int | None = None,
    precheck_token_threshold: int | None = None,
    model_label: str = "",
) -> CompactionOutcome:
    """在每次发起 LLM 调用前预检完整请求 Token 数，一旦超过预检阈值立即先执行四级渐进式压缩再放行调用。"""
    return compact_model_request_to_budget(
        request,
        effective_window=effective_window,
        target_input_budget=precheck_token_threshold,
        model_label=model_label,
    )


def _parse_positive_guard_env_int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        parsed = int(raw)
        return parsed if parsed >= minimum else default
    except ValueError:
        return default


def _has_broken_tool_pairing(messages: Sequence[BaseMessage]) -> bool:
    idx = 0
    n = len(messages)
    while idx < n:
        msg = messages[idx]
        if isinstance(msg, AIMessage) and getattr(msg, "tool_calls", None):
            declared_ids = [
                str(tc.get("id") or "").strip()
                for tc in msg.tool_calls
                if isinstance(tc, Mapping) and str(tc.get("id") or "").strip()
            ]
            idx += 1
            seen_ids: list[str] = []
            while idx < n and isinstance(messages[idx], ToolMessage):
                seen_ids.append(str(getattr(messages[idx], "tool_call_id", "") or "").strip())
                idx += 1
            if seen_ids != declared_ids:
                return True
            continue
        if isinstance(msg, ToolMessage):
            return True
        idx += 1
    return False


def _ensure_unique_message_ids(messages: Sequence[BaseMessage]) -> list[BaseMessage]:
    seen_ids: set[str] = set()
    normalized: list[BaseMessage] = []
    for msg in messages:
        raw_id = getattr(msg, "id", None)
        clean_id = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else ""
        if not clean_id or clean_id in seen_ids:
            new_id = f"haier_msg_{uuid.uuid4().hex}"
            seen_ids.add(new_id)
            normalized.append(msg.model_copy(update={"id": new_id}))
        else:
            seen_ids.add(clean_id)
            normalized.append(msg)
    return normalized


def compact_thread_state_messages(
    messages: Sequence[BaseMessage],
    *,
    existing_summary_text: str | None = None,
    force: bool = False,
    allow_active_turn_compaction: bool = False,
    trigger_tokens: int | None = None,
    target_tokens: int | None = None,
    trigger_messages: int | None = None,
    max_kept_messages: int | None = None,
    model_label: str = "",
) -> StateCompactionOutcome:
    """对存量超大历史 Thread 的持久化消息序列（``state['messages']``）执行零阻塞确定性压缩落盘。

    解决仅在 ``ModelRequest`` 临时副本上做压缩导致历史超大 Thread 在 Checkpoint 中持续膨胀、
    进而在 ``DeerFlowSummarizationMiddleware`` 触发数十轮串行分块摘要阻塞超时的问题：
    - 在 ``before_agent``（早于 ``DeerFlowSummarizationMiddleware.before_model``）及手动 ``/compact`` 兜底路径直接调用；
    - 完整保留框架 ``DynamicContextMiddleware`` 最新日期/记忆锚点与 ``DurableContext`` 快照、当前用户活跃提问及 ``tool_call_id`` 成对合法性；
    - 将历史冗余工具输出、历史思维链与超预算旧轮次持久化折叠为紧凑中文研讨摘要，使存量超大 Thread 一次自愈瘦身。
    """
    raw_list = _ensure_unique_message_ids(list(messages or ()))
    orig_count = len(raw_list)
    orig_tokens = sum(estimate_message_tokens(m) for m in raw_list)
    if orig_count <= 1:
        return StateCompactionOutcome(
            messages=raw_list,
            summary_text=existing_summary_text,
            compacted=False,
            original_tokens=orig_tokens,
            final_tokens=orig_tokens,
            original_message_count=orig_count,
            final_message_count=orig_count,
            removed_message_count=0,
        )

    eff_window = resolve_effective_context_window(None, model_label=model_label)
    eff_trigger_tokens = (
        trigger_tokens
        if (isinstance(trigger_tokens, int) and trigger_tokens >= 256)
        else _parse_positive_guard_env_int("HAIER_STATE_COMPACT_TRIGGER_TOKENS", DEFAULT_STATE_COMPACT_TRIGGER_TOKENS, minimum=256)
    )
    eff_target_tokens = (
        target_tokens
        if (isinstance(target_tokens, int) and target_tokens >= 192)
        else _parse_positive_guard_env_int("HAIER_STATE_COMPACT_TARGET_TOKENS", DEFAULT_STATE_COMPACT_TARGET_TOKENS, minimum=192)
    )
    eff_trigger_tokens = min(eff_trigger_tokens, max(512, int(eff_window * 0.62)))
    eff_target_tokens = min(eff_target_tokens, max(384, int(eff_window * 0.45)), max(192, eff_trigger_tokens - 64))

    eff_trigger_msgs = (
        trigger_messages
        if (isinstance(trigger_messages, int) and trigger_messages >= 4)
        else _parse_positive_guard_env_int("HAIER_STATE_COMPACT_TRIGGER_MESSAGES", DEFAULT_STATE_COMPACT_TRIGGER_MESSAGES, minimum=4)
    )
    eff_max_kept_msgs = (
        max_kept_messages
        if (isinstance(max_kept_messages, int) and max_kept_messages >= 3)
        else _parse_positive_guard_env_int("HAIER_STATE_COMPACT_MAX_KEPT_MESSAGES", DEFAULT_STATE_COMPACT_MAX_KEPT_MESSAGES, minimum=3)
    )

    # 提取需要保留原 ID 的框架锚点消息（仅保留最新一条日期提醒、记忆注入块与 Durable 快照）
    static_sys_msgs: list[BaseMessage] = []
    date_reminder_indices: list[int] = []
    memory_reminder_indices: list[int] = []
    durable_snapshot_indices: list[int] = []

    for idx, msg in enumerate(raw_list):
        kwargs = getattr(msg, "additional_kwargs", None) or {}
        if isinstance(msg, SystemMessage):
            if kwargs.get("dynamic_context_reminder"):
                date_reminder_indices.append(idx)
            else:
                static_sys_msgs.append(msg)
        elif isinstance(msg, HumanMessage) and kwargs.get("dynamic_context_reminder") and str(msg.id or "").endswith("__memory"):
            memory_reminder_indices.append(idx)
        elif _is_durable_context_snapshot(msg):
            durable_snapshot_indices.append(idx)

    pinned_indices: set[int] = set()
    for idx, msg in enumerate(raw_list):
        if isinstance(msg, SystemMessage) and not (getattr(msg, "additional_kwargs", None) or {}).get("dynamic_context_reminder"):
            pinned_indices.add(idx)
    latest_date_msg = raw_list[date_reminder_indices[-1]] if date_reminder_indices else None
    latest_mem_msg = raw_list[memory_reminder_indices[-1]] if memory_reminder_indices else None
    latest_durable_msg = raw_list[durable_snapshot_indices[-1]] if durable_snapshot_indices else None

    all_special_indices = (
        pinned_indices
        | set(date_reminder_indices)
        | set(memory_reminder_indices)
        | set(durable_snapshot_indices)
    )
    conv_msgs: list[BaseMessage] = [m for i, m in enumerate(raw_list) if i not in all_special_indices]

    active_idx = _find_active_user_index(conv_msgs, start_from=0)
    history_msgs: list[BaseMessage] = list(conv_msgs[:active_idx])
    active_msgs: list[BaseMessage] = list(conv_msgs[active_idx:])

    broken_hist_pairing = _has_broken_tool_pairing(history_msgs)
    stale_framework_dups = len(date_reminder_indices) > 1 or len(memory_reminder_indices) > 1 or len(durable_snapshot_indices) > 1

    if not force:
        if not history_msgs and not allow_active_turn_compaction:
            return StateCompactionOutcome(
                messages=raw_list,
                summary_text=existing_summary_text,
                compacted=False,
                original_tokens=orig_tokens,
                final_tokens=orig_tokens,
                original_message_count=orig_count,
                final_message_count=orig_count,
                removed_message_count=0,
            )
        should_trigger = (
            orig_tokens > eff_trigger_tokens
            or (bool(history_msgs) and orig_count >= eff_trigger_msgs)
            or broken_hist_pairing
        )
        if not should_trigger:
            return StateCompactionOutcome(
                messages=raw_list,
                summary_text=existing_summary_text,
                compacted=False,
                original_tokens=orig_tokens,
                final_tokens=orig_tokens,
                original_message_count=orig_count,
                final_message_count=orig_count,
                removed_message_count=0,
            )

    pinned_head: list[BaseMessage] = [
        *static_sys_msgs,
        *([latest_date_msg] if latest_date_msg is not None else []),
        *([latest_mem_msg] if latest_mem_msg is not None else []),
    ]
    durable_slot: list[BaseMessage] = [latest_durable_msg] if latest_durable_msg is not None else []

    def _state_tokens(msgs: Sequence[BaseMessage]) -> int:
        return sum(estimate_message_tokens(m) for m in msgs)

    stages: list[str] = []
    if stale_framework_dups:
        stages.append("state_dedup_framework_anchors")

    # ── Stage S0：剥离历史思维链与重复 <durable_context_update> ──
    s0_changed = False
    for i, m in enumerate(history_msgs):
        stripped_m, ch = _strip_ai_reasoning_content(m)
        if ch:
            history_msgs[i] = stripped_m
            s0_changed = True
    hist_update_indices = [i for i, m in enumerate(history_msgs) if _is_durable_context_update(m)]
    active_has_update = any(_is_durable_context_update(m) for m in active_msgs)
    if hist_update_indices and (active_has_update or len(hist_update_indices) > 1):
        keep_hist_upd = set() if active_has_update else {hist_update_indices[-1]}
        drop_upd = set(hist_update_indices) - keep_hist_upd
        if drop_upd:
            history_msgs = [m for i, m in enumerate(history_msgs) if i not in drop_upd]
            s0_changed = True
    if s0_changed:
        stages.append("state_stage0_strip_reasoning_and_updates")

    # ── Stage S1：压缩历史 ToolMessage、冗长工具参数与历史长篇四模块 AIMessage 报告 ──
    if history_msgs and (
        force or _state_tokens([*pinned_head, *durable_slot, *history_msgs, *active_msgs]) > eff_target_tokens
    ):
        for cap_chars in (900, 380):
            s1_changed = False
            for i, m in enumerate(history_msgs):
                if not force and _state_tokens([*pinned_head, *durable_slot, *history_msgs, *active_msgs]) <= eff_target_tokens:
                    break
                if isinstance(m, ToolMessage):
                    d = digest_tool_message_smart(m, max_chars=cap_chars)
                    if d is not m:
                        history_msgs[i] = d
                        s1_changed = True
                elif isinstance(m, AIMessage) and getattr(m, "tool_calls", None):
                    shrunk_ai = _compact_oversized_tool_call_args_on_ai(m, max_arg_chars=500)
                    if shrunk_ai is not m:
                        history_msgs[i] = shrunk_ai
                        s1_changed = True
            if s1_changed and "state_stage1_history_tool_digest" not in stages:
                stages.append("state_stage1_history_tool_digest")
            if not force and _state_tokens([*pinned_head, *durable_slot, *history_msgs, *active_msgs]) <= eff_target_tokens:
                break

        if force or _state_tokens([*pinned_head, *durable_slot, *history_msgs, *active_msgs]) > eff_target_tokens:
            s1b_changed = False
            for i, m in enumerate(history_msgs):
                if not force and _state_tokens([*pinned_head, *durable_slot, *history_msgs, *active_msgs]) <= eff_target_tokens:
                    break
                if isinstance(m, AIMessage) and not getattr(m, "tool_calls", None):
                    d_ai = digest_ai_report_message_smart(m, max_chars=1000)
                    if d_ai is not m:
                        history_msgs[i] = d_ai
                        s1b_changed = True
            if s1b_changed:
                stages.append("state_stage1b_history_report_digest")

    # ── Stage S2：按原子配对淘汰超预算/超条数旧历史轮次，沉淀持久化历史研讨摘要 ──
    updated_summary_text = existing_summary_text.strip() if isinstance(existing_summary_text, str) and existing_summary_text.strip() else None
    if history_msgs:
        hist_units = _group_atomic_units(history_msgs)
        dropped_hist_units: list[list[BaseMessage]] = []

        def _hist_over_cap(units_list: Sequence[Sequence[BaseMessage]], extra_note: BaseMessage | None = None) -> bool:
            flat = [m for u in units_list for m in u]
            candidate = [*pinned_head, *durable_slot, *([extra_note] if extra_note is not None else []), *flat, *active_msgs]
            if _state_tokens(candidate) > eff_target_tokens:
                return True
            if len(candidate) > eff_max_kept_msgs and len(units_list) > 0:
                return True
            return False

        while hist_units and _hist_over_cap(hist_units):
            dropped_hist_units.append(hist_units.pop(0))

        if force and not dropped_hist_units and len(hist_units) > 2:
            while len(hist_units) > 2:
                dropped_hist_units.append(hist_units.pop(0))

        if dropped_hist_units:
            stages.append("state_stage2_history_turn_eviction")
            seed_units: list[Sequence[BaseMessage]] = list(dropped_hist_units)
            if updated_summary_text and not any(_is_compaction_note(m) for u in dropped_hist_units for m in u):
                seed_units.insert(
                    0,
                    [
                        HumanMessage(
                            content=updated_summary_text[:360],
                            additional_kwargs={"hide_from_ui": True, _HAIER_COMPACT_NOTE_KEY: True},
                        )
                    ],
                )
            hist_note = _summarize_dropped_units_brief(
                seed_units,
                label="历史多轮研讨自动压缩摘要",
                max_chars=1200,
            )
            if hist_note is not None:
                hist_note = hist_note.model_copy(update={"id": f"haier_state_compact_{uuid.uuid4().hex[:12]}"})
                updated_summary_text = _extract_content_text(hist_note.content).strip()
                while hist_units and _hist_over_cap(hist_units, extra_note=hist_note):
                    hist_units.pop(0)
                history_msgs = [hist_note, *[m for u in hist_units for m in u]]
            else:
                history_msgs = [m for u in hist_units for m in u]

    # ── Stage S3：当允许压缩活跃轮次（手动 /compact 或单轮中段状态超大）时收敛已完成工具批次 ──
    if (allow_active_turn_compaction or force) and len(active_msgs) > 2:
        over_active_budget = (
            _state_tokens([*pinned_head, *durable_slot, *history_msgs, *active_msgs]) > eff_target_tokens
            or (force and len(active_msgs) > 4)
        )
        if over_active_budget:
            user_anchor = active_msgs[0]
            has_terminal_answer = isinstance(active_msgs[-1], AIMessage) and not (
                getattr(active_msgs[-1], "tool_calls", None)
                or (getattr(active_msgs[-1], "additional_kwargs", None) or {}).get("tool_calls")
            )
            terminal_tail: list[BaseMessage] = [active_msgs[-1]] if has_terminal_answer else []
            middle_msgs: list[BaseMessage] = list(active_msgs[1:-1] if has_terminal_answer else active_msgs[1:])

            for i, m in enumerate(middle_msgs):
                if isinstance(m, AIMessage):
                    sm, _ = _strip_ai_reasoning_content(m)
                    middle_msgs[i] = _compact_oversized_tool_call_args_on_ai(sm, max_arg_chars=600) if isinstance(sm, AIMessage) else sm

            for cap_chars in (1400, 480):
                s3_digested = False
                for i, m in enumerate(middle_msgs):
                    if not force and _state_tokens([*pinned_head, *durable_slot, *history_msgs, user_anchor, *middle_msgs, *terminal_tail]) <= eff_target_tokens:
                        break
                    if isinstance(m, ToolMessage):
                        d = digest_tool_message_smart(m, max_chars=cap_chars)
                        if d is not m:
                            middle_msgs[i] = d
                            s3_digested = True
                if s3_digested and "state_stage3a_active_tool_digest" not in stages:
                    stages.append("state_stage3a_active_tool_digest")
                if not force and _state_tokens([*pinned_head, *durable_slot, *history_msgs, user_anchor, *middle_msgs, *terminal_tail]) <= eff_target_tokens:
                    break

            mid_units = _group_atomic_units(middle_msgs)
            dropped_mid_units: list[list[BaseMessage]] = []
            keep_min_units = 0 if terminal_tail else 1
            while len(mid_units) > keep_min_units and (
                _state_tokens([*pinned_head, *durable_slot, *history_msgs, user_anchor, *[m for u in mid_units for m in u], *terminal_tail]) > eff_target_tokens
                or (force and len(mid_units) > max(1, keep_min_units))
            ):
                dropped_mid_units.append(mid_units.pop(0))

            if dropped_mid_units:
                stages.append("state_stage3b_active_batch_fold")
                mid_note = _summarize_dropped_units_brief(
                    dropped_mid_units,
                    label="前序已采集内部台账与公开情报持久化归档摘要",
                    max_chars=1200,
                )
                kept_mid_flat = [m for u in mid_units for m in u]
                if mid_note is not None:
                    mid_note = mid_note.model_copy(update={"id": f"haier_turn_compact_{uuid.uuid4().hex[:12]}"})
                    if updated_summary_text is None:
                        updated_summary_text = _extract_content_text(mid_note.content).strip()
                    active_msgs = [user_anchor, mid_note, *kept_mid_flat, *terminal_tail]
                else:
                    active_msgs = [user_anchor, *kept_mid_flat, *terminal_tail]
            else:
                active_msgs = [user_anchor, *middle_msgs, *terminal_tail]

    # ── Stage S4：对过大的 Durable 快照执行预算裁剪 ──
    if durable_slot and _state_tokens([*pinned_head, *durable_slot, *history_msgs, *active_msgs]) > eff_target_tokens:
        shrunk_durable = _truncate_message_text_to_token_budget(
            durable_slot[0],
            target_tokens=max(96, eff_target_tokens // 5),
        )
        if shrunk_durable is not durable_slot[0]:
            durable_slot = [shrunk_durable]
            stages.append("state_stage4_durable_snapshot_trim")

    repaired_conv = _repair_tool_call_pairing([*history_msgs, *active_msgs])
    if broken_hist_pairing and "state_repair_tool_pairing" not in stages:
        stages.append("state_repair_tool_pairing")

    assembled_state = _ensure_unique_message_ids([*pinned_head, *durable_slot, *repaired_conv])
    final_tokens = _state_tokens(assembled_state)
    final_count = len(assembled_state)
    did_compact = bool(stages) or final_count < orig_count or final_tokens < orig_tokens

    if not did_compact:
        return StateCompactionOutcome(
            messages=raw_list,
            summary_text=existing_summary_text,
            compacted=False,
            original_tokens=orig_tokens,
            final_tokens=orig_tokens,
            original_message_count=orig_count,
            final_message_count=orig_count,
            removed_message_count=0,
        )

    return StateCompactionOutcome(
        messages=assembled_state,
        summary_text=updated_summary_text,
        compacted=True,
        original_tokens=orig_tokens,
        final_tokens=final_tokens,
        original_message_count=orig_count,
        final_message_count=final_count,
        removed_message_count=max(0, orig_count - final_count),
        stages_applied=tuple(stages),
    )


async def should_prefer_deterministic_thread_compaction(
    accessor: Any,
    thread_id: str,
) -> bool:
    """判断存量 Thread 是否已膨胀至直接采用零阻塞确定性状态压缩更优的水位（避免数十轮串行摘要阻塞超时）。"""
    read_config = {"configurable": {"thread_id": thread_id, "checkpoint_ns": ""}}
    snapshot = await accessor.aget(read_config)
    channel_values = getattr(snapshot, "values", None) or {}
    messages = channel_values.get("messages")
    if not isinstance(messages, list) or len(messages) < 2:
        return False
    fast_tokens = _parse_positive_guard_env_int(
        "HAIER_MANUAL_COMPACT_FASTPATH_TOKENS",
        DEFAULT_MANUAL_DETERMINISTIC_FASTPATH_TOKENS,
        minimum=2048,
    )
    fast_msgs = _parse_positive_guard_env_int(
        "HAIER_MANUAL_COMPACT_FASTPATH_MESSAGES",
        DEFAULT_MANUAL_DETERMINISTIC_FASTPATH_MESSAGES,
        minimum=6,
    )
    if len(messages) >= fast_msgs:
        return True
    total_tokens = sum(estimate_message_tokens(m) for m in messages)
    return total_tokens >= fast_tokens


async def deterministic_compact_thread_checkpoint(
    accessor: Any,
    thread_id: str,
    *,
    force: bool = True,
) -> Any:
    """对存量超大历史 Thread 执行零 LLM 阻塞的确定性 Checkpoint 持久化压缩（供飞书 ``/compact`` 快速自愈与异常兜底使用）。"""
    from langgraph.types import Overwrite

    from deerflow.runtime.checkpoint_history import recent_checkpoint_history
    from deerflow.runtime.context_compaction import (
        ContextCompactionPendingWork,
        ThreadCompactionResult,
        _checkpoint_agent_binding,
    )
    from deerflow.runtime.context_keys import (
        CHECKPOINT_AGENT_NAME_METADATA_KEY,
        DEFAULT_AGENT_NAME_METADATA_VALUE,
    )
    from deerflow.runtime.goal import _call_checkpointer_method

    read_config = {"configurable": {"thread_id": thread_id, "checkpoint_ns": ""}}
    snapshot = await accessor.aget(read_config)
    snapshot_config = snapshot.config or {}
    checkpoint_id = snapshot_config.get("configurable", {}).get("checkpoint_id")
    if not checkpoint_id:
        raise LookupError(f"Thread {thread_id} checkpoint not found")

    checkpoint_tuple = await _call_checkpointer_method(accessor, "aget_tuple", "get_tuple", read_config)
    if checkpoint_tuple is None:
        raise ContextCompactionPendingWork(
            "Thread checkpoint is unavailable. Cannot verify pending execution before compacting."
        )
    pending_sends = (checkpoint_tuple.checkpoint.get("channel_values") or {}).get("__pregel_tasks")
    pending_writes = getattr(checkpoint_tuple, "pending_writes", ()) or ()
    interrupted_task_ids = {
        write[0]
        for write in pending_writes
        if isinstance(write, (list, tuple)) and len(write) >= 2 and write[1] == "__interrupt__"
    }
    resumed_task_ids = {
        write[0]
        for write in pending_writes
        if isinstance(write, (list, tuple)) and len(write) >= 2 and write[1] == "__resume__"
    }
    history_checked = False
    history_pending = False
    async for historical_tuple in recent_checkpoint_history(getattr(accessor, "checkpointer", None), read_config):
        history_checked = True
        writes = list(getattr(historical_tuple, "pending_writes", ()) or ())
        if any(isinstance(write, (list, tuple)) and len(write) >= 2 and write[1] == "__resume__" for write in writes):
            break
        if any(isinstance(write, (list, tuple)) and len(write) >= 2 and write[1] == "__interrupt__" for write in writes):
            history_pending = True
            break
    pending_next = getattr(snapshot, "next", None) or ()
    snapshot_interrupts = bool(pending_next) and any(
        getattr(task, "interrupts", None) or () for task in (getattr(snapshot, "tasks", None) or ())
    )
    if pending_sends or snapshot_interrupts or history_pending or (
        not history_checked and interrupted_task_ids - resumed_task_ids
    ):
        raise ContextCompactionPendingWork(
            "Thread has resumable pending execution. Resume the paused run before compacting."
        )

    channel_values = snapshot.values or {}
    messages = channel_values.get("messages")
    if not isinstance(messages, list) or len(messages) < 2:
        return ThreadCompactionResult(thread_id=thread_id, compacted=False, reason="not_enough_messages")

    raw_summary = channel_values.get("summary_text")
    existing_summary = raw_summary if isinstance(raw_summary, str) else None
    det_outcome = compact_thread_state_messages(
        messages,
        existing_summary_text=existing_summary,
        force=force,
        allow_active_turn_compaction=True,
    )
    if not det_outcome.compacted:
        return ThreadCompactionResult(
            thread_id=thread_id,
            compacted=False,
            reason="not_enough_messages",
            total_tokens=det_outcome.final_tokens,
        )

    binding_known, checkpoint_agent_name = _checkpoint_agent_binding(getattr(snapshot, "metadata", None))
    update_config = dict(snapshot.config)
    if binding_known:
        update_config["metadata"] = {
            CHECKPOINT_AGENT_NAME_METADATA_KEY: (
                DEFAULT_AGENT_NAME_METADATA_VALUE if checkpoint_agent_name is None else checkpoint_agent_name
            )
        }
    update_payload: dict[str, Any] = {
        "messages": Overwrite(list(det_outcome.messages)),
    }
    if det_outcome.summary_text is not None:
        update_payload["summary_text"] = det_outcome.summary_text
    updated_config = await accessor.aupdate(
        update_config,
        update_payload,
        as_node="manual_compaction",
    )
    new_checkpoint_id = updated_config.get("configurable", {}).get("checkpoint_id")
    effective_removed = det_outcome.removed_message_count if det_outcome.removed_message_count > 0 else 1

    return ThreadCompactionResult(
        thread_id=thread_id,
        compacted=True,
        removed_message_count=effective_removed,
        preserved_message_count=det_outcome.final_message_count,
        summary_updated=bool(det_outcome.summary_text),
        checkpoint_id=new_checkpoint_id,
        total_tokens=det_outcome.final_tokens,
    )
