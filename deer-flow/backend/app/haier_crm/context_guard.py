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
MIN_REPORT_OUTPUT_RESERVE_TOKENS = 4_096
MIN_TOOL_STEP_OUTPUT_RESERVE_TOKENS = 2_048
MIN_EMERGENCY_OUTPUT_TOKENS = 1_024

_HAIER_COMPACT_NOTE_KEY = "haier_auto_compaction_note"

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


def digest_tool_message_smart(tool_msg: ToolMessage, *, max_chars: int) -> ToolMessage:
    """在严守业务溯源元数据（CRM 快照日期/聚合统计头、公开情报渠道名与可信度）的前提下压缩 ``ToolMessage``。"""
    raw_text = _extract_content_text(tool_msg.content)
    if len(raw_text) <= max_chars:
        return tool_msg

    max_chars = max(160, max_chars)
    omitted_placeholder_reserve = 64
    usable = max(96, max_chars - omitted_placeholder_reserve)
    tool_name = str(getattr(tool_msg, "name", "") or "")

    # 政企 CRM-MCP 快照与国内权威情报结果头部集中存放快照日期、全量聚合统计、渠道名与可信度，头部配比 75% / 尾部 25%
    head_ratio = 0.78 if tool_name in {"opportunity_mcp_query", "web_search", "web_fetch"} else 0.68
    head_budget = max(64, int(usable * head_ratio))
    tail_budget = max(32, usable - head_budget)

    head_end = _snap_newline_before(raw_text, min(len(raw_text), head_budget))
    tail_start = _snap_newline_after(raw_text, max(head_end, len(raw_text) - tail_budget))
    elided = max(0, tail_start - head_end)
    if elided == 0:
        return tool_msg

    compacted_text = (
        f"{raw_text[:head_end].rstrip()}\n"
        f"[...已自动压缩中间 {elided} 字符明细以适配模型上下文窗口，关键统计头与首尾事实已完整保留...]\n"
        f"{raw_text[tail_start:].lstrip()}"
    )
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


def _find_active_user_index(messages: Sequence[BaseMessage], *, start_from: int) -> int:
    for idx in range(len(messages) - 1, start_from - 1, -1):
        if is_genuine_user_message(messages[idx]):
            return idx
    for idx in range(len(messages) - 1, start_from - 1, -1):
        if isinstance(messages[idx], HumanMessage) and not _is_compaction_note(messages[idx]):
            return idx
    return start_from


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
        budget = max(256, min(int(window * DEFAULT_INPUT_SAFETY_RATIO), window - desired_out_reserve))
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
