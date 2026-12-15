"""面向 DeerFlow ``config.yaml`` 的海尔大模型网关（``modelapi.haier.net``）自适应封装。

原生优先读取海尔 AI 模型网关环境变量（``AI_BUSINESS_MODEL``、``AI_BASE_URL``、``AI_API_KEY``），
并向后兼容通用变量（``LLM_MODEL`` / ``OPENAI_MODEL``、``LLM_BASE_URL`` / ``OPENAI_BASE_URL`` /
``OPENAI_API_BASE``、``LLM_API_KEY`` / ``OPENAI_API_KEY``），默认回退模型为 ``DeepSeek-V4-Flash``。
同时内置多轮工具调用历史消息规范化（确保携带 ``tool_calls`` 的助手消息 ``content`` 不为 ``null``），
保障 ``DeepSeek-V4-Flash`` 在多轮 MCP 工具调用与公开情报检索中的稳定性，并支持离线单元测试无密钥装配。
"""

from __future__ import annotations

import asyncio
import http.cookiejar
import os
import threading
import weakref
from typing import Any

import httpx
from langchain_core.language_models import LanguageModelInput
from langchain_core.messages import AIMessage, BaseMessage
from openai import DefaultAsyncHttpxClient, DefaultHttpxClient

from app.haier_crm.context_guard import (
    estimate_message_tokens,
    estimate_text_tokens,
    estimate_tools_tokens,
    extract_overflow_limit_and_usage,
    is_haier_context_overflow_error,
    record_learned_provider_context_window,
    resolve_effective_context_window,
    resolve_pre_llm_input_token_threshold,
)
from deerflow.models.assistant_payload_replay import restore_assistant_payloads, restore_reasoning_content
from deerflow.models.patched_openai import PatchedChatOpenAI

DEFAULT_HAIER_AI_MODEL = "DeepSeek-V4-Flash"
OFFLINE_API_KEY_PLACEHOLDER = "sk-offline-placeholder-set-AI_API_KEY"

# 跨会话复用海尔大模型网关（modelapi.haier.net）TCP/TLS 长连接池：
# DeerFlow 每次会话轮次、自动生成标题与摘要均会实例化新的 ChatOpenAI，复用连接池可消除 10+ 人瞬时并发时的重复 TLS 握手与连接句柄泄漏
_LLM_HTTP_POOL_LIMITS = httpx.Limits(
    max_connections=128,
    max_keepalive_connections=32,
    keepalive_expiry=60.0,
)
_LLM_DEFAULT_POOL_TIMEOUT = httpx.Timeout(connect=10.0, read=600.0, write=60.0, pool=30.0)
_LLM_POOL_LOCK = threading.Lock()
_SHARED_LLM_SYNC_CLIENT: httpx.Client | None = None
_SHARED_LLM_ASYNC_CLIENTS_BY_LOOP: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient] = (
    weakref.WeakKeyDictionary()
)


def _get_shared_llm_sync_client() -> httpx.Client:
    """获取进程级线程安全同步大模型 HTTP 长连接池。"""
    global _SHARED_LLM_SYNC_CLIENT
    client = _SHARED_LLM_SYNC_CLIENT
    if client is not None and not client.is_closed:
        return client
    with _LLM_POOL_LOCK:
        if _SHARED_LLM_SYNC_CLIENT is None or _SHARED_LLM_SYNC_CLIENT.is_closed:
            jar = http.cookiejar.CookieJar(policy=http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
            _SHARED_LLM_SYNC_CLIENT = DefaultHttpxClient(
                limits=_LLM_HTTP_POOL_LIMITS,
                timeout=_LLM_DEFAULT_POOL_TIMEOUT,
                cookies=jar,
            )
        return _SHARED_LLM_SYNC_CLIENT


def _get_shared_llm_async_client_if_loop_active() -> httpx.AsyncClient | None:
    """在存在活跃事件循环时返回绑定该事件循环的共享异步大模型 HTTP 长连接池。"""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return None
    if loop.is_closed():
        return None
    client = _SHARED_LLM_ASYNC_CLIENTS_BY_LOOP.get(loop)
    if client is not None and not client.is_closed:
        return client
    with _LLM_POOL_LOCK:
        client = _SHARED_LLM_ASYNC_CLIENTS_BY_LOOP.get(loop)
        if client is None or client.is_closed:
            jar = http.cookiejar.CookieJar(policy=http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
            client = DefaultAsyncHttpxClient(
                limits=_LLM_HTTP_POOL_LIMITS,
                timeout=_LLM_DEFAULT_POOL_TIMEOUT,
                cookies=jar,
            )
            _SHARED_LLM_ASYNC_CLIENTS_BY_LOOP[loop] = client
        return client


def _clean_env_value(name: str) -> str:
    """读取环境变量并忽略空白或 ``<...>`` 模板占位符。"""
    raw = os.getenv(name, "")
    if not isinstance(raw, str):
        return ""
    stripped = raw.strip()
    if stripped.startswith("<") and stripped.endswith(">"):
        return ""
    return stripped


def _clean_explicit_value(val: Any) -> str:
    if not isinstance(val, str):
        return ""
    stripped = val.strip()
    if stripped.startswith("<") and stripped.endswith(">"):
        return ""
    return stripped


def _normalize_deepseek_tool_turn(payload_msg: dict[str, Any], orig_msg: AIMessage) -> None:
    """规范化多轮工具调用中的历史助手消息，兼容 DeepSeek 系列网关对 ``content`` 非空字符串的要求。"""
    restore_reasoning_content(payload_msg, orig_msg)
    if payload_msg.get("tool_calls") and payload_msg.get("content") is None:
        payload_msg["content"] = ""


class EnvAwareChatOpenAI(PatchedChatOpenAI):
    """按 ``AI_*`` -> ``LLM_*`` -> ``OPENAI_*`` 优先级动态解析海尔模型网关参数的 ``ChatOpenAI`` 子类。"""

    def __init__(self, **kwargs: Any) -> None:
        env_model = (
            _clean_env_value("AI_BUSINESS_MODEL")
            or _clean_env_value("LLM_MODEL")
            or _clean_env_value("OPENAI_MODEL")
        )
        explicit_model = _clean_explicit_value(kwargs.get("model"))
        if env_model:
            kwargs["model"] = env_model
        elif explicit_model:
            kwargs["model"] = explicit_model
        else:
            kwargs["model"] = DEFAULT_HAIER_AI_MODEL

        env_base_url = (
            _clean_env_value("AI_BASE_URL")
            or _clean_env_value("LLM_BASE_URL")
            or _clean_env_value("OPENAI_BASE_URL")
            or _clean_env_value("OPENAI_API_BASE")
        )
        explicit_base_url = _clean_explicit_value(kwargs.get("base_url")) or _clean_explicit_value(
            kwargs.get("openai_api_base")
        )
        if env_base_url:
            kwargs["base_url"] = env_base_url
            kwargs.pop("openai_api_base", None)
        elif explicit_base_url:
            kwargs["base_url"] = explicit_base_url
            kwargs.pop("openai_api_base", None)
        else:
            kwargs.pop("base_url", None)
            kwargs.pop("openai_api_base", None)

        env_api_key = (
            _clean_env_value("AI_API_KEY")
            or _clean_env_value("LLM_API_KEY")
            or _clean_env_value("OPENAI_API_KEY")
        )
        explicit_api_key = _clean_explicit_value(kwargs.get("api_key"))
        if env_api_key:
            kwargs["api_key"] = env_api_key
        elif explicit_api_key:
            kwargs["api_key"] = explicit_api_key
        else:
            # 离线构建智能体与单元测试时使用的无害占位符，在真正发起模型网络调用前不会触发外部请求。
            kwargs["api_key"] = OFFLINE_API_KEY_PLACEHOLDER

        if kwargs.get("http_client") is None and kwargs.get("client") is None:
            kwargs["http_client"] = _get_shared_llm_sync_client()
        if kwargs.get("http_async_client") is None and kwargs.get("async_client") is None:
            shared_async = _get_shared_llm_async_client_if_loop_active()
            if shared_async is not None:
                kwargs["http_async_client"] = shared_async

        super().__init__(**kwargs)

    @staticmethod
    def _truncate_wire_text_to_tokens(text: str, target_tokens: int) -> str:
        """在传输层通过二分搜索对超长字符串执行首尾保留收敛（头部 65% + 尾部 35%），确保指令头与尾部格式约束均不丢失。"""
        if not text or estimate_text_tokens(text) <= target_tokens:
            return text
        notice = "\n[...输入片段超出模型窗口，已自动收敛中间冗余明细...]\n"
        low, high = 48, len(text) - 1
        best = text[:160] + notice if len(text) > 160 else text[: max(1, target_tokens // 2)]
        while low <= high:
            mid = (low + high) // 2
            head_len = int(mid * 0.65)
            tail_len = max(0, mid - head_len)
            cand = text[:head_len] + notice + (text[-tail_len:] if tail_len else "")
            if estimate_text_tokens(cand) <= target_tokens:
                best = cand
                low = mid + 1
            else:
                high = mid - 1
        return best

    @staticmethod
    def _group_wire_atomic_units(msgs: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
        """将携带 ``tool_calls`` 的 ``assistant`` 消息与紧随其后的 ``tool`` 消息绑定为不可拆分的原子组。"""
        units: list[list[dict[str, Any]]] = []
        idx = 0
        n = len(msgs)
        while idx < n:
            m = msgs[idx]
            unit = [m]
            idx += 1
            if isinstance(m, dict) and m.get("role") == "assistant" and m.get("tool_calls"):
                while idx < n and isinstance(msgs[idx], dict) and msgs[idx].get("role") == "tool":
                    unit.append(msgs[idx])
                    idx += 1
            units.append(unit)
        return units

    @staticmethod
    def _repair_wire_tool_pairing(raw_msgs: list[Any]) -> None:
        """校验并修复传输层字典消息中 ``assistant(tool_calls)`` 与 ``tool`` 的严格一一配对关系。"""
        if not raw_msgs or not all(isinstance(m, dict) for m in raw_msgs):
            return
        repaired: list[dict[str, Any]] = []
        idx = 0
        n = len(raw_msgs)
        while idx < n:
            m = raw_msgs[idx]
            tcs = m.get("tool_calls") if m.get("role") == "assistant" else None
            if isinstance(tcs, list) and tcs:
                declared_ids: list[str] = []
                for tc in tcs:
                    if isinstance(tc, dict):
                        tc_id = str(tc.get("id") or "").strip()
                        if tc_id and tc_id not in declared_ids:
                            declared_ids.append(tc_id)
                repaired.append(m)
                idx += 1
                if not declared_ids:
                    continue
                matched: dict[str, dict[str, Any]] = {}
                while idx < n and raw_msgs[idx].get("role") == "tool":
                    tm = raw_msgs[idx]
                    t_id = str(tm.get("tool_call_id") or "").strip()
                    if t_id in declared_ids and t_id not in matched:
                        matched[t_id] = tm
                    idx += 1
                for tc_id in declared_ids:
                    if tc_id in matched:
                        repaired.append(matched[tc_id])
                    else:
                        repaired.append(
                            {
                                "role": "tool",
                                "tool_call_id": tc_id,
                                "content": "[该工具历史输出已随上下文窗口自动归档压缩]",
                            }
                        )
                continue
            if m.get("role") == "tool":
                idx += 1
                continue
            repaired.append(m)
            idx += 1
        raw_msgs[:] = repaired

    def _compact_wire_messages_in_place(self, raw_msgs: list[Any], *, target_msg_tokens: int) -> None:
        """在 HTTP 传输序列化前对任意消息数的请求执行无损协议结构收敛（覆盖单消息摘要、双消息记忆更新/目标评估及多轮直调）。"""

        def _total_tokens(items: list[Any]) -> int:
            return sum(estimate_message_tokens(m) for m in items)

        if _total_tokens(raw_msgs) <= target_msg_tokens:
            return

        # 1) 剥离历史 assistant 消息上的 reasoning_content 思维链，释放无效重放开销
        for idx in range(len(raw_msgs) - 1):
            m = raw_msgs[idx]
            if isinstance(m, dict) and m.get("role") == "assistant" and m.get("reasoning_content"):
                cleaned = dict(m)
                cleaned.pop("reasoning_content", None)
                raw_msgs[idx] = cleaned
                if _total_tokens(raw_msgs) <= target_msg_tokens:
                    return

        # 2) 从旧到新分档收敛 role=="tool" 的超长返回文本（保留首部 72% + 尾部 28%）
        for cap_chars in (1200, 420):
            for idx, m in enumerate(raw_msgs):
                if _total_tokens(raw_msgs) <= target_msg_tokens:
                    return
                if isinstance(m, dict) and m.get("role") == "tool" and isinstance(m.get("content"), str):
                    txt = m["content"]
                    if len(txt) > cap_chars:
                        head_c = int(cap_chars * 0.72)
                        tail_c = max(24, cap_chars - head_c)
                        raw_msgs[idx] = {
                            **m,
                            "content": f"{txt[:head_c]}\n[...工具明细已自动收敛...]\n{txt[-tail_c:]}",
                        }

        # 3) 多消息序列（len > 2）按原子配对淘汰旧历史单元，严守 assistant(tool_calls) <-> tool 成对协议
        if len(raw_msgs) > 2 and _total_tokens(raw_msgs) > target_msg_tokens and all(isinstance(m, dict) for m in raw_msgs):
            dict_msgs: list[dict[str, Any]] = list(raw_msgs)
            sys_end = 0
            while sys_end < len(dict_msgs) and dict_msgs[sys_end].get("role") in {"system", "developer"}:
                sys_end += 1
            sys_prefix = dict_msgs[:sys_end]

            last_user_idx = -1
            for idx in range(len(dict_msgs) - 1, sys_end - 1, -1):
                if dict_msgs[idx].get("role") == "user":
                    last_user_idx = idx
                    break

            if last_user_idx > sys_end:
                hist_units = self._group_wire_atomic_units(dict_msgs[sys_end:last_user_idx])
                active_tail = dict_msgs[last_user_idx:]
                while hist_units and _total_tokens([*sys_prefix, *[x for u in hist_units for x in u], *active_tail]) > target_msg_tokens:
                    hist_units.pop(0)
                dict_msgs = [*sys_prefix, *[x for u in hist_units for x in u], *active_tail]
                last_user_idx = len(sys_prefix) + sum(len(u) for u in hist_units)

            if 0 <= last_user_idx < len(dict_msgs) - 1 and _total_tokens(dict_msgs) > target_msg_tokens:
                head_keep = dict_msgs[: last_user_idx + 1]
                tail_units = self._group_wire_atomic_units(dict_msgs[last_user_idx + 1 :])
                while tail_units and _total_tokens([*head_keep, *[x for u in tail_units for x in u]]) > target_msg_tokens:
                    tail_units.pop(0)
                dict_msgs = [*head_keep, *[x for u in tail_units for x in u]]

            raw_msgs[:] = dict_msgs
            if _total_tokens(raw_msgs) <= target_msg_tokens:
                return

        # 4) 单消息 / 双消息（如 [system, giant_user] 的 MemoryUpdater、GoalEvaluator、oneshot_llm）或极端单条巨型消息二分首尾收敛
        #    优先裁剪非 system/developer 消息，完整保护系统提示词与 JSON 输出 Schema 约束
        candidate_indices = sorted(
            [
                idx
                for idx, m in enumerate(raw_msgs)
                if isinstance(m, dict) and isinstance(m.get("content"), str) and len(m["content"]) > 128
            ],
            key=lambda i: (
                1 if raw_msgs[i].get("role") in {"system", "developer"} else 0,
                -estimate_message_tokens(raw_msgs[i]),
            ),
        )
        for idx in candidate_indices:
            current_total = _total_tokens(raw_msgs)
            if current_total <= target_msg_tokens:
                break
            msg_dict = raw_msgs[idx]
            this_msg_tokens = estimate_message_tokens(msg_dict)
            others_tokens = current_total - this_msg_tokens
            allowed_for_this_text = max(64, target_msg_tokens - others_tokens - 12)
            if allowed_for_this_text < estimate_text_tokens(msg_dict["content"]):
                raw_msgs[idx] = {
                    **msg_dict,
                    "content": self._truncate_wire_text_to_tokens(msg_dict["content"], allowed_for_this_text),
                }
        self._repair_wire_tool_pairing(raw_msgs)

    def _enforce_wire_payload_headroom(self, payload: dict[str, Any]) -> None:
        """在底层传输序列化边界守护 ``prompt_tokens + max_tokens <= context_window``。

        同时覆盖主/子智能体调用与绕过业务中间件的一切后台内部模型调用（例如 ``DeerFlowSummarizationMiddleware``
        单消息摘要、``MemoryUpdater`` 双消息记忆提炼、``GoalEvaluator`` 目标评估、``TitleMiddleware`` 与 ``run_oneshot_llm``）：
        1. 若单条或多条传输消息（含经 HTML/XML 转义膨胀或附带大量历史记忆的 `[system, user]`）超出安全输入上限，
           自动在不破坏协议配对与系统 Schema 指令的前提下收敛冗余内容；
        2. 若 ``wire_input_tokens + max_tokens`` 超过有效窗口安全上限，自动下调本次请求 ``max_tokens`` / ``max_completion_tokens``，
           彻底杜绝因固定 ``max_tokens: 12288`` 输出预留挤爆网关总窗口。
        """
        raw_msgs = payload.get("messages")
        if not isinstance(raw_msgs, list) or not raw_msgs:
            return

        model_label = str(getattr(self, "model_name", None) or getattr(self, "model", None) or DEFAULT_HAIER_AI_MODEL)
        window = resolve_effective_context_window(self, model_label=model_label)
        tools = payload.get("tools")
        tools_tokens = estimate_tools_tokens(tools) if isinstance(tools, list) else 0
        msg_tokens = sum(estimate_message_tokens(m) for m in raw_msgs)
        wire_input_tokens = 12 + tools_tokens + msg_tokens

        max_safe_input = resolve_pre_llm_input_token_threshold(window)
        if wire_input_tokens > max_safe_input:
            target_msg_tokens = max(128, max_safe_input - tools_tokens - 16)
            self._compact_wire_messages_in_place(raw_msgs, target_msg_tokens=target_msg_tokens)
            self._repair_wire_tool_pairing(raw_msgs)
            wire_input_tokens = 12 + tools_tokens + sum(estimate_message_tokens(m) for m in raw_msgs)

        for max_key in ("max_tokens", "max_completion_tokens"):
            declared_cap = payload.get(max_key)
            if isinstance(declared_cap, int) and not isinstance(declared_cap, bool) and declared_cap > 0:
                safe_total_ceiling = max(384, int(window * 0.96))
                if wire_input_tokens + declared_cap > safe_total_ceiling:
                    remaining = max(128, window - wire_input_tokens - 48)
                    clamped = max(128, min(declared_cap, max(256, safe_total_ceiling - wire_input_tokens), remaining))
                    if clamped < declared_cap:
                        payload[max_key] = clamped

    def _learn_smaller_window_on_overflow(self, exc: BaseException) -> bool:
        """当直连调用捕获网关上下文超限错误时，自动学习真实窗口并返回是否发现了更小的窗口上限。"""
        if not is_haier_context_overflow_error(exc):
            return False
        model_label = str(getattr(self, "model_name", None) or getattr(self, "model", None) or DEFAULT_HAIER_AI_MODEL)
        prev_window = resolve_effective_context_window(self, model_label=model_label)
        provider_limit, _, _ = extract_overflow_limit_and_usage(exc)
        if provider_limit is None:
            return False
        learned = record_learned_provider_context_window(model_label, provider_limit)
        return learned is not None and learned < prev_window

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: Any = None,
        **kwargs: Any,
    ) -> Any:
        try:
            return super()._generate(messages, stop=stop, run_manager=run_manager, **kwargs)
        except BaseException as exc:
            if self._learn_smaller_window_on_overflow(exc):
                return super()._generate(messages, stop=stop, run_manager=run_manager, **kwargs)
            raise

    async def _agenerate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: Any = None,
        **kwargs: Any,
    ) -> Any:
        try:
            return await super()._agenerate(messages, stop=stop, run_manager=run_manager, **kwargs)
        except BaseException as exc:
            if self._learn_smaller_window_on_overflow(exc):
                return await super()._agenerate(messages, stop=stop, run_manager=run_manager, **kwargs)
            raise

    def _get_request_payload(
        self,
        input_: LanguageModelInput,
        *,
        stop: list[str] | None = None,
        **kwargs: Any,
    ) -> dict:
        original_messages = self._convert_input(input_).to_messages()
        payload = super()._get_request_payload(input_, stop=stop, **kwargs)
        restore_assistant_payloads(
            payload.get("messages", []),
            original_messages,
            _normalize_deepseek_tool_turn,
        )
        self._enforce_wire_payload_headroom(payload)
        return payload
