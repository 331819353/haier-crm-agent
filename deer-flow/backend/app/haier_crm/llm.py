"""面向 DeerFlow ``config.yaml`` 的海尔大模型网关（``modelapi.haier.net``）自适应封装。

原生优先读取海尔 AI 模型网关环境变量（``AI_BUSINESS_MODEL``、``AI_BASE_URL``、``AI_API_KEY``），
并向后兼容通用变量（``LLM_MODEL`` / ``OPENAI_MODEL``、``LLM_BASE_URL`` / ``OPENAI_BASE_URL`` /
``OPENAI_API_BASE``、``LLM_API_KEY`` / ``OPENAI_API_KEY``），默认回退模型为 ``DeepSeek-V4-Flash``。
同时内置多轮工具调用历史消息规范化（确保携带 ``tool_calls`` 的助手消息 ``content`` 不为 ``null``），
保障 ``DeepSeek-V4-Flash`` 在多轮 MCP 工具调用与公开情报检索中的稳定性，并支持离线单元测试无密钥装配。
"""

from __future__ import annotations

import os
from typing import Any

from langchain_core.language_models import LanguageModelInput
from langchain_core.messages import AIMessage

from deerflow.models.assistant_payload_replay import restore_assistant_payloads, restore_reasoning_content
from deerflow.models.patched_openai import PatchedChatOpenAI

DEFAULT_HAIER_AI_MODEL = "DeepSeek-V4-Flash"
OFFLINE_API_KEY_PLACEHOLDER = "sk-offline-placeholder-set-AI_API_KEY"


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

        super().__init__(**kwargs)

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
        return payload
