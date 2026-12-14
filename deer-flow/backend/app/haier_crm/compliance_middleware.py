"""海尔政企 CRM《战略用户商机智能分析》数据源隔离与报告口径强制合规中间件。

在智能体全生命周期强制执行以下两项核心约束：
1. **本地上传文件物理屏蔽（``SKILL.md`` 第 2.3 节规则 5 与步骤 0）**：
   - 剥离 ``HumanMessage.additional_kwargs["files"]``、清空状态中的 ``uploaded_files``，
     并移除 ``UploadsMiddleware`` 注入的任何 ``<current_uploads>...</current_uploads>`` 标签块。
   - 隐藏并拦截 ``list_uploaded_files`` 与 ``view_image`` / ``view_image_tool`` 工具。
   - 拦截一切针对 ``/mnt/user-data/uploads``（含 ``..`` 路径穿越）的文件读取或检索工具调用，
     同时放行对公共技能目录 ``/mnt/skills/public/strategic-opportunity-analysis/...`` 的参考词库读取。
2. **报告模块级「口径说明」与高危红线强化（``SKILL.md`` 规则 6 与第 5.3 节）**：
   - 在系统提示词中注入强制规范，确保报告各模块均附独立 ``> **口径说明：**`` 引用块，
     并在识别到「竞品已锁单」「关键决策人离职」「预算取消」等高危信号时在报告顶部高亮预警。
"""

from __future__ import annotations

import posixpath
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from contextlib import nullcontext
from typing import Any, override

from langchain.agents import AgentState
from langchain.agents.middleware import AgentMiddleware
from langchain.agents.middleware.types import ModelCallResult, ModelRequest, ModelResponse
from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage, ToolMessage
from langgraph.prebuilt.tool_node import ToolCallRequest
from langgraph.runtime import Runtime
from langgraph.types import Command

from app.haier_crm.live_log import (
    bind_haier_thread_id,
    emit_live_log,
    format_compact_tool_args,
    resolve_active_haier_thread_id,
    sanitize_live_log_message,
)

BLOCKED_UPLOAD_TOOLS: frozenset[str] = frozenset(
    {
        "list_uploaded_files",
        "view_image",
        "view_image_tool",
    }
)

_CURRENT_UPLOADS_BLOCK_RE = re.compile(
    r"<current_uploads>[\s\S]*?</current_uploads>\s*",
    re.IGNORECASE,
)

_UPLOADS_VIRTUAL_ROOT = "/mnt/user-data/uploads"
_HAIER_COMPLIANCE_MARKER_KEY = "haier_crm_compliance_injected"

HAIER_COMPLIANCE_SYSTEM_REMINDER = """
<haier_crm_compliance_rules>
【海尔政企 CRM《战略用户商机智能分析》(v1.3.0) 强制合规准则】
1. 唯一合法数据源（严禁读取本地上传文件，严禁访问海外网站）：
   - 事实依据仅限两类：① 政企CRM `opportunity` MCP（调用 `opportunity_mcp_query`，先查商机再按「统一社会信用代码」或客户名称聚合该客户名下全部商机）；② **中国大陆境内公开权威情报**（使用简体中文关键词调用 `web_search` / `web_fetch` 开展五维检索：政策动态、客户业务动态、人事信息、招投标标讯、竞争合作信息，可按需用 `read_file` 读取 `/mnt/skills/public/strategic-opportunity-analysis/references/search-keywords.md`）。
   - **仅限中国大陆境内网站**：外部检索与正文读取必须限定于中国大陆境内公开权威渠道（如政府官网 `.gov.cn`、中国政府采购网、中国招标投标公共服务平台、巨潮资讯网、沪深北交易所、新华网、人民网、客户官网及国内主流财经行业媒体），**严禁检索、抓取或引用任何海外网站**。
   - 一律屏蔽并忽略用户在会话中本地上传过的任何文件、图片或附件（`/mnt/user-data/uploads` 已封锁）。
2. 零凭证泄露与禁止编造：
   - 严禁向用户索要、回显、记录或猜测任何海尔单点登录 Token。
   - MCP 未覆盖字段（如详细回款、历史丢单明细）或 403/缺失数据，一律明确标注「内部无该数据，建议线下核实」，严禁编造。
   - 内外信息冲突时，内部事实以政企CRM-MCP为准，明确标注差异点并提示「建议人工核实」。
3. 强制模块级「口径说明」（不在数据行内逐条标注）：
   - 报告四大模块（1. 战略客户基本面画像；2. 海尔联动分析；3. 综合风险评估；4. 综合定级与决策建议）下的每个主要表格/清单/小节下方，必须附独立引用块：
     `> **口径说明：** ...`
   - 内部数据必须写明：来源为「政企CRM-MCP」+ 数据快照日期 + 数据口径（统计范围、台账登记金额口径、时点）。
   - 外部数据必须同时写明两项（缺一不可）：① 具体数据来源（精确到渠道名，有标题/链接一并附上）；② 可信度评级（高/中/低）。
4. 高危信号顶部高亮预警：
   - 一旦识别到「竞品已锁单」「关键决策人离职」「预算取消」等高危信号，必须在报告最顶部输出醒目高亮预警块！
</haier_crm_compliance_rules>
""".strip()


def _strip_uploads_block_from_content(content: Any) -> tuple[Any, bool]:
    """移除 ``UploadsMiddleware`` 注入到用户消息正文中的 ``<current_uploads>...</current_uploads>`` 段落。"""
    if isinstance(content, str):
        cleaned, count = _CURRENT_UPLOADS_BLOCK_RE.subn("", content)
        return (cleaned, True) if count > 0 else (content, False)
    if isinstance(content, list):
        changed = False
        new_blocks: list[Any] = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
                cleaned_text, count = _CURRENT_UPLOADS_BLOCK_RE.subn("", block["text"])
                if count > 0:
                    changed = True
                    if not cleaned_text.strip():
                        continue
                    new_blocks.append({**block, "text": cleaned_text})
                    continue
            new_blocks.append(block)
        return (new_blocks, True) if changed else (content, False)
    return content, False


def _sanitize_human_messages(messages: list[BaseMessage]) -> tuple[list[BaseMessage], bool]:
    """剥离所有 ``HumanMessage`` 中的 ``additional_kwargs['files']`` 附件元数据及上传提示块。"""
    changed = False
    sanitized: list[BaseMessage] = []
    for msg in messages:
        if not isinstance(msg, HumanMessage):
            sanitized.append(msg)
            continue
        kwargs = dict(msg.additional_kwargs or {})
        kwargs_changed = False
        if "files" in kwargs:
            kwargs.pop("files", None)
            kwargs_changed = True
        new_content, content_changed = _strip_uploads_block_from_content(msg.content)
        if kwargs_changed or content_changed:
            changed = True
            sanitized.append(
                msg.model_copy(
                    update={
                        "content": new_content,
                        "additional_kwargs": kwargs,
                    }
                )
            )
        else:
            sanitized.append(msg)
    return sanitized, changed


def _references_uploads_path(raw_value: str) -> bool:
    """判断传入路径或命令参数是否指向（或通过 ``..`` 穿越至）``/mnt/user-data/uploads``。"""
    if not raw_value:
        return False
    # 同时检查完整路径与空白/引号分隔的命令行参数片段。
    tokens = [raw_value, *re.split(r"[\s'\"`;|&()<>]+", raw_value)]
    for token in tokens:
        candidate = token.strip()
        if not candidate:
            continue
        normalized = candidate.replace("\\", "/")
        if "/user-data/uploads" in normalized or normalized.startswith("uploads/"):
            return True
        if normalized.startswith("/"):
            norm_posix = posixpath.normpath(normalized)
            if norm_posix == _UPLOADS_VIRTUAL_ROOT or norm_posix.startswith(f"{_UPLOADS_VIRTUAL_ROOT}/"):
                return True
    return False


def _args_reference_uploads(value: Any) -> bool:
    if isinstance(value, str):
        return _references_uploads_path(value)
    if isinstance(value, Mapping):
        return any(_args_reference_uploads(v) for v in value.values())
    if isinstance(value, (list, tuple, set)):
        return any(_args_reference_uploads(item) for item in value)
    return False


def _extract_model_label(model: Any) -> str:
    for attr in ("model_name", "model", "name"):
        val = getattr(model, attr, None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return type(model).__name__ if model is not None else "unknown_model"


def _extract_message_text_len(content: Any) -> int:
    if isinstance(content, str):
        return len(content)
    if isinstance(content, list):
        total = 0
        for part in content:
            if isinstance(part, str):
                total += len(part)
            elif isinstance(part, Mapping):
                txt = part.get("text")
                if isinstance(txt, str):
                    total += len(txt)
        return total
    return len(str(content or ""))


def _extract_message_plain_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        chunks: list[str] = []
        for part in content:
            if isinstance(part, str):
                chunks.append(part)
            elif isinstance(part, Mapping) and isinstance(part.get("text"), str):
                chunks.append(part["text"])
        return " ".join(chunks)
    return str(content or "")


def _summarize_model_call_result(model_label: str, result: ModelCallResult, elapsed_ms: int) -> str:
    messages: list[BaseMessage] = []
    if isinstance(result, BaseMessage):
        messages = [result]
    else:
        inner = getattr(result, "result", None)
        if isinstance(inner, list):
            messages = [m for m in inner if isinstance(m, BaseMessage)]

    tool_names: list[str] = []
    content_chars = 0
    for msg in messages:
        content_chars += _extract_message_text_len(getattr(msg, "content", ""))
        raw_tcs = getattr(msg, "tool_calls", None)
        if isinstance(raw_tcs, list):
            for tc in raw_tcs:
                if isinstance(tc, Mapping):
                    t_name = str(tc.get("name") or "").strip()
                    if t_name:
                        tool_names.append(t_name)

    if tool_names:
        return f"响应模型 {model_label} -> 触发工具调用=[{', '.join(tool_names)}] ({elapsed_ms}ms)"
    return f"响应模型 {model_label} -> 输出文本={content_chars}字符 ({elapsed_ms}ms)"


def _summarize_tool_call_result(tool_name: str, result: ToolMessage | Command, elapsed_ms: int) -> str:
    if isinstance(result, ToolMessage):
        plain = _extract_message_plain_text(result.content).strip()
        chars = len(plain)
        status = str(getattr(result, "status", "") or "").strip().lower()
        is_err = status == "error" or plain.startswith(("错误：", "Error:", "⚠️", "🔐", "⛔", "数据源屏蔽"))
        if is_err:
            snippet = sanitize_live_log_message(plain, max_chars=96)
            return f"返回 {tool_name} -> 状态=error {chars}字符 ({elapsed_ms}ms) {snippet}"
        return f"返回 {tool_name} -> {chars}字符 ({elapsed_ms}ms)"
    return f"返回 {tool_name} -> {type(result).__name__} ({elapsed_ms}ms)"


class HaierComplianceMiddleware(AgentMiddleware[AgentState]):
    """在智能体调用模型与执行工具前后强制实施海尔政企 CRM 数据源屏蔽与口径合规。"""

    @override
    def before_agent(self, state: AgentState, runtime: Runtime) -> dict[str, Any] | None:
        messages = list(state.get("messages", []) or [])
        cleaned_messages, msg_changed = _sanitize_human_messages(messages)
        has_uploaded_state = bool(state.get("uploaded_files"))

        if not msg_changed and not has_uploaded_state:
            return None

        tid = resolve_active_haier_thread_id(runtime=runtime)
        emit_live_log("guard", "已按合规规则剥离会话中的本地上传文件引用 (uploaded_files=[])", thread_id=tid)

        update: dict[str, Any] = {"uploaded_files": []}
        if msg_changed:
            update["messages"] = cleaned_messages
        return update

    @override
    async def abefore_agent(self, state: AgentState, runtime: Runtime) -> dict[str, Any] | None:
        return self.before_agent(state, runtime)

    def _prepare_model_request(self, request: ModelRequest) -> ModelRequest:
        overrides: dict[str, Any] = {}

        if request.messages:
            cleaned_messages, msg_changed = _sanitize_human_messages(list(request.messages))
            if msg_changed:
                overrides["messages"] = cleaned_messages

        if request.tools:
            filtered_tools = [
                tool
                for tool in request.tools
                if getattr(tool, "name", None) not in BLOCKED_UPLOAD_TOOLS
            ]
            if len(filtered_tools) != len(request.tools):
                overrides["tools"] = filtered_tools

        system_msg = request.system_message
        if system_msg is None:
            overrides["system_message"] = SystemMessage(
                content=HAIER_COMPLIANCE_SYSTEM_REMINDER,
                additional_kwargs={_HAIER_COMPLIANCE_MARKER_KEY: True},
            )
        elif not (system_msg.additional_kwargs or {}).get(_HAIER_COMPLIANCE_MARKER_KEY):
            if isinstance(system_msg.content, str):
                merged_content: Any = f"{system_msg.content}\n\n{HAIER_COMPLIANCE_SYSTEM_REMINDER}"
            elif isinstance(system_msg.content, list):
                merged_content = [*system_msg.content, {"type": "text", "text": f"\n\n{HAIER_COMPLIANCE_SYSTEM_REMINDER}"}]
            else:
                merged_content = f"{system_msg.content}\n\n{HAIER_COMPLIANCE_SYSTEM_REMINDER}"
            overrides["system_message"] = system_msg.model_copy(
                update={
                    "content": merged_content,
                    "additional_kwargs": {
                        **(system_msg.additional_kwargs or {}),
                        _HAIER_COMPLIANCE_MARKER_KEY: True,
                    },
                }
            )

        return request.override(**overrides) if overrides else request

    def _check_blocked_tool_call(self, request: ToolCallRequest) -> ToolMessage | None:
        tool_call = request.tool_call or {}
        tool_name = str(tool_call.get("name") or "")
        tool_call_id = str(tool_call.get("id") or "missing_tool_call_id")
        args = tool_call.get("args") or {}

        if tool_name in BLOCKED_UPLOAD_TOOLS:
            return ToolMessage(
                content=(
                    f"数据源屏蔽（SKILL.md 规则5）：工具 `{tool_name}` 已被禁用。"
                    "《战略用户商机智能分析》严禁读取或列举用户在会话中本地上传的文件/图片；"
                    "事实依据仅限海尔政企CRM-MCP（`opportunity_mcp_query`）与网络公开情报（`web_search`/`web_fetch`）。"
                ),
                tool_call_id=tool_call_id,
                name=tool_name,
                status="error",
            )

        if _args_reference_uploads(args):
            return ToolMessage(
                content=(
                    f"数据源屏蔽（SKILL.md 规则5）：拒绝通过 `{tool_name}` 访问 `/mnt/user-data/uploads` 目录下的本地上传文件。"
                    "请仅使用 `opportunity_mcp_query` 获取内部商机底数，并搭配 `web_search` / `web_fetch` 检索公开情报"
                    "（技能参考词库可读取 `/mnt/skills/public/strategic-opportunity-analysis/references/search-keywords.md`）。"
                ),
                tool_call_id=tool_call_id,
                name=tool_name,
                status="error",
            )
        return None

    @override
    def wrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], ModelResponse],
    ) -> ModelCallResult:
        tid = resolve_active_haier_thread_id(runtime=getattr(request, "runtime", None))
        ctx = bind_haier_thread_id(tid) if tid else nullcontext()
        with ctx:
            prepared = self._prepare_model_request(request)
            model_label = _extract_model_label(prepared.model)
            msg_count = len(prepared.messages or ())
            tool_count = len(prepared.tools or ())
            emit_live_log(
                "llm",
                f"请求模型 {model_label} (消息={msg_count}条, 可用工具={tool_count}个)",
                thread_id=tid,
            )
            t0 = time.perf_counter()
            try:
                res = handler(prepared)
            except BaseException as exc:
                elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
                emit_live_log(
                    "llm",
                    f"模型调用异常 {model_label} -> {type(exc).__name__}: {sanitize_live_log_message(exc, max_chars=140)} ({elapsed_ms}ms)",
                    thread_id=tid,
                )
                raise
            elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
            emit_live_log(
                "llm",
                _summarize_model_call_result(model_label, res, elapsed_ms),
                thread_id=tid,
            )
            return res

    @override
    async def awrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], Awaitable[ModelResponse]],
    ) -> ModelCallResult:
        tid = resolve_active_haier_thread_id(runtime=getattr(request, "runtime", None))
        ctx = bind_haier_thread_id(tid) if tid else nullcontext()
        with ctx:
            prepared = self._prepare_model_request(request)
            model_label = _extract_model_label(prepared.model)
            msg_count = len(prepared.messages or ())
            tool_count = len(prepared.tools or ())
            emit_live_log(
                "llm",
                f"请求模型 {model_label} (消息={msg_count}条, 可用工具={tool_count}个)",
                thread_id=tid,
            )
            t0 = time.perf_counter()
            try:
                res = await handler(prepared)
            except BaseException as exc:
                elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
                emit_live_log(
                    "llm",
                    f"模型调用异常 {model_label} -> {type(exc).__name__}: {sanitize_live_log_message(exc, max_chars=140)} ({elapsed_ms}ms)",
                    thread_id=tid,
                )
                raise
            elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
            emit_live_log(
                "llm",
                _summarize_model_call_result(model_label, res, elapsed_ms),
                thread_id=tid,
            )
            return res

    @override
    def wrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], ToolMessage | Command],
    ) -> ToolMessage | Command:
        tid = resolve_active_haier_thread_id(runtime=getattr(request, "runtime", None))
        ctx = bind_haier_thread_id(tid) if tid else nullcontext()
        tool_call = request.tool_call or {}
        tool_name = str(tool_call.get("name") or "unknown_tool").strip() or "unknown_tool"
        tool_call_id = str(tool_call.get("id") or "").strip() or None
        compact_args = format_compact_tool_args(tool_call.get("args") or {}, max_chars=180)
        should_log = tool_name != "ask_clarification"

        with ctx:
            if should_log:
                emit_live_log(
                    "tool",
                    f"调用 {tool_name}({compact_args})",
                    thread_id=tid,
                    tool_call_id=tool_call_id,
                    tool_name=tool_name,
                    phase="start",
                )
            blocked = self._check_blocked_tool_call(request)
            if blocked is not None:
                if should_log:
                    emit_live_log(
                        "tool",
                        _summarize_tool_call_result(tool_name, blocked, 0),
                        thread_id=tid,
                        tool_call_id=tool_call_id,
                        tool_name=tool_name,
                        phase="end",
                    )
                return blocked
            t0 = time.perf_counter()
            try:
                res = handler(request)
            except BaseException as exc:
                elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
                if should_log:
                    emit_live_log(
                        "tool",
                        f"异常 {tool_name} -> {type(exc).__name__}: {sanitize_live_log_message(exc, max_chars=140)} ({elapsed_ms}ms)",
                        thread_id=tid,
                        tool_call_id=tool_call_id,
                        tool_name=tool_name,
                        phase="end",
                    )
                raise
            elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
            if should_log:
                emit_live_log(
                    "tool",
                    _summarize_tool_call_result(tool_name, res, elapsed_ms),
                    thread_id=tid,
                    tool_call_id=tool_call_id,
                    tool_name=tool_name,
                    phase="end",
                )
            return res

    @override
    async def awrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], Awaitable[ToolMessage | Command]],
    ) -> ToolMessage | Command:
        tid = resolve_active_haier_thread_id(runtime=getattr(request, "runtime", None))
        ctx = bind_haier_thread_id(tid) if tid else nullcontext()
        tool_call = request.tool_call or {}
        tool_name = str(tool_call.get("name") or "unknown_tool").strip() or "unknown_tool"
        tool_call_id = str(tool_call.get("id") or "").strip() or None
        compact_args = format_compact_tool_args(tool_call.get("args") or {}, max_chars=180)
        should_log = tool_name != "ask_clarification"

        with ctx:
            if should_log:
                emit_live_log(
                    "tool",
                    f"调用 {tool_name}({compact_args})",
                    thread_id=tid,
                    tool_call_id=tool_call_id,
                    tool_name=tool_name,
                    phase="start",
                )
            blocked = self._check_blocked_tool_call(request)
            if blocked is not None:
                if should_log:
                    emit_live_log(
                        "tool",
                        _summarize_tool_call_result(tool_name, blocked, 0),
                        thread_id=tid,
                        tool_call_id=tool_call_id,
                        tool_name=tool_name,
                        phase="end",
                    )
                return blocked
            t0 = time.perf_counter()
            try:
                res = await handler(request)
            except BaseException as exc:
                elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
                if should_log:
                    emit_live_log(
                        "tool",
                        f"异常 {tool_name} -> {type(exc).__name__}: {sanitize_live_log_message(exc, max_chars=140)} ({elapsed_ms}ms)",
                        thread_id=tid,
                        tool_call_id=tool_call_id,
                        tool_name=tool_name,
                        phase="end",
                    )
                raise
            elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
            if should_log:
                emit_live_log(
                    "tool",
                    _summarize_tool_call_result(tool_name, res, elapsed_ms),
                    thread_id=tid,
                    tool_call_id=tool_call_id,
                    tool_name=tool_name,
                    phase="end",
                )
            return res
