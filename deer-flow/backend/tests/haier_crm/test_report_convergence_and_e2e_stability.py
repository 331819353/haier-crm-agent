"""验证套件 6：全流程稳定收敛保障（步数预算扩容、单轮工具预算硬收敛锁、空响应自愈重试、上游兜底中文化与真实在线四模块端到端报告生成）。"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

import pytest
import yaml
from langchain.agents import create_agent
from langchain.agents.middleware import ModelRequest, ModelResponse
from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.tools import BaseTool, tool

from deerflow.agents.middlewares.terminal_response_middleware import TerminalResponseMiddleware
from .conftest import (
    MockHaierMCPServer,
    create_feishu_harness,
    make_test_jwt,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
DEERFLOW_ROOT = Path(__file__).resolve().parents[3]


def _load_dotenv_dict(dotenv_path: Path) -> dict[str, str]:
    """只读解析本地 .env 字典（绝不打印或回显任何密钥值）。"""
    entries: dict[str, str] = {}
    if not dotenv_path.is_file():
        return entries
    for raw_line in dotenv_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        entries[key.strip()] = val.strip().strip('"').strip("'")
    return entries


def _sample_four_module_report(marker: str = "山东重工集团有限公司") -> str:
    return (
        f"## {marker} 战略商机智能研判报告\n\n"
        "### 1. 战略客户基本面画像\n"
        "- **客户概况**：大型装备制造国有骨干企业，聚焦重卡、工程机械与智慧园区升级。\n"
        "- **高管与决策链**：集团数字化部牵头发起，分管副总与招采委员会联合审批。\n"
        "- **客户诉求特征**：重视节能降碳指标与国产化工业互联网平台兼容性。\n\n"
        "> **口径说明：** 内部台账源自「政企CRM-MCP」（数据快照日期：2026-12-14，商机台账登记金额口径）；"
        "外部公开信息源自中国政府采购网及新华网（可信度评级：高）。\n\n"
        "### 2. 海尔联动分析\n"
        "- **历史合作概况**：在途商机覆盖智慧楼宇与卡奥斯工业互联网，详细回款与历史丢单明细内部无该数据，建议线下核实。\n"
        "- **战略合作方向建议**：智慧楼宇磁悬浮节能改造 + 卡奥斯设备物联平台协同切入。\n"
        "- **项目机会梳理**：智慧园区冷站升级项目处于方案推进窗口期。\n\n"
        "> **口径说明：** 内部数据源自「政企CRM-MCP」（2026-12-14 时点在途台账）；外部标讯源自山东省公共资源交易中心（可信度评级：高）。\n\n"
        "### 3. 综合风险评估\n"
        "| 风险维度 | 风险等级 | 风险表现与应对提示 |\n"
        "| --- | --- | --- |\n"
        "| 竞品锁单风险 | 中 | 需提前锁定磁悬浮能效测试排他指标 |\n"
        "| 预算资金风险 | 低 | 国企技改专项预算充足 |\n\n"
        "> **口径说明：** 综合政企CRM-MCP商机阶段快照（2026-12-14）与国内主流财经媒体公开报道（可信度评级：中）。\n\n"
        "### 4. 综合定级与决策建议\n"
        "- **商机定级**：**战略深耕**\n"
        "- **资源建议**：组建海尔智慧楼宇 + 卡奥斯联合售前专班高层拜访。\n"
        "- **关键行动节点**：本月内完成园区能耗实测与标杆工厂参访。\n\n"
        "> **口径说明：** 定级结论基于政企CRM-MCP内部合作确定性及国内官方公开规划综合推演（含推断成分，仅供领导层决策参考）。"
    )


class _StubbornEndlessToolCallerModel(BaseChatModel):
    """测试专用顽固模型：只要绑定了任何可用工具就无限发起工具调用，仅当工具集被硬锁定为空时才输出最终四模块报告。"""

    bound_tool_names: list[str] = []
    record_cb: Any = None

    @property
    def _llm_type(self) -> str:
        return "stubborn-endless-tool-caller"

    def bind_tools(self, tools: Any, **kwargs: Any) -> "_StubbornEndlessToolCallerModel":
        names = [
            getattr(t, "name", None) or (t.get("name") if isinstance(t, dict) else str(t))
            for t in (tools or [])
        ]
        return self.model_copy(update={"bound_tool_names": names})

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        sys_texts = [str(m.content) for m in messages if isinstance(m, SystemMessage)]
        combined_sys = "\n".join(sys_texts)
        call_idx = 0
        if callable(self.record_cb):
            call_idx = self.record_cb(
                {
                    "bound_tools": list(self.bound_tool_names),
                    "has_nudge": "<haier_convergence_nudge>" in combined_sys,
                    "has_lock": "<haier_convergence_lock>" in combined_sys,
                }
            )
        if self.bound_tool_names:
            chosen_tool = self.bound_tool_names[0]
            ai_msg = AIMessage(
                content="",
                tool_calls=[
                    {
                        "id": f"stubborn_tc_{call_idx}",
                        "name": chosen_tool,
                        "args": {"query": f"顽固无限检索第{call_idx}次"},
                        "type": "tool_call",
                    }
                ],
            )
            return ChatResult(generations=[ChatGeneration(message=ai_msg)])

        ai_msg = AIMessage(content=_sample_four_module_report("顽固模型收敛测试客户"))
        return ChatResult(generations=[ChatGeneration(message=ai_msg)])


class _PostToolEmptyOnceModel(BaseChatModel):
    """测试专用模型：首轮正常调用工具，收到工具结果后首次故意返回空 AIMessage(content='')，重试时输出完整报告。"""

    bound_tool_names: list[str] = []
    record_cb: Any = None

    @property
    def _llm_type(self) -> str:
        return "post-tool-empty-once"

    def bind_tools(self, tools: Any, **kwargs: Any) -> "_PostToolEmptyOnceModel":
        names = [
            getattr(t, "name", None) or (t.get("name") if isinstance(t, dict) else str(t))
            for t in (tools or [])
        ]
        return self.model_copy(update={"bound_tool_names": names})

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        has_tool_msg = any(isinstance(m, ToolMessage) for m in messages)
        combined_sys = "\n".join(str(m.content) for m in messages if isinstance(m, SystemMessage))
        has_recovery = "<haier_empty_response_recovery>" in combined_sys
        if callable(self.record_cb):
            self.record_cb(
                {
                    "has_tool_msg": has_tool_msg,
                    "has_recovery": has_recovery,
                    "bound_tools": list(self.bound_tool_names),
                }
            )

        if not has_tool_msg and self.bound_tool_names:
            ai_msg = AIMessage(
                content="",
                tool_calls=[
                    {
                        "id": "tc_first_fetch",
                        "name": self.bound_tool_names[0],
                        "args": {"query": "海尔智慧楼宇 标讯"},
                        "type": "tool_call",
                    }
                ],
            )
            return ChatResult(generations=[ChatGeneration(message=ai_msg)])

        if has_tool_msg and not has_recovery:
            # 模拟线上偶发的工具执行后模型返回空白终态消息
            return ChatResult(generations=[ChatGeneration(message=AIMessage(content=""))])

        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=_sample_four_module_report()))])


class TestReportConvergenceAndE2EStability:
    """全面验证 #85 五层稳定性与报告必达收敛防线。"""

    def test_config_yaml_recursion_budget_skill_preinjection_and_zero_hit_guidance(self):
        """证明 config.yaml 步数预算 >= 600（容纳 >35 轮完整 14 节点工具周期）、技能零读盘预注入及空检索防死循环指引。"""
        from app.haier_crm import (
            HAIER_COMPLIANCE_SYSTEM_REMINDER,
            ZERO_HIT_ANTI_LOOP_GUIDANCE,
            search_cn_web,
            set_cn_search_provider_override,
        )

        cfg_path = DEERFLOW_ROOT / "config.yaml"
        assert cfg_path.is_file()
        raw_cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}

        recursion_limit = int(raw_cfg.get("recursion_limit", 0))
        max_recursion_limit = int(raw_cfg.get("max_recursion_limit", 0))
        assert recursion_limit >= 600, f"recursion_limit 必须 >= 600，实际为 {recursion_limit}"
        assert max_recursion_limit >= 1200, f"max_recursion_limit 必须 >= 1200，实际为 {max_recursion_limit}"

        # DeerFlow 27 节点编译图：启动与收尾约 24 步，单轮模型+工具周期消耗 14 步
        supported_full_tool_cycles = (recursion_limit - 24) // 14
        assert supported_full_tool_cycles > 35, f"步数预算应至少容纳 35 轮完整工具周期，实际为 {supported_full_tool_cycles}"

        models = raw_cfg.get("models") or []
        assert len(models) >= 1
        max_tokens = int(models[0].get("max_tokens", 0))
        assert max_tokens >= 8192, f"max_tokens 必须 >= 8192 以防止四模块长报告被截断，实际为 {max_tokens}"

        # 验证技能规范与五维检索词库已完整预注入，明确指示免除 read_file 读盘
        assert "无需再调用 `read_file`" in HAIER_COMPLIANCE_SYSTEM_REMINDER
        for required_module in (
            "### 1. 战略客户基本面画像",
            "### 2. 海尔联动分析",
            "### 3. 综合风险评估",
            "### 4. 综合定级与决策建议",
            "> **口径说明：**",
        ):
            assert required_module in HAIER_COMPLIANCE_SYSTEM_REMINDER

        # 验证 0 命中检索自动附带防死循环 guidance
        set_cn_search_provider_override(lambda q, cap: [])
        try:
            empty_res = search_cn_web("极冷门不存在的测试词_2026")
            assert empty_res["total_results"] == 0
            assert empty_res.get("guidance") == ZERO_HIT_ANTI_LOOP_GUIDANCE
            assert "循环检索" in empty_res["guidance"]
        finally:
            set_cn_search_provider_override(None)

    @pytest.mark.asyncio
    async def test_hard_tool_budget_convergence_guard_locks_tools_and_resets_on_followup_turn(self, monkeypatch):
        """证明顽固无限调工具模型在第 8 轮自动被硬锁定 tools=[] 强制产出四模块报告（绝不触发 GraphRecursionError），且下一轮追问自动清零解锁。"""
        from app.haier_crm import (
            DEFAULT_MAX_TOOL_CALLS_PER_TURN,
            DEFAULT_MAX_TOOL_ROUNDS_PER_TURN,
            DEFAULT_SOFT_TOOL_ROUNDS_PER_TURN,
            HaierComplianceMiddleware,
            bind_haier_thread_id,
            count_current_turn_tool_activity,
            get_live_log_bus,
        )

        assert DEFAULT_SOFT_TOOL_ROUNDS_PER_TURN == 5
        assert DEFAULT_MAX_TOOL_ROUNDS_PER_TURN == 8
        assert DEFAULT_MAX_TOOL_CALLS_PER_TURN == 15

        @tool("web_search")
        def _dummy_search(query: str) -> str:
            """模拟境内公开网页检索工具。"""
            return json.dumps({"query": query, "total_results": 1, "region": "CN-Mainland"}, ensure_ascii=False)

        call_history: list[dict[str, Any]] = []

        def _record_stubborn(entry: dict[str, Any]) -> int:
            call_history.append(entry)
            return len(call_history)

        stubborn_model = _StubbornEndlessToolCallerModel(record_cb=_record_stubborn)
        agent_graph = create_agent(
            model=stubborn_model,
            tools=[_dummy_search],
            middleware=[HaierComplianceMiddleware(), TerminalResponseMiddleware()],
            system_prompt="你是海尔政企战略商机分析助手。",
        )

        bus = get_live_log_bus()
        tid = "df_stubborn_convergence_thread"
        queue = bus.subscribe(tid)
        try:
            with bind_haier_thread_id(tid):
                # 即使把 recursion_limit 设为紧凑的 80 步，8 轮硬收敛锁也必须在约 20 步内平滑收敛完毕，绝不抛 GraphRecursionError
                turn1_out = await agent_graph.ainvoke(
                    {"messages": [HumanMessage(content="分析顽固模型收敛测试客户的战略商机")]},
                    config={"recursion_limit": 80, "configurable": {"thread_id": tid}},
                )

                emitted_events = []
                while not queue.empty():
                    emitted_events.append(queue.get_nowait())
        finally:
            bus.unsubscribe(tid, queue)

        turn1_messages: list[BaseMessage] = turn1_out["messages"]
        final_ai = turn1_messages[-1]
        assert isinstance(final_ai, AIMessage)
        assert "The run stopped at its step limit" not in str(final_ai.content)
        for mod_title in ("战略客户基本面画像", "海尔联动分析", "综合风险评估", "综合定级与决策建议"):
            assert mod_title in str(final_ai.content)

        # 第 1～8 次模型调用绑定了 web_search（共产生 8 轮工具调用），第 9 次进入模型前触发 turn_rounds >= 8 硬锁 -> bound_tools == []
        assert len(call_history) == 9
        assert all(item["bound_tools"] == ["web_search"] for item in call_history[:8])
        assert any(item["has_nudge"] for item in call_history[5:8]), "第 5～7 轮必须注入软收敛提醒 <haier_convergence_nudge>"
        assert call_history[8]["bound_tools"] == [], "第 8 轮工具返回后必须硬锁定 tools=[]"
        assert call_history[8]["has_lock"] is True, "硬锁定时必须注入 <haier_convergence_lock> 强制合成指令"

        emitted_text = "\n".join(e.formatted for e in emitted_events)
        assert "已达单轮工具收敛阈值(轮次=8, 调用=8)，锁定工具集并进入最终四模块研判报告生成" in emitted_text

        # 验证同一话题内第 2 轮用户追问时，隐藏的恢复消息不会干扰计数，而真实可见 HumanMessage 会立即将预算清零并恢复工具集！
        hidden_msg = HumanMessage(content="内部隐藏提示", additional_kwargs={"hide_from_ui": True})
        rounds_with_hidden, calls_with_hidden = count_current_turn_tool_activity([*turn1_messages, hidden_msg])
        assert (rounds_with_hidden, calls_with_hidden) == (8, 8)

        followup_history = [*turn1_messages, HumanMessage(content="请补充追问卡奥斯工业互联网具体切入方案")]
        assert count_current_turn_tool_activity(followup_history) == (0, 0)

        # 在第 2 轮追问中设置 HAIER_MAX_TOOL_ROUNDS_PER_TURN=2，验证第 2 轮可正常重新使用 2 轮工具后再收敛
        monkeypatch.setenv("HAIER_MAX_TOOL_ROUNDS_PER_TURN", "2")
        call_history.clear()
        turn2_out = await agent_graph.ainvoke(
            {"messages": followup_history},
            config={"recursion_limit": 60, "configurable": {"thread_id": tid}},
        )
        assert len(call_history) == 3
        assert call_history[0]["bound_tools"] == ["web_search"]
        assert call_history[1]["bound_tools"] == ["web_search"]
        assert call_history[2]["bound_tools"] == []
        assert "战略深耕" in str(turn2_out["messages"][-1].content)

    @pytest.mark.asyncio
    async def test_post_tool_empty_terminal_response_triggers_single_shot_synthesis_retry(self):
        """证明工具执行后模型若返回空 AIMessage，中间件在 TerminalResponseMiddleware 之前自动以 tools=[] 单次重试产出完整报告（异步+同步双路径）。"""
        from app.haier_crm import HaierComplianceMiddleware, bind_haier_thread_id, get_live_log_bus

        @tool("web_search")
        def _dummy_search(query: str) -> str:
            """模拟境内公开网页检索工具。"""
            return json.dumps({"query": query, "total_results": 2}, ensure_ascii=False)

        # 1. 异步编译图端到端验证（HaierComplianceMiddleware + TerminalResponseMiddleware 串联）
        inv_log: list[dict[str, Any]] = []
        flaky_model = _PostToolEmptyOnceModel(record_cb=inv_log.append)
        agent_graph = create_agent(
            model=flaky_model,
            tools=[_dummy_search],
            middleware=[HaierComplianceMiddleware(), TerminalResponseMiddleware()],
            system_prompt="你是海尔政企战略商机分析助手。",
        )

        bus = get_live_log_bus()
        tid = "df_empty_recovery_thread"
        queue = bus.subscribe(tid)
        try:
            with bind_haier_thread_id(tid):
                out = await agent_graph.ainvoke(
                    {"messages": [HumanMessage(content="分析山东重工集团有限公司商机")]},
                    config={"configurable": {"thread_id": tid}},
                )
                emitted = []
                while not queue.empty():
                    emitted.append(queue.get_nowait())
        finally:
            bus.unsubscribe(tid, queue)

        final_text = str(out["messages"][-1].content)
        assert "The model completed the tool run but returned no final response" not in final_text
        assert "### 1. 战略客户基本面画像" in final_text
        assert "### 4. 综合定级与决策建议" in final_text
        assert len(inv_log) == 3
        assert inv_log[1]["has_tool_msg"] is True and inv_log[1]["has_recovery"] is False
        assert inv_log[2]["has_recovery"] is True and inv_log[2]["bound_tools"] == []
        assert any("检测到工具执行后模型返回空响应" in e.formatted for e in emitted)

        # 2. 同步 wrap_model_call 路径覆盖验证
        mw = HaierComplianceMiddleware()
        sync_calls: list[ModelRequest] = []

        def _sync_handler(req: ModelRequest) -> ModelResponse:
            sync_calls.append(req)
            if len(sync_calls) == 1:
                return ModelResponse(result=[AIMessage(content="")])
            return ModelResponse(result=[AIMessage(content=_sample_four_module_report("同步恢复验证"))])

        sync_req = ModelRequest(
            model=flaky_model,
            messages=[
                HumanMessage(content="分析商机"),
                AIMessage(content="", tool_calls=[{"id": "tc1", "name": "web_search", "args": {"query": "海尔"}, "type": "tool_call"}]),
                ToolMessage(content='{"total_results":1}', tool_call_id="tc1", name="web_search"),
            ],
            system_message=SystemMessage(content="基础提示"),
            tool_choice=None,
            tools=[_dummy_search],
            response_format=None,
            state={"messages": []},
            runtime=None,
        )
        sync_res = mw.wrap_model_call(sync_req, _sync_handler)
        assert len(sync_calls) == 2
        assert sync_calls[1].tools == []
        assert "同步恢复验证" in str(sync_res.result[-1].content)

    @pytest.mark.asyncio
    async def test_localize_feishu_system_fallback_text_and_final_card_channel_delivery(self, tmp_path, monkeypatch):
        """证明全部 8 类上游英文系统兜底/步数上限文案均无损保留半程正文并转为可操作纯简体中文，且飞书终版卡片实发零英文残留。"""
        from app.channels.feishu_haier import localize_feishu_system_fallback_text
        from app.channels.message_bus import OutboundMessage

        sample_jwt = make_test_jwt(sub="H_FALLBACK_REDACT")

        # 1. 步数上限中止（独立提示 & 携带半程报告前缀 + Created but not presented 敏感路径脱敏）
        raw_step_only = "The run stopped at its step limit (recursion_limit=100) before finishing. Send a message to continue."
        zh_step_only = localize_feishu_system_fallback_text(raw_step_only)
        assert "The run stopped" not in zh_step_only
        assert "步数上限=100" in zh_step_only
        assert "继续输出剩余研判报告" in zh_step_only

        partial_prefix = "### 1. 战略客户基本面画像\n- **客户概况**：已完成集团工商与主营板块核验。"
        raw_step_with_prefix = (
            f"{partial_prefix}\n\n"
            f"The run stopped at its step limit (recursion_limit=600) before finishing. "
            f"Created but not presented: /tmp/report_{sample_jwt}.md. Send a message to continue."
        )
        zh_step_with_prefix = localize_feishu_system_fallback_text(raw_step_with_prefix)
        assert zh_step_with_prefix.startswith(partial_prefix), "必须 100% 保留已产出的半程研判报告正文前缀"
        assert "The run stopped" not in zh_step_with_prefix
        assert "步数上限=600" in zh_step_with_prefix
        assert sample_jwt not in zh_step_with_prefix

        # 2. 工具执行后空回复兜底（含半程前缀保留）
        raw_empty_after_tool = (
            f"{partial_prefix}\n\n"
            "The model completed the tool run but returned no final response. Please try again or use a different model."
        )
        zh_empty_after_tool = localize_feishu_system_fallback_text(raw_empty_after_tool)
        assert zh_empty_after_tool.startswith(partial_prefix)
        assert "returned no final response" not in zh_empty_after_tool
        assert "请基于已采集数据生成完整四模块研判报告" in zh_empty_after_tool

        # 3. 其余 6 类上游系统英文提示全覆盖 + GB2312 简体中文编码校验
        other_english_cases = [
            "An error occurred while processing your request. Please try again.",
            "This conversation is already processing another request. Please wait for it to finish and try again.",
            "Queued behind another request in this conversation. Will start when the current one finishes.",
            "This message is already being processed. Its answer will appear in this conversation in DeerFlow.",
            "(No response from agent)",
            "Model configuration changed. Your message was not processed — please send it again.",
            "New conversation started.",
        ]
        for eng in other_english_cases:
            localized = localize_feishu_system_fallback_text(eng)
            assert localized != eng, f"英文系统提示未被中文化: {eng}"
            assert re.search(r"[\u4e00-\u9fff]", localized)
            for ch in set(re.findall(r"[\u4e00-\u9fff]", localized)):
                ch.encode("gb2312")

        # 4. 正常四模块报告字节级无损透传
        intact_report = _sample_four_module_report()
        assert localize_feishu_system_fallback_text(intact_report) == intact_report

        # 5. 接入 FeishuChannel._send_card_message 终版卡片端到端投递校验
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            outbound = OutboundMessage(
                channel_name="feishu",
                chat_id="oc_group_fallback_zh",
                thread_id="df_thread_fallback_zh",
                text=raw_step_only,
                is_final=True,
                thread_ts="om_msg_fallback_root",
            )
            await harness.channel.send(outbound)
            sent_blobs = [
                str(m.get("content_raw") or "")
                for m in (harness.client.replied_messages + harness.client.created_messages)
            ]
        joined_sent = "\n".join(sent_blobs)
        assert "继续输出剩余研判报告" in joined_sent
        assert "The run stopped at its step limit" not in joined_sent

    @pytest.mark.asyncio
    async def test_live_end_to_end_make_lead_agent_produces_complete_four_module_report(
        self,
        tmp_path,
        monkeypatch,
        mock_haier_mcp_server: MockHaierMCPServer,
    ):
        """使用在线海尔模型网关 DeepSeek-V4-Flash + 真实中国大陆公开情报检索 + 模拟政企CRM-MCP 执行完整 27 节点编译图端到端四模块报告验收。"""
        from app.haier_crm import (
            bind_feishu_open_id,
            bind_haier_thread_id,
            get_live_log_bus,
            get_token_vault,
        )
        from deerflow.agents.lead_agent.agent import make_lead_agent, unwrap_agent_graph
        from deerflow.config.app_config import reload_app_config
        from deerflow.config.extensions_config import reload_extensions_config

        dotenv_vals = _load_dotenv_dict(REPO_ROOT / ".env")
        live_api_key = (dotenv_vals.get("AI_API_KEY") or os.getenv("AI_API_KEY") or "").strip()
        if not live_api_key or live_api_key.startswith("<") or set(live_api_key.lower()) == {"x"}:
            pytest.skip("当前环境未提供真实 AI_API_KEY，跳过在线模型网关端到端报告生成实测")

        live_base_url = (dotenv_vals.get("AI_BASE_URL") or "https://modelapi.haier.net/model/v1").strip()
        live_model = (dotenv_vals.get("AI_BUSINESS_MODEL") or "DeepSeek-V4-Flash").strip()

        monkeypatch.setenv("AI_API_KEY", live_api_key)
        monkeypatch.setenv("AI_BASE_URL", live_base_url)
        monkeypatch.setenv("AI_BUSINESS_MODEL", live_model)
        monkeypatch.setenv("HAIER_CRM_MCP_URL", mock_haier_mcp_server.url)
        monkeypatch.setenv("DEER_FLOW_HOME", str(tmp_path / "deerflow_home"))
        monkeypatch.setenv("DEER_FLOW_CONFIG_PATH", str(DEERFLOW_ROOT / "config.yaml"))
        monkeypatch.setenv("DEER_FLOW_EXTENSIONS_CONFIG_PATH", str(DEERFLOW_ROOT / "extensions_config.json"))

        # 绑定个人内存态凭证并在 MockHaierMCPServer 注册山东重工集团跨产业模拟商机访问权限（默认返回智慧楼宇+卡奥斯双商机台账）
        user_open_id = "ou_live_e2e_shandong_am"
        user_jwt = make_test_jwt(sub="H0168899", exp_offset_seconds=3600)
        get_token_vault().put(user_open_id, user_jwt)
        mock_haier_mcp_server.register_user_token(user_open_id, user_jwt)

        app_cfg = reload_app_config(str(DEERFLOW_ROOT / "config.yaml"))
        reload_extensions_config(str(DEERFLOW_ROOT / "extensions_config.json"))
        assert app_cfg.recursion_limit >= 600

        tid = "df_live_e2e_shandong_heavy_01"
        run_config: dict[str, Any] = {
            "recursion_limit": app_cfg.recursion_limit,
            "configurable": {
                "thread_id": tid,
                "user_id": user_open_id,
            },
            "context": {
                "thread_id": tid,
                "user_id": user_open_id,
                "channel_name": "feishu",
                "channel_user_id": user_open_id,
                "thinking_enabled": False,
                "is_plan_mode": False,
                "subagent_enabled": False,
            },
        }

        bus = get_live_log_bus()
        queue = bus.subscribe(tid)
        t0 = time.perf_counter()
        try:
            with bind_haier_thread_id(tid), bind_feishu_open_id(user_open_id):
                assembly = make_lead_agent(run_config)
                graph = unwrap_agent_graph(assembly)
                result = await graph.ainvoke(
                    {"messages": [HumanMessage(content="请分析山东重工集团有限公司的战略商机")]},
                    config=run_config,
                )

                emitted_logs = []
                while not queue.empty():
                    emitted_logs.append(queue.get_nowait())
        finally:
            bus.unsubscribe(tid, queue)

        elapsed_sec = time.perf_counter() - t0
        messages: list[BaseMessage] = result["messages"]
        final_msg = messages[-1]
        assert isinstance(final_msg, AIMessage)
        report_text = str(final_msg.content or "").strip()

        # 1. 绝不得出现步数上限中断或空回复兜底文案，且报告正文充实完整
        assert "The run stopped at its step limit" not in report_text
        assert "returned no final response" not in report_text
        assert "在完成全部内容前提前中止" not in report_text
        assert len(report_text) >= 1500, f"四模块战略研判报告长度异常偏短 ({len(report_text)} 字符):\n{report_text[:500]}"

        # 2. 四大标准模块、四档官方定级之一与模块级「口径说明」必须全部齐全
        for required_section in (
            "战略客户基本面画像",
            "海尔联动分析",
            "综合风险评估",
            "综合定级与决策建议",
        ):
            assert required_section in report_text, f"最终报告缺失核心模块「{required_section}」"

        assert any(
            grade in report_text for grade in ("战略深耕", "重点跟进", "长期培育", "审慎控制投入")
        ), "最终报告缺失四档标准商机定级结论"
        assert report_text.count("口径说明") >= 4, f"四大模块均须附独立口径说明，实际出现次数={report_text.count('口径说明')}"
        assert "政企CRM-MCP" in report_text
        assert any(k in report_text for k in ("SJ2026098812", "SJ2025041109", "2850", "1120", "智慧楼宇", "卡奥斯"))

        # 3. 校验预注入免读盘效果与真实运行日志流完整性、零凭证泄露
        tool_calls_used = [
            tc.get("name")
            for m in messages
            if isinstance(m, AIMessage)
            for tc in (getattr(m, "tool_calls", None) or [])
            if isinstance(tc, dict)
        ]
        assert "opportunity_mcp_query" in tool_calls_used, f"未调用内部政企CRM-MCP工具: {tool_calls_used}"
        assert "web_search" in tool_calls_used, f"未调用国内公开情报检索工具: {tool_calls_used}"
        assert "read_file" not in tool_calls_used, f"技能与检索词库已预注入，不应再浪费步数调用 read_file: {tool_calls_used}"

        emitted_tags = {e.tag for e in emitted_logs}
        joined_live_logs = "\n".join(e.formatted for e in emitted_logs)
        assert {"llm", "mcp", "cn_search"}.issubset(emitted_tags), f"实时运行日志缺失关键标签: {emitted_tags}"
        assert user_jwt not in report_text
        assert user_jwt not in joined_live_logs
        assert live_api_key not in joined_live_logs
        assert elapsed_sec < 180.0
