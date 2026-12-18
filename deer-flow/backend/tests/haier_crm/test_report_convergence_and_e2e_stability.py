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
from langchain_core.tools import tool

from deerflow.agents.middlewares.terminal_response_middleware import TerminalResponseMiddleware

from .conftest import (
    MockHaierMCPServer,
    create_feishu_harness,
    make_test_jwt,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
DEERFLOW_ROOT = Path(__file__).resolve().parents[3]


def _skip_unless_live_database(dotenv_vals: dict[str, str]) -> str:
    """在线端到端用例必须先有可连的持久化后端，返回可用的 DSN。

    config.yaml 现在默认 ``database.backend: postgres``，装配 lead agent 时会真正
    探测数据库。与 conftest 使用同一份 DSN 推导逻辑，保证“测试实际使用的连接”和
    这里的连通性检查一致，避免出现检查通过但内部仍用占位主机的情况。
    """
    from .conftest import _live_database_dsn

    dsn = _live_database_dsn()
    if not dsn:
        pytest.skip("未配置 TEST_POSTGRES_URI / DATABASE_*，跳过需要真实 PostgreSQL 的在线端到端实测")

    try:
        import psycopg
    except ImportError:  # pragma: no cover - 未安装 postgres extra
        pytest.skip("未安装 psycopg（postgres extra），跳过需要真实 PostgreSQL 的在线端到端实测")

    try:
        conn = psycopg.connect(dsn, connect_timeout=5)
    except Exception:  # noqa: BLE001 - 任何连接失败都视为不可用
        pytest.skip("配置的 PostgreSQL 当前不可连接，跳过需要真实数据库的在线端到端实测")
    conn.close()
    return dsn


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


def _assert_dashboard_and_relationship_order(text: str) -> None:
    """核对完整报告与各类收尾指令均先展示看板，再按顺序列第二章的三个小节。"""
    fields = ("海尔视角经营看板", "确权主体", "投入建议", "视角", "发布日期", "数据覆盖", "核心提示", "快照说明", "1. 战略客户基本面画像")
    offset = 0
    for field in fields:
        offset = text.index(field, offset) + len(field)
    assert text.index("2.1 历史合作情况") < text.index("2.2 合作机会点") < text.index("2.3 切入建议")


def _sample_four_module_report(marker: str = "山东重工集团有限公司") -> str:
    """提供含独立口径和二级标题的报告文本，覆盖收敛、空回复恢复和历史摘要的保留路径。"""
    return (
        f"# {marker} · 海尔视角经营看板\n\n"
        f"**确权主体** {marker}（信用代码待核实）｜国有控股｜注册资本待核实\n\n"
        "**投入建议** 重点投入\n\n"
        "**视角** 海尔集团政企｜**发布日期** 2026-12-14｜**数据覆盖** 近半年公开标讯、本级商机\n\n"
        "> **核心提示** 本级有智慧楼宇与工业互联网在途商机。园区改造范围与设备接口待核实。\n\n"
        "> **快照说明** 本情报为【2026-12-13】公开数据快照。内部记录截至 2026-12-14，决策前建议重新核实。\n\n"
        "### 1. 战略客户基本面画像\n"
        "- **客户概况**：大型装备制造国有骨干企业，聚焦重卡、工程机械与智慧园区升级。\n"
        "- **高管与决策链**：集团数字化部牵头发起，分管副总与招采委员会联合审批。\n"
        "- **客户诉求特征**：重视节能降碳指标与国产化工业互联网平台兼容性。\n\n"
        "> **口径说明：** 内部台账源自「政企CRM-MCP」（数据快照日期：2026-12-14，商机台账登记金额口径）；"
        "外部公开信息源自中国政府采购网及新华网（可信度评级：高）。\n\n"
        "### 2. 与海尔的关系\n"
        "#### 2.1 历史合作情况\n"
        "在途商机涉及智慧楼宇与工业互联网，签约状态待核实。\n\n"
        "> **口径说明：** 政企CRM-MCP（2026-12-14），仅覆盖本级商机明细，不能据此确认成交。\n\n"
        "#### 2.2 合作机会点\n"
        "优先核实冷站节能改造与设备联网的协同需求。\n\n"
        "> **口径说明：** 基于 2.1 的在途产业推断，尚待核实。\n\n"
        "#### 2.3 切入建议\n"
        "建议客户经理约园区设备部门核实改造范围，取得设备清单后再安排勘查。\n\n"
        "> **口径说明：** 依据 2.2 的场景提出建议，客户尚未确认时间。\n\n"
        "### 3. 项目机会\n"
        "智慧园区冷站升级项目处于方案推进阶段，采购窗口待核实。\n\n"
        "> **口径说明：** 内部数据源自「政企CRM-MCP」（2026-12-14 时点在途台账）；外部标讯源自山东省公共资源交易中心（可信度评级：高）。\n\n"
        "### 4. 综合风险评估与决策建议\n"
        "| 风险维度 | 风险等级 | 风险表现与应对提示 |\n"
        "| --- | --- | --- |\n"
        "| 竞品锁单风险 | 中 | 需提前锁定磁悬浮能效测试排他指标 |\n"
        "| 预算资金风险 | 低 | 国企技改专项预算充足 |\n\n"
        "> **口径说明：** 综合政企CRM-MCP商机阶段快照（2026-12-14）与国内主流财经媒体公开报道（可信度评级：中）。\n\n"
        "#### 4.3 综合定级与行动计划\n"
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

    def bind_tools(self, tools: Any, **kwargs: Any) -> _StubbornEndlessToolCallerModel:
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
                    "lock": combined_sys.partition("<haier_convergence_lock>")[2],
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

    def bind_tools(self, tools: Any, **kwargs: Any) -> _PostToolEmptyOnceModel:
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
        # 斜杠激活会去掉技能正文，直接加载和飞书预注入必须提供同一份有序报告提纲。
        skill = (DEERFLOW_ROOT / "skills/public/strategic-opportunity-analysis/SKILL.md").read_text(encoding="utf-8-sig")
        framework = skill.split("## 四、", 1)[1].split("\n## ", 1)[0]
        assert framework.split("\n", 1)[1].strip() in HAIER_COMPLIANCE_SYSTEM_REMINDER
        _assert_dashboard_and_relationship_order(framework)
        for prompt in (skill, HAIER_COMPLIANCE_SYSTEM_REMINDER):
            assert "顶部不放风险预警" in prompt
            assert "置顶预警" not in prompt and "顶部必须高亮" not in prompt
        headings = re.findall(r"^#{3,4} \d.+$", framework, re.MULTILINE)
        assert headings == re.findall(r"^#{3,4} \d.+$", HAIER_COMPLIANCE_SYSTEM_REMINDER, re.MULTILINE)
        assert [h for h in headings if h.startswith("### ")] == [
            "### 1. 战略客户基本面画像",
            "### 2. 与海尔的关系",
            "### 3. 项目机会",
            "### 4. 综合风险评估与决策建议",
        ]
        assert [h for h in headings if h.startswith("#### 2.")] == [
            "#### 2.1 历史合作情况",
            "#### 2.2 合作机会点",
            "#### 2.3 切入建议",
        ]
        assert "> **口径说明：**" in HAIER_COMPLIANCE_SYSTEM_REMINDER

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
        for mod_title in ("战略客户基本面画像", "与海尔的关系", "项目机会", "综合风险评估与决策建议"):
            assert mod_title in str(final_ai.content)

        # 第 1～8 次模型调用绑定了 web_search（共产生 8 轮工具调用），第 9 次进入模型前触发 turn_rounds >= 8 硬锁 -> bound_tools == []
        assert len(call_history) == 9
        assert all(item["bound_tools"] == ["web_search"] for item in call_history[:8])
        assert any(item["has_nudge"] for item in call_history[5:8]), "第 5～7 轮必须注入软收敛提醒 <haier_convergence_nudge>"
        assert call_history[8]["bound_tools"] == [], "第 8 轮工具返回后必须硬锁定 tools=[]"
        assert call_history[8]["has_lock"] is True, "硬锁定时必须注入 <haier_convergence_lock> 强制合成指令"
        _assert_dashboard_and_relationship_order(call_history[8]["lock"])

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
        assert "### 4. 综合风险评估与决策建议" in final_text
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
        recovery = str(sync_calls[1].system_message.content).partition("<haier_empty_response_recovery>")[2]
        _assert_dashboard_and_relationship_order(recovery)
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

    @pytest.mark.integration
    @pytest.mark.asyncio
    @pytest.mark.live
    @pytest.mark.skipif(os.getenv("DEER_FLOW_RUN_LIVE_TESTS") != "1" or bool(os.getenv("CI")), reason="在线测试仅供本机显式启用")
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

        # 装配 lead agent 会读取 config.yaml（backend: postgres）并探测持久化后端。
        # 只有在提供了真实可连的 PostgreSQL 时才跑这条在线端到端用例，否则跳过，
        # 避免把“数据库不可达”误报成报告生成缺陷。
        live_dsn = _skip_unless_live_database(dotenv_vals)
        # autouse fixture 默认给离线占位值，这里显式指向真实数据库，
        # 让 agent 装配时的持久化探测真正走通。
        monkeypatch.setenv("DEER_FLOW_POSTGRES_DSN", live_dsn)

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
            "与海尔的关系",
            "项目机会",
            "综合风险评估与决策建议",
        ):
            assert required_section in report_text, f"最终报告缺失核心模块「{required_section}」"
        _assert_dashboard_and_relationship_order(report_text)
        assert "政企CRM-MCP" in report_text[report_text.index("2.1 历史合作情况") : report_text.index("2.2 合作机会点")]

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
        assert tool_calls_used.index("opportunity_mcp_query") < tool_calls_used.index("web_search")
        assert "read_file" not in tool_calls_used, f"技能与检索词库已预注入，不应再浪费步数调用 read_file: {tool_calls_used}"

        emitted_tags = {e.tag for e in emitted_logs}
        joined_live_logs = "\n".join(e.formatted for e in emitted_logs)
        assert {"llm", "mcp", "cn_search"}.issubset(emitted_tags), f"实时运行日志缺失关键标签: {emitted_tags}"
        assert user_jwt not in report_text
        assert user_jwt not in joined_live_logs
        assert live_api_key not in joined_live_logs
        assert elapsed_sec < 180.0

    def test_customer_page_compaction_keeps_counts_pagination_and_order(self):
        """客户档案超长时保留分页口径、母子公司分布与原始顺序，零值与缺失值保持可区分。"""
        from types import SimpleNamespace

        from app.haier_crm import compact_oversized_mcp_body

        rows = [{"CUS_NAME": f"客户{i}", "CUS_TYPE": "子公司" if i else "母公司", "OPP_COUNT": i, "FOLLOW_OPP_CODE": None} for i in range(100)]
        page = {"table": "DM_GECRM.VW_DMGECRM_CUS_D_DTL", "totalRows": 350, "page": 2, "pageSize": 100, "hasMore": True}
        raw = json.dumps({**page, "items": rows}, ensure_ascii=False)
        compact = compact_oversized_mcp_body(raw, parts=[raw], call_result=SimpleNamespace(structuredContent=None), max_chars=2000)
        assert len(compact) <= 2000
        result = json.loads(compact)
        assert {k: result[k] for k in page} == page
        assert result["pageSummary"]["CUS_TYPE"] == {"母公司": 1, "子公司": 99}
        shown = len(result["items"])
        assert 0 < shown < len(rows)
        assert result["pageSummary"]["omittedRows"] == len(rows) - shown
        assert result["items"] == rows[:shown]

    def test_oversized_crm_mcp_records_lossless_statistical_aggregation_and_detail_cap(self):
        """证明超大政企CRM-MCP返回（例如集团客户 200 条商机台账 >90KB）自动产出 100% 精确的全量聚合统计并将输出严格控制在安全字符预算内。"""
        from types import SimpleNamespace

        from app.haier_crm import DEFAULT_HAIER_MCP_MAX_RESULT_CHARS, compact_oversized_mcp_body

        records = []
        expected_total_amount = 0.0
        for idx in range(200):
            amt = round(100.0 + (idx % 17) * 55.5, 2)
            expected_total_amount += amt
            stage = "已丢单" if idx % 5 == 0 else ("方案推进" if idx % 2 == 0 else "商务谈判")
            industry = "智慧楼宇" if idx % 3 != 0 else "卡奥斯工业互联网"
            records.append(
                {
                    "商机ID": f"SJ2026{idx:06d}",
                    "商机名称": f"国家重点战略集团跨园区智慧能源与工业互联网改造第{idx}期大型工程项目",
                    "统一社会信用代码": "91370000863051977N",
                    "用户名": "山东重工集团有限公司",
                    "产业生态（领域）": "智慧住居与工业互联网",
                    "产业名称": industry,
                    "商机阶段": stage,
                    "商机负责人工号": f"H0168{idx % 6:03d}",
                    "商机负责人姓名": f"客户经理{idx % 6}",
                    "商机金额": f"{amt}",
                    "备注冗余空字段": "",
                    "扩展空列表": [],
                }
            )
        raw_json = json.dumps({"total": 200, "records": records}, ensure_ascii=False, indent=2)
        assert len(raw_json) > 65_000

        fake_result = SimpleNamespace(isError=False, content=[SimpleNamespace(text=raw_json)], structuredContent=None)
        compacted = compact_oversized_mcp_body(
            raw_json,
            parts=[raw_json],
            call_result=fake_result,
            max_chars=DEFAULT_HAIER_MCP_MAX_RESULT_CHARS,
        )

        assert len(compacted) <= DEFAULT_HAIER_MCP_MAX_RESULT_CHARS + 500
        assert "全量台账无损聚合统计" in compacted
        assert "共 200 条" in compacted
        assert f"{expected_total_amount:,.2f}" in compacted
        assert "91370000863051977N" in compacted
        assert "方案推进" in compacted and "商务谈判" in compacted and "已丢单" in compacted
        assert "智慧楼宇" in compacted and "卡奥斯工业互联网" in compacted
        # 验证在途高金额记录优先排在前面，而不会把已丢单排在首位
        first_detail_idx = compacted.index("1. {")
        first_detail_line = compacted[first_detail_idx : compacted.find("\n", first_detail_idx)]
        assert "已丢单" not in first_detail_line

    @pytest.mark.asyncio
    async def test_four_stage_chinese_auto_compaction_covers_single_turn_multiturn_and_giant_paste(self, monkeypatch):
        """证明四级中文/JSON精准上下文压缩同时覆盖：1) 多轮历史追问压缩；2) 单轮重度工具输出压缩与批次折叠；3) 超长单条用户粘贴首尾保留。"""
        from types import SimpleNamespace

        from langchain_core.messages.utils import count_tokens_approximately

        from app.haier_crm import (
            compact_model_request_to_budget,
            estimate_model_request_tokens,
            estimate_text_tokens,
            reset_learned_provider_context_windows,
        )

        reset_learned_provider_context_windows()

        # 1. 验证中文+CRM JSON分词估算彻底消除 LangChain len/4 的低估盲区
        zh_crm_text = "山东重工集团有限公司智慧楼宇磁悬浮冷站改造商机台账金额2850万元" * 40
        haier_tokens = estimate_text_tokens(zh_crm_text)
        lc_approx = count_tokens_approximately([HumanMessage(content=zh_crm_text)])
        assert haier_tokens > lc_approx * 2, f"中文高密度文本 Token 估算({haier_tokens})必须显著高于 len/4({lc_approx})"

        # 2. 验证多轮追问 + 单轮重度工具结果在紧凑窗口（8000 tokens）下自动压缩至预算内，且不破坏原消息列表与 tool_call_id 配对
        sys_msg = SystemMessage(content="海尔政企战略商机研判系统提示词 " + "合规准则" * 120)
        history_and_active: list[BaseMessage] = [
            HumanMessage(content="第一轮：请分析山东重工集团有限公司的战略商机"),
            AIMessage(content="", tool_calls=[{"id": "hist_tc_1", "name": "opportunity_mcp_query", "args": {"customer_name": "山东重工"}}]),
            ToolMessage(
                content="【政企CRM-MCP 内部台账数据快照 | 日期：2026-12-15】\n" + ("历史商机明细记录行\n" * 600),
                tool_call_id="hist_tc_1",
                name="opportunity_mcp_query",
            ),
            AIMessage(content="第一轮四模块研判报告结论：" + ("战略深耕详细分析内容" * 350)),
            HumanMessage(content="第二轮追问：请重点深挖该客户在智慧楼宇和卡奥斯工业互联网的最新招标标讯与竞争格局"),
        ]
        for idx in range(6):
            history_and_active.append(
                AIMessage(
                    content="",
                    tool_calls=[{"id": f"act_tc_{idx}", "name": "web_fetch", "args": {"url": f"https://www.ccgp.gov.cn/item_{idx}.html"}}],
                )
            )
            history_and_active.append(
                ToolMessage(
                    content=f"【中国政府采购网 | 可信度：高 | 标讯#{idx}】\n" + ("招标公告技术参数与预算详情段落\n" * 450),
                    tool_call_id=f"act_tc_{idx}",
                    name="web_fetch",
                )
            )

        original_snapshot = list(history_and_active)
        fake_model = SimpleNamespace(model_name="DeepSeek-V4-Flash", max_tokens=2048, profile={"max_input_tokens": 8000})
        req = ModelRequest(
            model=fake_model,
            messages=history_and_active,
            system_message=sys_msg,
            tool_choice=None,
            tools=[],
            response_format=None,
            state={"messages": []},
            runtime=None,
        )
        assert estimate_model_request_tokens(req) > 30_000

        outcome = compact_model_request_to_budget(req, effective_window=8000, model_label="DeepSeek-V4-Flash")
        assert outcome.compacted is True
        assert outcome.final_tokens <= outcome.target_input_budget + 128
        # 原消息实例 100% 未被原地篡改
        assert len(history_and_active) == len(original_snapshot)
        assert len(str(history_and_active[2].content)) > 5000

        compacted_msgs = list(outcome.request.messages)
        # 当前用户追问必须保留，且所有存活的 AIMessage.tool_calls 与 ToolMessage 必须严格一一成对
        assert any(isinstance(m, HumanMessage) and "第二轮追问" in str(m.content) for m in compacted_msgs)
        alive_call_ids = {
            tc["id"]
            for m in compacted_msgs
            if isinstance(m, AIMessage)
            for tc in (getattr(m, "tool_calls", None) or [])
            if isinstance(tc, dict) and "id" in tc
        }
        alive_tool_ids = {m.tool_call_id for m in compacted_msgs if isinstance(m, ToolMessage)}
        assert alive_call_ids == alive_tool_ids

        # 3. 验证第 4 级极端兜底：单条十万字用户粘贴文本也能安全首尾截断塞入窗口
        giant_user_req = ModelRequest(
            model=fake_model,
            messages=[HumanMessage(content="头部关键商机编号SJ20269999 " + ("超长粘贴背景资料文本" * 8000) + " 尾部核心诉求定级")],
            system_message=SystemMessage(content="系统提示"),
            tool_choice=None,
            tools=[],
            response_format=None,
            state={"messages": []},
            runtime=None,
        )
        giant_outcome = compact_model_request_to_budget(giant_user_req, effective_window=4000, model_label="DeepSeek-V4-Flash")
        assert giant_outcome.compacted is True
        assert giant_outcome.final_tokens <= 4000
        shrunk_user_txt = str(giant_outcome.request.messages[0].content)
        assert "SJ20269999" in shrunk_user_txt
        assert "尾部核心诉求定级" in shrunk_user_txt

    @pytest.mark.asyncio
    async def test_gateway_small_window_self_learning_and_emergency_overflow_retry_in_compliance_middleware(self):
        """证明当远端模型网关实际窗口（如 6000 tokens）小于本地配置（128000）并抛出 400/500 上下文超限错误时，HaierComplianceMiddleware 自动学习真实窗口、压缩重试成功产出完整四模块报告，且后续调用直接按自学习窗口前置压缩不再报错。"""
        from types import SimpleNamespace

        from app.haier_crm import (
            HaierComplianceMiddleware,
            estimate_model_request_tokens,
            get_learned_provider_context_window,
            reset_learned_provider_context_windows,
        )

        reset_learned_provider_context_windows()
        try:
            mw = HaierComplianceMiddleware()
            fake_model = SimpleNamespace(
                model_name="Haier-Gateway-6K-Model",
                max_tokens=4096,
                profile={"max_input_tokens": 128_000},
            )

            class _GatewayOverflowError(Exception):
                def __init__(self, msg: str, status_code: int = 400) -> None:
                    super().__init__(msg)
                    self.status_code = status_code

            def _make_bloated_messages() -> list[BaseMessage]:
                msgs: list[BaseMessage] = [HumanMessage(content="请分析海尔战略客户全量商机并输出四模块研判报告")]
                for i in range(4):
                    msgs.append(
                        AIMessage(
                            content="",
                            tool_calls=[{"id": f"ov_tc_{i}", "name": "web_fetch", "args": {"i": i}}],
                        )
                    )
                    msgs.append(
                        ToolMessage(
                            content=f"【权威渠道#{i} | 可信度：高】\n" + ("战略客户公开招标与年度工作规划详情内容\n" * 260),
                            tool_call_id=f"ov_tc_{i}",
                            name="web_fetch",
                        )
                    )
                return msgs

            seen_attempts: list[int] = []

            async def _strict_6k_gateway_handler(req: ModelRequest) -> ModelResponse:
                est_toks = estimate_model_request_tokens(req)
                seen_attempts.append(est_toks)
                # 模拟海尔企业网关实际仅支持 7500 tokens（且首次以网关包装的 HTTP 500 中文/vLLM混合超限错误返回）
                if est_toks > 7500:
                    raise _GatewayOverflowError(
                        f"Gateway Error 500: 请求失败，超出最大上下文限制，最大上下文长度为 7500，当前输入 {est_toks} tokens",
                        status_code=500,
                    )
                return ModelResponse(result=[AIMessage(content=_sample_four_module_report("自愈网关测试集团"))])

            req1 = ModelRequest(
                model=fake_model,
                messages=_make_bloated_messages(),
                system_message=SystemMessage(content="基础系统提示"),
                tool_choice=None,
                tools=[],
                response_format=None,
                state={"messages": []},
                runtime=None,
            )

            # 第 1 次请求：初始按 128k 窗口放行 -> 撞上网关真实 7500 上限 -> 自动捕获、学习 7500 窗口并压缩自愈重试成功！
            res1 = await mw.awrap_model_call(req1, _strict_6k_gateway_handler)
            assert len(seen_attempts) >= 2
            assert seen_attempts[0] > 7500
            assert seen_attempts[-1] <= 7500
            assert "自愈网关测试集团" in str(res1.result[-1].content)
            assert get_learned_provider_context_window("Haier-Gateway-6K-Model") == 7500

            # 第 2 次请求：因为进程已自学习记忆 7500 真实窗口，在发往网关前即主动前置压缩至 <=7500，1 次直达零报错！
            seen_attempts.clear()
            req2 = ModelRequest(
                model=fake_model,
                messages=_make_bloated_messages(),
                system_message=SystemMessage(content="基础系统提示"),
                tool_choice=None,
                tools=[],
                response_format=None,
                state={"messages": []},
                runtime=None,
            )
            res2 = await mw.awrap_model_call(req2, _strict_6k_gateway_handler)
            assert len(seen_attempts) == 1, f"自学习真实窗口后应前置一次命中不再撞墙，实际尝试 tokens={seen_attempts}"
            assert seen_attempts[0] <= 7500
            assert "### 4. 综合风险评估与决策建议" in str(res2.result[-1].content)
        finally:
            reset_learned_provider_context_windows()

    def test_env_aware_chat_openai_clamps_wire_max_tokens_and_compacts_oversized_summarizer_prompt(self):
        """证明底层 EnvAwareChatOpenAI._get_request_payload 自动钳制过大的 max_tokens 余量，并保护后台单消息摘要提示词永不挤爆上下文窗口。"""
        from app.haier_crm import EnvAwareChatOpenAI, reset_learned_provider_context_windows

        reset_learned_provider_context_windows()
        llm = EnvAwareChatOpenAI(
            model="DeepSeek-V4-Flash",
            base_url="https://modelapi.haier.net/model/v1",
            api_key="sk-unit-test-offline",
            max_tokens=12288,
        )
        llm.profile = {"max_input_tokens": 16000}

        # 1. 输入约 10000 tokens + 原定 max_tokens=12288 > 16000 窗口时，自动下调 payload['max_tokens'] 避免网关 400
        medium_prompt = [
            SystemMessage(content="系统规则"),
            HumanMessage(content="客户商机台账核验明细" * 900),
        ]
        payload1 = llm._get_request_payload(medium_prompt)
        effective_cap = payload1.get("max_completion_tokens") or payload1.get("max_tokens")
        assert isinstance(effective_cap, int)
        assert 256 <= effective_cap < 12288

        # 2. 模拟 SummarizationMiddleware 传入单条巨型 XML 转义摘要提示词（>30000 tokens > 16000 窗口），自动首尾保留收敛
        huge_summary_prompt = [
            HumanMessage(content="<existing_summary>前序摘要</existing_summary>\n<new_messages>" + ("&quot;商机字段&quot;:" * 4000) + "</new_messages>")
        ]
        payload2 = llm._get_request_payload(huge_summary_prompt)
        shrunk_content = payload2["messages"][0]["content"]
        assert len(shrunk_content) < len(huge_summary_prompt[0].content)
        assert "<existing_summary>前序摘要</existing_summary>" in shrunk_content
        assert "</new_messages>" in shrunk_content

    def test_feishu_compact_command_classification_card_and_llm_error_fallback_localization(self):
        """证明飞书 /compact（压缩上下文）指令识别、Card 2.0 反馈卡片及上游 LLM 错误中文化与敏感凭证脱敏完整性。"""
        from app.channels.commands import classify_haier_feishu_command
        from app.channels.feishu_haier import build_compact_result_card, localize_feishu_system_fallback_text

        assert classify_haier_feishu_command("/compact") == "compact"
        assert classify_haier_feishu_command("@_user_1 /compact") == "compact"
        assert classify_haier_feishu_command("压缩上下文") == "compact"
        assert classify_haier_feishu_command("@机器人 压缩会话") == "compact"
        # 正常包含“压缩”字样的业务提问绝不能误判为控制指令
        assert classify_haier_feishu_command("分析海尔空气压缩机园区节能商机") is None

        card_json = build_compact_result_card(
            status="compacted",
            thread_id="df_topic_compact_01",
            removed_count=14,
            preserved_count=6,
        )
        parsed_card = json.loads(card_json)
        assert parsed_card["schema"] == "2.0"
        assert "14" in card_json and "6" in card_json

        sample_jwt = make_test_jwt(sub="H_LEAK_GUARD")
        raw_overflow_fallback = (
            f"LLM request failed: Error code: 400 - This model's maximum context length is 65536 tokens. "
            f"Bearer {sample_jwt}"
        )
        zh_overflow = localize_feishu_system_fallback_text(raw_overflow_fallback)
        assert "LLM request failed" not in zh_overflow
        assert "/compact" in zh_overflow
        assert sample_jwt not in zh_overflow

        for eng_provider_msg in (
            "The configured LLM provider is currently unavailable due to continuous failures. Circuit breaker is engaged to protect the system.",
            "The configured LLM provider is temporarily throttling requests because the request rate increased too quickly (burst-rate limit).",
            "The model's streaming response was interrupted before it could finish.",
        ):
            zh_msg = localize_feishu_system_fallback_text(eng_provider_msg)
            assert zh_msg != eng_provider_msg
            assert "The configured LLM provider" not in zh_msg

    def test_stage0_reasoning_strip_durable_dedup_ai_report_digest_and_tool_call_pairing_repair(self):
        """证明 Stage 0 历史思维链剥离与重复状态更新折叠、Stage 1b 历史长篇四模块报告骨架提炼，以及穿插隐藏消息/孤儿 ToolMessage 的严格配对自愈。"""
        from types import SimpleNamespace

        from app.haier_crm import (
            compact_model_request_to_budget,
            digest_ai_report_message_smart,
        )

        long_hist_report = (
            _sample_four_module_report("青岛海尔战略测试集团")
            + "\n"
            + ("补充历史客户园区改造背景调研与设备清单明细段落。\n" * 180)
        )
        digested_ai = digest_ai_report_message_smart(AIMessage(content=long_hist_report), max_chars=1100)
        digested_txt = str(digested_ai.content)
        assert len(digested_txt) < len(long_hist_report) // 2
        assert "### 1. 战略客户基本面画像" in digested_txt
        assert "战略深耕" in digested_txt

        # 构造同时包含：历史 reasoning_content 巨型思维链、多条重复 <durable_context_update>、超长 tool_calls 参数、
        # 穿插隐藏提醒消息导致拆分 AIMessage(tool_calls) 与 ToolMessage、缺失第二个 ToolMessage、以及孤立 ToolMessage 的极端历史序列
        interleaved_messages: list[BaseMessage] = [
            HumanMessage(content="第一轮：全面梳理青岛海尔战略测试集团商机"),
            ToolMessage(content="孤立残留的旧工具返回，没有任何前导 AIMessage", tool_call_id="orphan_tc_00", name="web_search"),
            AIMessage(
                content="",
                tool_calls=[
                    {"id": "pair_tc_1", "name": "opportunity_mcp_query", "args": {"query": "青岛海尔" + ("冗余长参数" * 300)}},
                    {"id": "pair_tc_2", "name": "web_search", "args": {"query": "青岛海尔 招标"}},
                ],
                additional_kwargs={"reasoning_content": "深度思考推理链过程文本..." * 600},
            ),
            HumanMessage(content="<system-reminder>框架穿插的隐藏运行提醒</system-reminder>", additional_kwargs={"hide_from_ui": True}),
            ToolMessage(
                content="【政企CRM-MCP 内部台账数据快照 | 日期：2026-12-15】\n商机总额 5600 万元",
                tool_call_id="pair_tc_1",
                name="opportunity_mcp_query",
            ),
            # 注意：故意缺失 pair_tc_2 的 ToolMessage，模拟历史裁剪异常遗留
            HumanMessage(content="<durable_context_update>旧状态更新 #1</durable_context_update>", additional_kwargs={"hide_from_ui": True}),
            HumanMessage(content="<durable_context_update>旧状态更新 #2</durable_context_update>", additional_kwargs={"hide_from_ui": True}),
            HumanMessage(content="<durable_context_update>最新状态更新 #3</durable_context_update>", additional_kwargs={"hide_from_ui": True}),
            AIMessage(
                content=long_hist_report,
                additional_kwargs={"reasoning_content": "第一轮报告生成前的长篇思维链..." * 500},
            ),
            HumanMessage(content="第二轮追问：结合第一轮结论给出高层拜访路线图"),
        ]

        fake_model = SimpleNamespace(model_name="DeepSeek-V4-Flash", max_tokens=2048, profile={"max_input_tokens": 9000})
        req = ModelRequest(
            model=fake_model,
            messages=interleaved_messages,
            system_message=SystemMessage(content="系统提示词"),
            tool_choice=None,
            tools=[],
            response_format=None,
            state={"messages": []},
            runtime=None,
        )
        outcome = compact_model_request_to_budget(req, effective_window=9000, model_label="DeepSeek-V4-Flash")
        assert outcome.compacted is True
        assert "stage0_strip_stale_reasoning_and_updates" in outcome.stages_applied

        out_msgs = list(outcome.request.messages)
        # 1. 历史 reasoning_content 已被彻底剥离，早期重复 <durable_context_update> 已被折叠
        for m in out_msgs:
            if isinstance(m, AIMessage):
                assert "reasoning_content" not in (m.additional_kwargs or {})
        durable_updates = [str(m.content) for m in out_msgs if isinstance(m, HumanMessage) and "<durable_context_update>" in str(m.content)]
        assert len(durable_updates) <= 1

        # 2. 孤儿 ToolMessage (orphan_tc_00) 已被清除，且任何存活 AIMessage(tool_calls) 之后必紧跟一一对应的 ToolMessage（含自动补齐的 pair_tc_2）
        assert all(getattr(m, "tool_call_id", None) != "orphan_tc_00" for m in out_msgs)
        for idx, m in enumerate(out_msgs):
            if isinstance(m, AIMessage) and getattr(m, "tool_calls", None):
                declared_ids = [tc["id"] for tc in m.tool_calls]
                following_tools = out_msgs[idx + 1 : idx + 1 + len(declared_ids)]
                assert all(isinstance(tm, ToolMessage) for tm in following_tools)
                assert [tm.tool_call_id for tm in following_tools] == declared_ids

    def test_wire_payload_multi_message_compaction_for_memory_updater_and_direct_tool_history(self):
        """证明 EnvAwareChatOpenAI._get_request_payload 对双消息后台调用（MemoryUpdater / GoalEvaluator / oneshot_llm）及多轮直调均能保护系统 Schema 指令并安全收敛至窗口内。"""
        from app.haier_crm import EnvAwareChatOpenAI, estimate_message_tokens, reset_learned_provider_context_windows

        reset_learned_provider_context_windows()
        llm = EnvAwareChatOpenAI(
            model="DeepSeek-V4-Flash",
            base_url="https://modelapi.haier.net/model/v1",
            api_key="sk-unit-test-offline",
            max_tokens=12288,
        )
        llm.profile = {"max_input_tokens": 8000}

        # 1. 模拟 MemoryUpdater / GoalEvaluator 的 [SystemMessage, 巨型 HumanMessage] 双消息后台调用
        critical_sys_schema = '你必须严格输出合法 JSON：{"facts_to_add": [], "facts_to_update": []}'
        giant_memory_user = (
            "【待提炼会话记忆头部：客户山东重工集团】\n"
            + ("历史事实条目与多轮长对话转写记录文本段落\n" * 2200)
            + "\n【尾部输出约束：仅返回 JSON，禁止附带 Markdown 代码块以外的解释】"
        )
        two_msg_payload = llm._get_request_payload(
            [
                SystemMessage(content=critical_sys_schema),
                HumanMessage(content=giant_memory_user),
            ]
        )
        wire_msgs = two_msg_payload["messages"]
        assert len(wire_msgs) == 2
        # 系统指令 Schema 100% 完整无损，巨型 user 消息首尾核心保留且总传输 token + max_completion_tokens <= 8000
        assert wire_msgs[0]["content"] == critical_sys_schema
        assert "客户山东重工集团" in wire_msgs[1]["content"]
        assert "尾部输出约束" in wire_msgs[1]["content"]
        total_wire_in = 12 + sum(estimate_message_tokens(m) for m in wire_msgs)
        wire_max_out = two_msg_payload.get("max_completion_tokens") or two_msg_payload.get("max_tokens") or 0
        assert total_wire_in + wire_max_out <= 8000

        # 2. 模拟绕过中间件的 5+ 条多轮带 tool_calls + reasoning_content 直调：验证不破坏 assistant/tool 成对协议
        multi_msgs: list[BaseMessage] = [
            SystemMessage(content="系统规则"),
            HumanMessage(content="旧轮次提问"),
            AIMessage(
                content="",
                tool_calls=[{"id": "w_tc_1", "name": "web_fetch", "args": {"url": "https://www.gov.cn/a.html"}}],
                additional_kwargs={"reasoning_content": "历史长推理链" * 1500},
            ),
            ToolMessage(content="长网页正文内容" * 2500, tool_call_id="w_tc_1", name="web_fetch"),
            AIMessage(content="旧轮次结论"),
            HumanMessage(content="最新轮次提问：输出定级结果"),
        ]
        multi_payload = llm._get_request_payload(multi_msgs)
        m_wire = multi_payload["messages"]
        assert sum(estimate_message_tokens(m) for m in m_wire) <= int(8000 * 0.88) + 64
        assert m_wire[-1]["content"] == "最新轮次提问：输出定级结果"
        called_ids = {
            tc["id"]
            for m in m_wire
            if m.get("role") == "assistant"
            for tc in (m.get("tool_calls") or [])
            if isinstance(tc, dict) and "id" in tc
        }
        responded_ids = {m.get("tool_call_id") for m in m_wire if m.get("role") == "tool"}
        assert called_ids == responded_ids

    @pytest.mark.asyncio
    async def test_slash_skill_deduplication_console_tool_pruning_and_http_413_recovery(self):
        """证明斜杠激活 /strategic-opportunity-analysis 重复全文自动去重、Web 控制台冗余工具 Schema 自动剥离，以及 HTTP 413 网关负载过大错误自动压缩自愈。"""
        from types import SimpleNamespace

        from app.haier_crm import (
            HaierComplianceMiddleware,
            estimate_model_request_tokens,
            is_haier_context_overflow_error,
            reset_learned_provider_context_windows,
        )

        reset_learned_provider_context_windows()
        mw = HaierComplianceMiddleware()

        @tool("opportunity_mcp_query")
        def _mcp_t(customer_name: str) -> str:
            """查询政企CRM商机台账。"""
            return customer_name

        @tool("review_skill_package")
        def _console_review_t(skill_dir: str) -> str:
            """Web 控制台打包技能审查专属工具。"""
            return skill_dir

        @tool("present_shared_artifact")
        def _console_artifact_t(artifact_path: str) -> str:
            """Web 控制台共享产物展示工具。"""
            return artifact_path

        @tool("list_uploaded_files")
        def _blocked_upload_t() -> str:
            """列举上传文件。"""
            return ""

        replayed_slash_msg = HumanMessage(
            content=(
                '<slash_skill_activation>\n'
                '<skill name="strategic-opportunity-analysis" category="public" path="/mnt/skills/public/strategic-opportunity-analysis/SKILL.md">\n'
                '<skill_content encoding="xml-escaped">\n'
                + ("《战略用户商机智能分析》重复注入的九千字技能正文段落\n" * 450)
                + '</skill_content>\n</skill>\n'
                '<user_request>请分析青岛海尔生物医疗战略商机并定级</user_request>\n'
                '</slash_skill_activation>'
            ),
            additional_kwargs={"hide_from_ui": True, "slash_skill_activation": True},
        )
        user_msg = HumanMessage(content="/strategic-opportunity-analysis 请分析青岛海尔生物医疗战略商机并定级")

        fake_model = SimpleNamespace(model_name="Haier-Proxy-413", max_tokens=4096, profile={"max_input_tokens": 128_000})
        raw_req = ModelRequest(
            model=fake_model,
            messages=[
                replayed_slash_msg,
                user_msg,
                AIMessage(content="", tool_calls=[{"id": "p413_1", "name": "opportunity_mcp_query", "args": {"customer_name": "海尔生物"}}]),
                ToolMessage(
                    content="【政企CRM-MCP 内部台账数据快照 | 日期：2026-12-15】\n" + ("海尔生物商机明细数据行\n" * 600),
                    tool_call_id="p413_1",
                    name="opportunity_mcp_query",
                ),
            ],
            system_message=SystemMessage(content="基础系统提示"),
            tool_choice=None,
            tools=[_mcp_t, _console_review_t, _console_artifact_t, _blocked_upload_t],
            response_format=None,
            state={"messages": []},
            runtime=None,
        )

        prepared = mw._prepare_model_request(raw_req)
        bound_tool_names = [t.name for t in (prepared.tools or [])]
        assert bound_tool_names == ["opportunity_mcp_query"]

        deduped_slash_txt = str(prepared.messages[0].content)
        assert len(deduped_slash_txt) < 800
        assert "<user_request>请分析青岛海尔生物医疗战略商机并定级</user_request>" in deduped_slash_txt

        # 模拟反向代理/企业网关直接抛出无窗口数字的纯 HTTP 413 Request Entity Too Large
        class _Http413Error(Exception):
            status_code = 413

        err_413 = _Http413Error("413 Request Entity Too Large")
        assert is_haier_context_overflow_error(err_413) is True

        seen_tokens: list[int] = []

        async def _proxy_413_handler(req: ModelRequest) -> ModelResponse:
            toks = estimate_model_request_tokens(req)
            seen_tokens.append(toks)
            if len(seen_tokens) == 1:
                raise err_413
            return ModelResponse(result=[AIMessage(content=_sample_four_module_report("青岛海尔生物医疗"))])

        res = await mw.awrap_model_call(raw_req, _proxy_413_handler)
        assert len(seen_tokens) == 2
        assert seen_tokens[1] < seen_tokens[0]
        assert "青岛海尔生物医疗" in str(res.result[-1].content)

    def test_tightened_config_yaml_loads_cleanly_with_bounded_sandbox_memory_and_summarization(self, monkeypatch):
        """验证生产 config.yaml 全部防上下文膨胀预算项（沙箱读盘、国内检索、持久摘要、记忆注入、产物句柄上限）均通过 AppConfig 严格校验。"""
        from deerflow.config.app_config import AppConfig
        from deerflow.config.memory_config import MemoryConfig

        # config.yaml 的 database 段用 $DEER_FLOW_POSTGRES_DSN / $POSTGRES_SCHEMA 引用。
        # 本用例只验证配置能否干净解析，不连库，因此给出离线占位值即可。
        monkeypatch.setenv("DEER_FLOW_POSTGRES_DSN", "postgresql://deerflow@postgres.invalid/deerflow")
        monkeypatch.setenv("POSTGRES_SCHEMA", "feishurobot")

        cfg_path = DEERFLOW_ROOT / "config.yaml"
        raw_cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
        resolved_cfg = AppConfig.resolve_env_variables(raw_cfg)
        # 验证 Pydantic 模型严格解析无任何字段报错
        app_cfg = AppConfig.model_validate(
            {
                k: v
                for k, v in resolved_cfg.items()
                if k not in {"summarization", "memory", "title", "guardrails", "authorization", "tool_search", "subagents", "checkpointer"}
            }
        )
        assert app_cfg.sandbox.read_file_output_max_chars <= 16000
        assert app_cfg.sandbox.ls_output_max_chars <= 8000
        assert app_cfg.tool_artifacts.max_entries <= 30

        web_search_cfg = app_cfg.get_tool_config("web_search")
        web_fetch_cfg = app_cfg.get_tool_config("web_fetch")
        assert web_search_cfg is not None and web_search_cfg.model_extra.get("max_results") <= 6
        assert web_fetch_cfg is not None and web_fetch_cfg.model_extra.get("max_chars") <= 8000

        mem_cfg = MemoryConfig.model_validate(resolved_cfg["memory"])
        assert mem_cfg.enabled is False
        assert mem_cfg.injection_enabled is False
        assert mem_cfg.backend_config["max_facts"] <= 60
        assert mem_cfg.backend_config["max_injection_tokens"] <= 1200

        sum_dict = resolved_cfg["summarization"]
        assert sum_dict["enabled"] is True
        assert sum_dict["trim_tokens_to_summarize"] <= 2500

    @pytest.mark.asyncio
    async def test_existing_oversized_historical_thread_auto_compacts_in_before_agent_and_manual_deterministic_checkpoint_fallback(self):
        """证明已存在的超大历史 Thread 在下次提问进入 before_agent 时即自动触发零阻塞状态级持久化压缩，且飞书手动 /compact 支持零 LLM 阻塞的确定性 Checkpoint 兜底压缩。"""
        from types import SimpleNamespace

        from langchain_core.messages import RemoveMessage
        from langgraph.graph.message import REMOVE_ALL_MESSAGES
        from langgraph.types import Overwrite

        from app.haier_crm import (
            DEFAULT_STATE_COMPACT_MAX_KEPT_MESSAGES,
            DEFAULT_STATE_COMPACT_TARGET_TOKENS,
            HaierComplianceMiddleware,
            deterministic_compact_thread_checkpoint,
            estimate_message_tokens,
            should_prefer_deterministic_thread_compaction,
        )

        # 构造一个模拟线上已积累 6 轮重度工具调用（30+ 条消息、>38000 tokens）的存量超大历史 Thread
        oversized_history: list[BaseMessage] = [
            SystemMessage(
                id="dynamic_context_today_date_old",
                content="Today's date is 2026-12-10.",
                additional_kwargs={"dynamic_context_reminder": True},
            ),
            SystemMessage(
                id="dynamic_context_today_date",
                content="Today's date is 2026-12-15.",
                additional_kwargs={"dynamic_context_reminder": True},
            ),
            HumanMessage(
                id="dynamic_context_today_date__memory",
                content="<memory>客户偏好关注智慧楼宇与卡奥斯工业互联网协同方案</memory>",
                additional_kwargs={"hide_from_ui": True, "dynamic_context_reminder": True},
            ),
            HumanMessage(
                id="durable_ctx_01",
                content="<durable_context_data>已登记重点跟进园区清单</durable_context_data>",
                additional_kwargs={"hide_from_ui": True, "durable_context_data": True},
            ),
        ]
        for turn_i in range(1, 7):
            oversized_history.append(
                HumanMessage(id=f"hist_u_{turn_i}", content=f"第{turn_i}轮历史提问：梳理战略集团第{turn_i}事业部商机与招投标进展")
            )
            oversized_history.append(
                AIMessage(
                    id=f"hist_ai_tc_{turn_i}",
                    content="",
                    tool_calls=[
                        {
                            "id": f"hist_tc_mcp_{turn_i}",
                            "name": "opportunity_mcp_query",
                            "args": {"customer_name": f"战略测试集团事业部{turn_i}"},
                        },
                        {
                            "id": f"hist_tc_web_{turn_i}",
                            "name": "web_search",
                            "args": {"query": f"战略测试集团事业部{turn_i} 招标 中标"},
                        },
                    ],
                    additional_kwargs={"reasoning_content": f"第{turn_i}轮深度推理思考链文本..." * 320},
                )
            )
            oversized_history.append(
                ToolMessage(
                    id=f"hist_tm_mcp_{turn_i}",
                    content=f"【政企CRM-MCP 内部台账数据快照 | 日期：2026-12-15】\n事业部{turn_i}在途商机总额 {turn_i * 1500} 万元\n"
                    + (f"商机台账明细行_{turn_i}_产业生态智慧楼宇与新能源改造项目记录\n" * 160),
                    tool_call_id=f"hist_tc_mcp_{turn_i}",
                    name="opportunity_mcp_query",
                )
            )
            oversized_history.append(
                ToolMessage(
                    id=f"hist_tm_web_{turn_i}",
                    content=f"【中国政府采购网 | 可信度：高】\n事业部{turn_i}公开招标公告正文摘要\n"
                    + (f"招标标讯原文节选与预算资金批复明细段落_{turn_i}\n" * 150),
                    tool_call_id=f"hist_tc_web_{turn_i}",
                    name="web_search",
                )
            )
            oversized_history.append(
                AIMessage(
                    id=f"hist_ai_ans_{turn_i}",
                    content=_sample_four_module_report(f"战略测试集团事业部{turn_i}") + ("\n历史附录补充说明段落。" * 120),
                    additional_kwargs={"reasoning_content": "报告成稿前推理链..." * 200},
                )
            )

        # 穿插一条异常遗留孤儿 ToolMessage，并追加用户最新的第 7 轮真实追问
        oversized_history.append(
            ToolMessage(id="orphan_legacy_tm", content="历史异常残留孤儿工具输出", tool_call_id="orphan_legacy_id", name="web_fetch")
        )
        active_followup = HumanMessage(
            id="active_u_7",
            content="第7轮追问：汇总前面各事业部结论，给出集团总部高层拜访优先级与季度行动节点",
        )
        full_state_messages = [*oversized_history, active_followup]
        raw_total_tokens = sum(estimate_message_tokens(m) for m in full_state_messages)
        assert raw_total_tokens > 35_000
        assert len(full_state_messages) >= 35

        mw = HaierComplianceMiddleware()
        fake_runtime = SimpleNamespace(context={"thread_id": "df_legacy_oversized_thread_01"})
        state_update = await mw.abefore_agent(
            {"messages": full_state_messages, "summary_text": "早期归档摘要：该集团已完成初步接触。"},
            fake_runtime,  # type: ignore[arg-type]
        )
        assert state_update is not None
        updated_msgs = state_update["messages"]
        assert isinstance(updated_msgs[0], RemoveMessage)
        assert updated_msgs[0].id == REMOVE_ALL_MESSAGES

        persisted_msgs = updated_msgs[1:]
        persisted_tokens = sum(estimate_message_tokens(m) for m in persisted_msgs)
        assert len(persisted_msgs) <= DEFAULT_STATE_COMPACT_MAX_KEPT_MESSAGES
        assert persisted_tokens <= DEFAULT_STATE_COMPACT_TARGET_TOKENS + 256
        assert isinstance(state_update.get("summary_text"), str) and "历史多轮研讨自动压缩摘要" in state_update["summary_text"]

        # 验证最新动态日期/记忆锚点原 ID、Durable 快照与当前用户活跃追问 100% 完整保留，且旧重复日期锚点与孤儿 ToolMessage 已被清除
        persisted_ids = [m.id for m in persisted_msgs]
        assert len(persisted_ids) == len(set(persisted_ids))
        assert "dynamic_context_today_date" in persisted_ids
        assert "dynamic_context_today_date_old" not in persisted_ids
        assert "dynamic_context_today_date__memory" in persisted_ids
        assert "active_u_7" in persisted_ids
        assert all(getattr(m, "tool_call_id", None) != "orphan_legacy_id" for m in persisted_msgs)
        for idx, m in enumerate(persisted_msgs):
            if isinstance(m, AIMessage) and getattr(m, "tool_calls", None):
                dec_ids = [tc["id"] for tc in m.tool_calls]
                follow_tms = persisted_msgs[idx + 1 : idx + 1 + len(dec_ids)]
                assert [tm.tool_call_id for tm in follow_tms if isinstance(tm, ToolMessage)] == dec_ids

        # 验证飞书 /compact 手动压缩在超大历史 Thread 上直接走零阻塞确定性 Checkpoint 压缩落盘
        saved_updates: list[tuple[dict, dict, str]] = []

        class _FakeCheckpointer:
            async def alist(self, config, *, limit=10):
                del config, limit
                if False:
                    yield None

        class _FakeAccessor:
            checkpointer = _FakeCheckpointer()

            async def aget(self, config):
                del config
                return SimpleNamespace(
                    config={"configurable": {"thread_id": "df_legacy_oversized_thread_01", "checkpoint_id": "ckpt_old_01"}},
                    values={"messages": list(oversized_history), "summary_text": None},
                    metadata={"agent_name": "__default__"},
                    next=(),
                    tasks=(),
                )

            async def aget_tuple(self, config):
                del config
                return SimpleNamespace(
                    checkpoint={"channel_values": {}},
                    pending_writes=(),
                )

            async def aupdate(self, config, values, *, as_node):
                saved_updates.append((config, values, as_node))
                return {"configurable": {"thread_id": "df_legacy_oversized_thread_01", "checkpoint_id": "ckpt_compacted_02"}}

        fake_accessor = _FakeAccessor()
        assert await should_prefer_deterministic_thread_compaction(fake_accessor, "df_legacy_oversized_thread_01") is True
        compact_res = await deterministic_compact_thread_checkpoint(
            fake_accessor,
            "df_legacy_oversized_thread_01",
            force=True,
        )
        assert compact_res.compacted is True
        assert compact_res.checkpoint_id == "ckpt_compacted_02"
        assert compact_res.removed_message_count > 10
        assert compact_res.preserved_message_count <= DEFAULT_STATE_COMPACT_MAX_KEPT_MESSAGES
        assert len(saved_updates) == 1
        _, written_vals, written_node = saved_updates[0]
        assert written_node == "manual_compaction"
        assert isinstance(written_vals["messages"], Overwrite)
        assert len(written_vals["messages"].value) == compact_res.preserved_message_count

    @pytest.mark.asyncio
    async def test_framework_progress_hint_loop_warning_immunity_and_per_run_25_round_hard_convergence_cap(self, monkeypatch):
        """证明 progress_hint / loop_warning / budget_warning 等框架提醒绝不会误重置工具轮次计数，且单次 Run 累计达 25 轮（或配置上限）即使中途消息被摘要折叠也必定强制锁定 tools=[] 收敛出报告。"""
        from types import SimpleNamespace

        from app.haier_crm import (
            DEFAULT_MAX_TOOL_ROUNDS_PER_RUN,
            HaierComplianceMiddleware,
            count_current_turn_tool_activity,
            is_haier_genuine_user_turn_message,
            resolve_run_tool_budget_thresholds,
        )
        from deerflow.agents.middlewares.message_utils import is_genuine_user_message

        assert DEFAULT_MAX_TOOL_ROUNDS_PER_RUN == 25
        assert resolve_run_tool_budget_thresholds()[0] == 25

        # 1. 验证所有不带 hide_from_ui=True 的框架注入 HumanMessage 均不会被误判为真实用户新一轮提问
        for injected_name in ("progress_hint", "loop_warning", "budget_warning", "todo_reminder", "summary"):
            injected_msg = HumanMessage(
                content=f"[System Notice] framework injected {injected_name}",
                name=injected_name,
            )
            assert is_genuine_user_message(injected_msg) is False
            assert is_haier_genuine_user_turn_message(injected_msg) is False

        # 构造已执行 8 轮工具调用、且末尾被 ToolProgressMiddleware / LoopDetectionMiddleware 追加了 progress_hint 与 loop_warning 的消息序列
        msgs_with_framework_hints: list[BaseMessage] = [
            HumanMessage(id="u_turn_1", content="全面分析山东重工集团战略商机并输出四模块研判报告"),
        ]
        for idx in range(8):
            msgs_with_framework_hints.append(
                AIMessage(content="", tool_calls=[{"id": f"th_tc_{idx}", "name": "web_search", "args": {"q": f"检索词{idx}"}}])
            )
            msgs_with_framework_hints.append(
                ToolMessage(content=f"检索结果摘要 {idx}", tool_call_id=f"th_tc_{idx}", name="web_search")
            )
        msgs_with_framework_hints.append(
            HumanMessage(content="[Tool Progress] You have made 8 tool calls.", name="progress_hint")
        )
        msgs_with_framework_hints.append(
            HumanMessage(content="[Loop Warning] Repeated web_search detected.", name="loop_warning")
        )

        rounds, calls = count_current_turn_tool_activity(msgs_with_framework_hints)
        assert rounds == 8 and calls == 8

        @tool("web_search")
        def _dummy_search(q: str) -> str:
            """国内公开情报检索。"""
            return q

        mw = HaierComplianceMiddleware()
        fake_model = SimpleNamespace(model_name="DeepSeek-V4-Flash", max_tokens=4096, profile={"max_input_tokens": 128_000})
        hinted_req = ModelRequest(
            model=fake_model,
            messages=msgs_with_framework_hints,
            system_message=SystemMessage(content="系统提示"),
            tool_choice="auto",
            tools=[_dummy_search],
            response_format=None,
            state={"messages": msgs_with_framework_hints},
            runtime=None,
        )
        prepared_hinted = mw._prepare_model_request(hinted_req)
        assert prepared_hinted.tools == []
        assert "<haier_convergence_lock>" in str(prepared_hinted.system_message.content)

        # 2. 验证单次 Run 25 轮硬上限（即便放宽单轮上限至 40，且每 5 轮模拟 SummarizationMiddleware 将早期消息从列表抹除，单调计数器仍严格在第 25 轮强制收敛）
        monkeypatch.setenv("HAIER_MAX_TOOL_ROUNDS_PER_TURN", "40")
        monkeypatch.setenv("HAIER_MAX_TOOL_CALLS_PER_TURN", "80")
        monkeypatch.setenv("HAIER_MAX_TOOL_ROUNDS_PER_RUN", "25")
        monkeypatch.setenv("HAIER_MAX_TOOL_CALLS_PER_RUN", "90")

        run_mw = HaierComplianceMiddleware()
        run_runtime = SimpleNamespace(context={"thread_id": "df_run_cap_25", "run_id": "run_uuid_25_cap"})
        locked_at_round: int | None = None

        for step in range(1, 28):
            # 第 1 步为初始用户提问（0 轮已执行工具）；第 2 步起模拟中途状态摘要反复裁剪，使 request.messages 中始终仅残留最近 1 轮工具记录
            if step == 1:
                trimmed_window_msgs: list[BaseMessage] = [
                    HumanMessage(id="u_persistent_anchor", content="深度挖掘海尔大型战略集团全国子公司商机"),
                ]
            else:
                trimmed_window_msgs = [
                    HumanMessage(content="[Conversation Summary] 前序工具采集摘要", name="summary"),
                    HumanMessage(id="u_persistent_anchor", content="深度挖掘海尔大型战略集团全国子公司商机"),
                    AIMessage(content="", tool_calls=[{"id": f"recent_tc_{step}", "name": "web_search", "args": {"q": f"子公司{step}"}}]),
                    ToolMessage(content="国内公开渠道暂无新增记录", tool_call_id=f"recent_tc_{step}", name="web_search"),
                ]
            step_req = ModelRequest(
                model=fake_model,
                messages=trimmed_window_msgs,
                system_message=SystemMessage(content="基础系统提示"),
                tool_choice=None,
                tools=[_dummy_search],
                response_format=None,
                state={"messages": trimmed_window_msgs},
                runtime=run_runtime,  # type: ignore[arg-type]
            )

            async def _step_handler(outbound: ModelRequest) -> ModelResponse:
                if not outbound.tools:
                    return ModelResponse(result=[AIMessage(content=_sample_four_module_report("单次Run二十五轮收敛集团"))])
                return ModelResponse(
                    result=[
                        AIMessage(
                            content="",
                            tool_calls=[{"id": f"emit_tc_{step}", "name": "web_search", "args": {"q": f"继续查_{step}"}}],
                        )
                    ]
                )

            step_res = await run_mw.awrap_model_call(step_req, _step_handler)
            last_ai = step_res.result[-1]
            if not getattr(last_ai, "tool_calls", None):
                locked_at_round = step
                assert "### 4. 综合风险评估与决策建议" in str(last_ai.content)
                break

        # 第 1..25 次模型调用各发出 1 轮工具调用（累计满 25 轮），第 26 次进入模型前即触发 25/25 硬上限锁定 tools=[] 输出终版报告！
        assert locked_at_round == 26

    @pytest.mark.asyncio
    async def test_pre_llm_token_precheck_compresses_over_threshold_and_preserves_deerflow_tool_meta_json_envelope(self, monkeypatch):
        """证明每次 LLM 调用前均先预检 Token 数（默认 52000 或按环境变量阈值），超阈值先压缩再发起请求，且压缩后完整保持 deerflow_tool_meta JSON 信封合法性。"""
        from types import SimpleNamespace

        from app.haier_crm import (
            DEFAULT_PRE_LLM_TOKEN_THRESHOLD,
            EnvAwareChatOpenAI,
            HaierComplianceMiddleware,
            digest_tool_message_smart,
            estimate_message_tokens,
            estimate_model_request_tokens,
            reset_learned_provider_context_windows,
            resolve_pre_llm_input_token_threshold,
        )

        reset_learned_provider_context_windows()
        assert DEFAULT_PRE_LLM_TOKEN_THRESHOLD == 52_000
        assert resolve_pre_llm_input_token_threshold(128_000) == 52_000

        # 1. 验证 ToolErrorHandlingMiddleware 包装后的 {"deerflow_tool_meta": ..., "content": "..."} 压缩后依然是 100% 合法 JSON
        wrapped_payload = json.dumps(
            {
                "deerflow_tool_meta": {"ok": True, "duration_ms": 185, "tool": "opportunity_mcp_query"},
                "content": "【政企CRM-MCP 内部台账数据快照 | 日期：2026-12-15】\n客户：青岛海尔战略测试集团\n"
                + ("商机名称：智慧园区综合能源改造项目，商机阶段：商务谈判，商机金额：1280万元\n" * 160),
            },
            ensure_ascii=False,
        )
        wrapped_tm = ToolMessage(content=wrapped_payload, tool_call_id="meta_tc_01", name="opportunity_mcp_query")
        compacted_tm = digest_tool_message_smart(wrapped_tm, max_chars=900)
        parsed_after = json.loads(str(compacted_tm.content))
        assert parsed_after["deerflow_tool_meta"] == {"ok": True, "duration_ms": 185, "tool": "opportunity_mcp_query"}
        assert "政企CRM-MCP 内部台账数据快照" in parsed_after["content"]
        assert len(str(compacted_tm.content)) <= 1050

        # 2. 验证即使模型配置为 128000 大窗口，只要预检 Token 超过阈值（通过 HAIER_PRE_LLM_TOKEN_THRESHOLD 设为 9000 验证，同时默认 52000 同理），调用 handler 前必定先压缩至阈值以内
        monkeypatch.setenv("HAIER_PRE_LLM_TOKEN_THRESHOLD", "9000")
        assert resolve_pre_llm_input_token_threshold(128_000) == 9000

        mw = HaierComplianceMiddleware()
        fake_128k_model = SimpleNamespace(
            model_name="DeepSeek-V4-Flash",
            max_tokens=12_288,
            profile={"max_input_tokens": 128_000},
        )
        bloated_msgs: list[BaseMessage] = [
            HumanMessage(id="pre_u_1", content="第一轮历史提问：梳理集团历史商机"),
            AIMessage(id="pre_ai_1", content="第一轮历史长报告结论\n" + ("历史项目跟进记录与产业匹配分析段落\n" * 450)),
            HumanMessage(id="pre_u_2", content="第二轮当前提问：请结合最新台账输出四大标准模块报告"),
            AIMessage(
                id="pre_ai_tc_2",
                content="",
                tool_calls=[{"id": "pre_tc_2", "name": "opportunity_mcp_query", "args": {"customer_name": "青岛海尔战略测试集团"}}],
            ),
            ToolMessage(
                id="pre_tm_2",
                content=wrapped_payload,
                tool_call_id="pre_tc_2",
                name="opportunity_mcp_query",
            ),
        ]
        raw_req = ModelRequest(
            model=fake_128k_model,
            messages=bloated_msgs,
            system_message=SystemMessage(content="基础系统提示"),
            tool_choice=None,
            tools=[],
            response_format=None,
            state={"messages": bloated_msgs},
            runtime=None,
        )
        assert estimate_model_request_tokens(raw_req) > 12_000

        observed_handler_tokens: list[int] = []

        async def _assert_prechecked_handler(outbound: ModelRequest) -> ModelResponse:
            observed_handler_tokens.append(estimate_model_request_tokens(outbound))
            return ModelResponse(result=[AIMessage(content=_sample_four_module_report("预检压缩达标集团"))])

        res = await mw.awrap_model_call(raw_req, _assert_prechecked_handler)
        assert len(observed_handler_tokens) == 1
        assert observed_handler_tokens[0] <= 9000
        assert "预检压缩达标集团" in str(res.result[-1].content)

        # 3. 验证底层 EnvAwareChatOpenAI._get_request_payload 同步遵循 HAIER_PRE_LLM_TOKEN_THRESHOLD 预检并在序列化前主动压缩（覆盖绕过中间件的后台模型调用）
        llm = EnvAwareChatOpenAI(
            model="DeepSeek-V4-Flash",
            base_url="https://modelapi.haier.net/model/v1",
            api_key="sk-unit-test-offline",
            max_tokens=12_288,
        )
        llm.profile = {"max_input_tokens": 128_000}
        wire_payload = llm._get_request_payload(
            [
                SystemMessage(content="系统指令：严格输出结构化摘要"),
                HumanMessage(content="待摘要超长会话记录\n" + ("政企客户多轮商机研讨与招标公告核查明细段落\n" * 900)),
            ]
        )
        wire_tokens = 12 + sum(estimate_message_tokens(m) for m in wire_payload["messages"])
        assert wire_tokens <= 9000 + 64


class TestCrossSessionMemoryIsolationAndProactiveClarification:
    """回归验证：彻底消除跨会话 <memory> 残留（如上一会话问过“山东高速”污染新会话）并在缺少主体或意图模糊时主动触发 ask_clarification。"""

    def test_detect_new_session_clarification_need_distinguishes_missing_ambiguous_clear_and_followup(self):
        from app.haier_crm import detect_new_session_clarification_need

        # 1. 全新会话未指定任何主体（或仅含无指代代词/泛化指令） -> missing_subject
        for vague_prompt in (
            "帮我分析一下商机",
            "看看最近有什么招标动态",
            "它的合作风险和定级怎么样？",
            "刚才那家公司的合作历史呢？",
            "上一轮的客户呢？",
            "它和海尔的历史合作情况呢？",
            "分析一下与海尔的关系、合作机会点和切入建议",
            "--- BEGIN USER INPUT ---\n[Input encoding: HTML entities (&amp; &lt; &gt;)]\n分析一下这家公司的高管和决策链\n--- END USER INPUT ---",
            "你好，帮我做一份战略客户商机研判报告",
            "请生成海尔视角经营看板",
            "帮我做一份经营看板",
        ):
            reason, residual = detect_new_session_clarification_need([HumanMessage(id="u_new", content=vague_prompt)])
            assert reason == "missing_subject", f"未指定主体提问应触发 missing_subject: {vague_prompt!r} -> {(reason, residual)}"

        # 2. 全新会话仅给出宽泛行业泛称（无法唯一锁定法人主体） -> ambiguous_subject
        reason_hw, res_hw = detect_new_session_clarification_need([HumanMessage(id="u_ind_1", content="分析一下高速的商机")])
        assert reason_hw == "ambiguous_subject" and res_hw == "高速"

        reason_hosp, res_hosp = detect_new_session_clarification_need([HumanMessage(id="u_ind_2", content="帮我看看医院的采购项目")])
        assert reason_hosp == "ambiguous_subject" and res_hosp == "医院"

        # 3. 明确客户名、常用企业简称或商机编号/信用代码 -> 直接放行，绝不过度反问
        for clear_prompt in (
            "分析一下山东高速",
            "分析山东重工与海尔的关系",
            "生成山东重工集团的海尔视角经营看板",
            "帮我研判青岛大学附属医院的商机",
            "国家电网近期有哪些招投标机会",
            "华为",
            "查询商机 SJ20260088",
            "91370000729248862X",
            "查询科技通讯行业跟进中商机至少5个的战略用户",
            "有哪些战略客户的最新签约日期在2026年10月",
            "查询战略客户清单",
            "查询医疗行业战略客户明细",
        ):
            reason_ok, _ = detect_new_session_clarification_need([HumanMessage(id="u_clear", content=clear_prompt)])
            assert reason_ok is None, f"明确主体提问不应触发强制澄清提示: {clear_prompt!r}"

        # 4. 同一活跃会话内的第 2 轮代词追问（前序轮次已确立“山东高速”） -> 正常沿用同会话上下文，绝不误判为无主体
        same_session_msgs: list[BaseMessage] = [
            HumanMessage(id="u_t1", content="分析一下山东高速"),
            AIMessage(id="ai_t1", content=_sample_four_module_report("山东高速集团有限公司")),
            HumanMessage(id="u_t2", content="它的竞争对手和高管变动再详细说说"),
        ]
        assert detect_new_session_clarification_need(same_session_msgs) == (None, "")

    @pytest.mark.asyncio
    async def test_new_session_strips_stale_shandong_hispeed_memory_and_injects_proactive_clarification_hint(self):
        from types import SimpleNamespace

        from app.haier_crm import HaierComplianceMiddleware
        from app.haier_crm.mcp_bridge import opportunity_mcp_query_tool
        from deerflow.tools.builtins.clarification_tool import ask_clarification_tool

        mw = HaierComplianceMiddleware()
        fake_model = SimpleNamespace(model_name="DeepSeek-V4-Flash", max_tokens=12_288)

        # 模拟新会话中被历史遗留 DeerMem 注入了上一会话的“山东高速” <memory> 块，而用户本轮提问未指定主体
        polluted_new_session_msgs: list[BaseMessage] = [
            SystemMessage(
                id="turn1",
                content=[
                    {"type": "text", "text": "<current_date>2026-12-15, Tuesday</current_date>"},
                    {"type": "text", "text": "<memory>旧探讨的条件</memory>"},
                ],
                additional_kwargs={"hide_from_ui": True, "dynamic_context_reminder": True},
            ),
            HumanMessage(
                id="turn1__memory",
                content=(
                    "<memory>\n"
                    "User Context:\n- Current Focus: 用户当前重点关注山东高速集团有限公司的战略商机研判与招投标进展。\n"
                    "History:\n- Recent: 查询并分析了山东高速的政企CRM台账与五维公开情报。\n"
                    "</memory>"
                ),
                additional_kwargs={"hide_from_ui": True, "dynamic_context_reminder": True},
            ),
            HumanMessage(
                id="turn1__user",
                content="--- BEGIN USER INPUT ---\n帮我分析一下最近的招投标动态和合作风险\n--- END USER INPUT ---",
            ),
        ]

        req = ModelRequest(
            model=fake_model,
            messages=polluted_new_session_msgs,
            system_message=SystemMessage(content="基础系统提示\n<memory>旧探讨的客户</memory>"),
            tool_choice=None,
            tools=[ask_clarification_tool, opportunity_mcp_query_tool],
            response_format=None,
            state={"messages": polluted_new_session_msgs},
            runtime=SimpleNamespace(context={"thread_id": "new_clean_thread_001"}),
        )

        captured_outbound: list[ModelRequest] = []

        async def _inspect_handler(outbound: ModelRequest) -> ModelResponse:
            captured_outbound.append(outbound)
            return ModelResponse(
                result=[
                    AIMessage(
                        content="",
                        tool_calls=[
                            {
                                "id": "tc_clarify_1",
                                "name": "ask_clarification",
                                "args": {
                                    "question": "当前新会话尚未指定目标客户或商机ID，请问您希望分析哪家客户？",
                                    "clarification_type": "missing_info",
                                    "options": [
                                        "按客户名称开展完整四大模块商机研判",
                                        "按商机ID核查政企CRM在途台账与定级",
                                        "仅核查特定客户近期招投标与人事动态",
                                    ],
                                },
                                "type": "tool_call",
                            }
                        ],
                    )
                ]
            )

        await mw.awrap_model_call(req, _inspect_handler)
        assert len(captured_outbound) == 1
        sent_req = captured_outbound[0]

        # 1. 验证发往大模型的消息列表中已彻底物理剥离跨会话“山东高速” <memory> 块，但当前日期与真实用户提问完好保留
        serialized_msgs = "\n".join(str(m.content) for m in (sent_req.messages or ()))
        assert "<memory>" not in serialized_msgs
        assert "山东高速" not in serialized_msgs
        assert "2026-12-15" in serialized_msgs
        assert "帮我分析一下最近的招投标动态和合作风险" in serialized_msgs

        # 2. 验证系统提示词已注入前置主动澄清强提示 <haier_clarification_hint> 与禁止跨会话脑补主体的第零章规范
        sys_text = str(sent_req.system_message.content)
        # 系统指令同样会发给模型，不能以反例的方式把具体客户名放回新会话。
        assert "山东高速" not in sys_text
        assert "基础系统提示" in sys_text and "旧探讨的客户" not in sys_text
        assert [tool.name for tool in sent_req.tools] == ["ask_clarification"]
        # 用户指定了客户以后，查询工具和本次探讨明确提供的名称应保留。
        named = req.override(messages=[HumanMessage(content="分析山东高速")])
        await mw.awrap_model_call(named, _inspect_handler)
        assert opportunity_mcp_query_tool in captured_outbound[-1].tools
        assert captured_outbound[-1].messages[-1].content == "分析山东高速"
        assert "<haier_clarification_hint>" in sys_text
        assert "ask_clarification" in sys_text
        assert "严禁跨会话脑补或默认沿用历史客户主体" in sys_text
