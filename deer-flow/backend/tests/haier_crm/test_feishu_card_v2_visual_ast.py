"""验证套件 7：飞书 Card Schema 2.0 可视化 AST 编译器、原生表格/标注面板、流式半截容错、超长原子分页与 230099 自动降级。"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from app.channels.message_bus import OutboundMessage

from .conftest import FakeLarkResponse, create_feishu_harness


def _walk_v2_nodes(node: Any) -> list[dict[str, Any]]:
    """递归遍历飞书 Card 2.0 JSON 树中的全部字典元素。"""
    found: list[dict[str, Any]] = []
    if isinstance(node, dict):
        found.append(node)
        for val in node.values():
            found.extend(_walk_v2_nodes(val))
    elif isinstance(node, list):
        for item in node:
            found.extend(_walk_v2_nodes(item))
    return found


def _strip_fenced_code_blocks(md: str) -> str:
    """剥离 ```...``` 代码围栏内容，用于检查普通正文是否仍残留裸露的 Markdown 源码符号。"""
    return re.sub(r"```[\s\S]*?```", "", md)


def _build_complex_six_table_report() -> str:
    """覆盖经营看板、六张 GFM 表格、口径说明、正文风险、复选框与日志围栏的排版。"""
    return (
        "# 山东重工集团 · 海尔视角经营看板\n\n"
        "**确权主体** 山东重工集团有限公司（91370000690641760Y）｜国有控股｜注册资本 300 亿元\n\n"
        "**投入建议** 重点投入\n\n"
        "**视角** 海尔集团政企｜**发布日期** 2026-12-14｜**数据覆盖** 近半年公开标讯、近 3 个月高管变动、本级商机\n\n"
        "> **核心提示** 本级台账登记了智慧楼宇、工业互联网商机。园区冷站改造范围待核实。\n\n"
        "> **快照说明** 本情报为【2026-12-13】公开数据快照。内部记录截至 2026-12-14，决策前建议重新核实。\n\n"
        "```text\n"
        "[22:15:01] [mcp] POST /crm-mcp-server/mcp -> HTTP 200 | 记录=2条 (48ms)\n"
        "[22:15:03] [cn_search] 保留境内=6条 | 原始管道符号保留测试: A | B > C --- ### raw_inside_fence\n"
        "```\n\n"
        "### 1. 战略客户基本面画像\n"
        "#### 1.1 核心工商与业务矩阵\n"
        "##### 1.1.1 重点装备板块指标\n"
        "| **业务板块** | **重点方向**<br>（2026规划） | **预算规模** |\n"
        "| :--- | :---: | ---: |\n"
        "| 重卡与动力总成 | 绿色智造升级<br>磁悬浮冷站改造 | 3680.00万元 |\n"
        "| 智慧物流园区 | 卡奥斯工业物联 \\| 能耗双控平台 | 1450.00万元 |\n\n"
        "> **口径说明：**\n"
        "> - 内部来源：政企CRM-MCP（快照日期：2026-12-14，商机台账登记金额口径）。\n"
        "> - 外部来源：中国政府采购网及新华网山东频道（可信度评级：高）。\n\n"
        "---\n\n"
        "### 2. 与海尔的关系\n"
        "#### 2.1 历史合作情况\n"
        "| 发布日期 | 主体及产业 | 阶段与状态 | 登记金额 |\n"
        "| --- | --- | --- | --- |\n"
        "| 2026-09-14 | 集团本级 智慧楼宇 | 方案论证 | 待核实 |\n"
        "| 2025-04-11 | 集团本级 工业互联网 | 商务谈判 | 待核实 |\n\n"
        "> **口径说明：** 政企CRM-MCP（2026-12-14），仅展示本级商机，回款待核实。\n\n"
        "#### 2.2 合作机会点\n"
        "| 协同产业组合 | 切入场景 | 预期标杆价值 |\n"
        "| --- | --- | --- |\n"
        "| 智慧楼宇+卡奥斯 | 动力车间冷站与能碳管理平台 | 省级绿色工厂样板 |\n\n"
        "> **口径说明：** 源自政企CRM-MCP在途商机聚合快照（2026-12-14），详细回款内部无该数据，建议线下核实。\n\n"
        "#### 2.3 切入建议\n"
        "约园区设备部门核实改造范围。\n\n"
        "### 3. 项目机会\n"
        "#### 3.1 在途商机与公开标讯\n"
        "冷站改造的招标窗口待核实。\n\n"
        "### 4. 综合风险评估与决策建议\n"
        "| 风险类别 | 风险等级 | 关键表现与应对举措 |\n"
        "| --- | --- | --- |\n"
        "| 竞品锁单风险 | 高风险 | 二期标段是否竞品已锁单仍待核实，需联合设计院复核能效标准 |\n"
        "| 预算资金风险 | 低风险 | 国企技改专项资金已批复 |\n\n"
        "| 决策链角色 | 关注焦点 | 对接状态 |\n"
        "| --- | --- | --- |\n"
        "| 集团数字化部 | 平台开放接口与国产化适配 | 已完成首轮技术交流 |\n\n"
        "> **口径说明：** 综合政企CRM-MCP内部跟进记录与山东省公共资源交易中心公开标讯（可信度：高）。\n\n"
        "#### 4.3 综合定级与行动计划\n"
        "| 推进阶段 | 关键行动项 | 责任团队 |\n"
        "| --- | --- | --- |\n"
        "| 第一周 | 高层拜访与磁悬浮实测对标 | 智慧楼宇鲁中战区 |\n"
        "| 第二周 | 提交卡奥斯车间物联总体方案 | 卡奥斯行业解决方案部 |\n\n"
        "- **商机定级**：**战略深耕**\n"
        "- [x] 已完成政企CRM-MCP内部跨产业商机底数核查\n"
        "- [ ] 待完成集团分管副总高层拜访与标杆工厂参访邀约\n\n"
        "> 补充提示：以上外部公开标讯仅供领导层研判参考，不替代正式线下尽调审批。\n\n"
        "> **口径说明：** 定级结论基于内部合作确定性与战略价值双维矩阵综合评定（含推断成分，可信度：中）。"
    )


class TestFeishuCardV2VisualAstCompiler:
    """全面验证 #92 飞书 Card Schema 2.0 可视化 AST 编译、流式容错、多卡分页与 230099 自动降级。"""

    def test_four_module_markdown_compiles_to_valid_card_v2_with_zero_raw_markdown_syntax(self):
        from app.channels.feishu_haier import (
            FEISHU_V2_MAX_TABLES_PER_CARD,
            build_haier_final_card_content,
        )

        raw_report = _build_complex_six_table_report()

        card_json = build_haier_final_card_content(
            raw_report,
            is_high_risk=True,
            include_actions=True,
            chat_id="oc_visual_v2_group",
            chat_type="group",
            execution_trace_summary="> ⏱️ 运行统计：共输出 38 条真实执行日志，总耗时 41.2s",
        )
        card = json.loads(card_json)

        # 1. 严格校验 Card Schema 2.0 顶层协议契约（严禁退回 Schema 1.0 顶层 elements 或 action 标签）
        assert card["schema"] == "2.0"
        assert card["config"]["wide_screen_mode"] is True
        assert card["config"]["update_multi"] is True
        assert "elements" not in card, "Card 2.0 严禁使用 Schema 1.0 的顶层 elements 字段"
        body_elements = card["body"]["elements"]
        assert isinstance(body_elements, list) and len(body_elements) >= 10

        # 看板只提升明确的主体和投入建议。正文定级和风险事实留在原章节。
        header = card["header"]
        assert header["template"] == "blue"
        assert header["title"]["content"] == "山东重工集团 · 海尔视角经营看板"
        assert header["subtitle"]["content"] == "确权主体：山东重工集团有限公司（91370000690641760Y）｜国有控股｜注册资本 300 亿元"
        assert [(tag["text"]["content"], tag["color"]) for tag in header["text_tag_list"]] == [("重点投入", "blue")]
        assert "数据覆盖" in body_elements[0]["content"]
        assert "核心提示" in body_elements[1]["elements"][0]["content"]
        assert (body_elements[1]["background_style"], body_elements[1]["border_color"]) == ("blue-50", "orange")
        assert "快照说明" in body_elements[2]["content"]
        assert card_json.count("海尔视角经营看板") == 1 and card_json.count("重点投入") == 1
        assert "竞品已锁单" in card_json and "战略深耕" in card_json
        assert "🚨" not in card_json and "高危风险预警" not in card_json

        all_nodes = _walk_v2_nodes(body_elements)
        all_tags = {n.get("tag") for n in all_nodes if isinstance(n.get("tag"), str)}

        # 3. 严禁出现飞书 Card 2.0 不支持或 Schema 1.0 遗留组件标签
        assert "action" not in all_tags, "Card 2.0 严禁出现 Schema 1.0 的 tag='action'"
        assert "callout" not in all_tags, "飞书 Card 2.0 服务端拒绝 tag='callout' (200621)，必须使用 interactive_container"
        assert {"table", "interactive_container", "hr", "markdown"}.issubset(all_tags)

        # 4. 校验原生 table 数量严格受控在单卡上限（4 个）以内，且第 5、6 张表自动降级为无裸管道符的结构化键值面板
        native_tables = [el for el in body_elements if el.get("tag") == "table"]
        assert len(native_tables) == FEISHU_V2_MAX_TABLES_PER_CARD == 4
        first_table = native_tables[0]
        col_displays = [c["display_name"] for c in first_table["columns"]]
        assert col_displays == ["业务板块", "重点方向 （2026规划）", "预算规模"]
        assert first_table["columns"][1]["horizontal_align"] == "center"
        assert first_table["columns"][2]["horizontal_align"] == "right"
        assert "\n" in first_table["rows"][0]["col_1"], "单元格内的 <br> 必须转换为真实换行"
        assert "<br>" not in json.dumps(first_table, ensure_ascii=False)
        assert "｜" in first_table["rows"][1]["col_1"], "转义竖线 \\| 必须安全保留为全角竖线而不破坏分列"

        # 核查口径说明和引用块的颜色及底部操作栏，风险词不触发红色面板。
        containers = [el for el in body_elements if el.get("tag") == "interactive_container"]
        bg_styles = {c.get("background_style") for c in containers}
        assert {"grey", "blue-50"}.issubset(bg_styles) and "red-50" not in bg_styles

        callback_buttons = [n for n in all_nodes if n.get("tag") == "button"]
        assert len(callback_buttons) == 1, f"终版报告卡底部应仅包含『开启新的探讨』按钮: {callback_buttons}"
        assert (callback_buttons[0].get("text") or {}).get("content") == "开启新的探讨"
        assert (callback_buttons[0].get("value") or {}).get("action") == "new_opportunity_session"

        # 6. 核查所有 markdown 元素（排除 ```text 代码围栏内部）：零裸 ###/####、零裸 |---|、零前导 >、零裸 ---、复选框已可视化
        md_Nodes = [n["content"] for n in all_nodes if n.get("tag") == "markdown" and isinstance(n.get("content"), str)]
        combined_md_with_fences = "\n\n".join(md_Nodes)
        assert "raw_inside_fence" in combined_md_with_fences, "代码围栏内部原始日志字符必须 100% 原样保留"
        assert "☑️" in combined_md_with_fences and "☐" in combined_md_with_fences

        non_fenced_md = _strip_fenced_code_blocks(combined_md_with_fences)
        # 在实际卡片中，内部依据须跟随历史合作表，独立于后面的机会判断和切入动作。
        history = non_fenced_md.index("2.1 历史合作情况")
        basis = non_fenced_md.index("仅展示本级商机")
        assert history < basis < non_fenced_md.index("2.2 合作机会点") < non_fenced_md.index("2.3 切入建议")
        assert not re.search(r"(?m)^[ \t]*#{3,6}[ \t]+", non_fenced_md), f"残留裸露的 ###/#### 标题源码:\n{non_fenced_md}"
        assert not re.search(r"(?m)^[ \t]*>", non_fenced_md), f"残留裸露的 > 引用源码:\n{non_fenced_md}"
        assert not re.search(r"(?m)^[ \t]*-{3,}[ \t]*$", non_fenced_md), f"残留裸露的 --- 分隔线源码:\n{non_fenced_md}"
        assert "| ---" not in non_fenced_md and "| :---" not in non_fenced_md, f"残留裸露的 GFM 管道表分隔符:\n{non_fenced_md}"
        assert "- [ ]" not in non_fenced_md and "- [x]" not in non_fenced_md
        # 第 5、6 张超额表格的内容（如「第一周」「鲁中战区」）必须通过结构化面板无损保留
        assert "鲁中战区" in non_fenced_md and "**推进阶段**：第一周" in non_fenced_md

    @pytest.mark.parametrize("conclusion", ["风险结论 待核实", "无法确认风险可控", "**风险结论** 风险可控", "高危信号 预算取消"])
    def test_body_never_sets_header_tags(self, conclusion):
        """正文的正负风险描述、备选定级与引用均不应变成卡头判断。"""
        from app.channels.feishu_haier import build_haier_final_card_content, extract_card_v2_text

        report = f"### 4. 综合风险评估与决策建议\n{conclusion}\n\n> 尚不能确认是否需要战略深耕。"
        card = json.loads(build_haier_final_card_content(report, include_actions=False, chat_id="oc_risk"))
        assert card["header"]["template"] == "blue"
        assert not card["header"].get("text_tag_list")
        assert conclusion in extract_card_v2_text(card)

    @pytest.mark.parametrize(
        "prefix",
        [
            "> 🔄 **正在实时生成研判报告**\n\n---\n\n",
            "🖥️ **Agent 实时运行日志**\n```text\n# 日志 · 海尔视角经营看板\n```\n\n---\n\n",
            "> 原问题涉及预算取消，是否重点投入？\n\n",
        ],
    )
    def test_dashboard_stream_and_plain_markdown_fallback(self, prefix):
        """进度卡和纯文本降级都保留主体、覆盖期及客观提示，第四章的风险事实仍可读。"""
        from app.channels.feishu_haier import build_haier_streaming_card_v2, downgrade_card_v2_to_safe_markdown_card, extract_card_v2_text

        report = (
            prefix + "# 测试集团 · 海尔视角经营看板\n\n**确权主体：** 测试集团本级\n\n**投入建议** 待核实\n\n"
            "**数据覆盖** 内部记录未查全\n\n> **核心提示** 签约日期待核实。\n> **快照说明** 公开资料截至本月。\n\n"
            "### 4. 综合风险评估与决策建议\n> 预算取消，影响范围待核实。"
        )
        stream = build_haier_streaming_card_v2(report)
        elements = json.loads(stream)["body"]["elements"]
        summary = next(i for i, elem in enumerate(elements) if "核心提示" in str(elem))
        assert elements[summary]["tag"] == "interactive_container"
        assert "快照说明" in elements[summary + 1]["content"]
        for raw in (stream, downgrade_card_v2_to_safe_markdown_card(report, is_streaming=True), downgrade_card_v2_to_safe_markdown_card(stream)):
            header = json.loads(raw)["header"]
            assert header["template"] == "blue"
            assert header["title"]["content"] == "测试集团 · 海尔视角经营看板"
            assert "高危" not in raw and "red-50" not in raw and "🚨" not in raw
            body = extract_card_v2_text(raw)
            assert "确权主体：测试集团本级" in body and "投入建议 待核实" in body
            assert body.index("数据覆盖") < body.index("核心提示") < body.index("快照说明") < body.index("4. 综合风险") < body.rindex("预算取消")

    def test_streaming_card_v2_handles_unclosed_code_fence_half_typed_table_and_size_cap(self):
        from app.channels.feishu_haier import (
            FEISHU_V2_CARD_SAFE_MAX_BYTES,
            _double_escaped_json_bytes,
            build_haier_streaming_card_v2,
            extract_card_v2_text,
        )

        # 1. 流式未闭合 ```text 代码围栏自动补齐闭合，保持合法 Card 2.0
        unclosed_fence_stream = (
            "🖥️ **Agent 实时运行日志**（已输出 3 条日志）\n"
            "```text\n"
            "[22:18:01] [agent] 已接收请求，正在启动会话...\n"
            "[22:18:02] [mcp] 调用 query_opportunity -> HTTP 200 (39ms)"
        )
        fence_card = json.loads(build_haier_streaming_card_v2(unclosed_fence_stream))
        assert fence_card["schema"] == "2.0"
        assert fence_card["config"]["update_multi"] is True
        fence_md = fence_card["body"]["elements"][0]["content"]
        assert fence_md.count("```") == 2, f"未闭合的流式代码围栏必须自动闭合: {fence_md}"

        # 2. 流式半截 GFM 表头（刚好停在 `| --- ▉`）平滑渲染预览，绝不闪烁裸 `| ---`
        half_table_stream = "### 2. 与海尔的关系\n#### 2.1 历史合作情况\n| **发布日期** | **产业名称** | **登记金额** |\n| :--- | :--- ▉"
        half_card_raw = build_haier_streaming_card_v2(half_table_stream)
        half_card = json.loads(half_card_raw)
        assert half_card["schema"] == "2.0"
        half_text = extract_card_v2_text(half_card)
        assert "正在生成数据表" in half_text
        assert "| :---" not in half_text
        assert "### 2." not in half_text

        # 3. 超长流式草稿（> 35KB）自动裁剪至安全字节预算以内
        huge_stream = "\n\n".join(
            f"### 章节 {idx}\n" + ("战略客户重点项目与招投标核验详情分析段落。" * 35)
            for idx in range(1, 25)
        ) + " ▉"
        huge_card_raw = build_haier_streaming_card_v2(huge_stream)
        assert _double_escaped_json_bytes(huge_card_raw) <= FEISHU_V2_CARD_SAFE_MAX_BYTES
        assert json.loads(huge_card_raw)["schema"] == "2.0"

    @pytest.mark.asyncio
    async def test_oversized_multi_card_split_binds_table_with_koujing_and_enforces_limits(self, tmp_path, monkeypatch):
        from app.channels.feishu_haier import (
            FEISHU_V2_CARD_SAFE_MAX_BYTES,
            _double_escaped_json_bytes,
            extract_card_v2_text,
            split_haier_final_cards_v2,
        )

        sections = ["# 分页客户 · 海尔视角经营看板", "**确权主体** 分页客户本级", "**投入建议** 重点跟进", "> **核心提示** 对接角色待核实。"]
        for idx in range(1, 8):
            detail_filler = "；".join(
                f"重点子项目{idx}-{sub}涉及智慧楼宇磁悬浮节能改造、卡奥斯工业互联网产线物联及园区能碳双控平台建设"
                for sub in range(1, 16)
            )
            sections.append(
                f"### {idx}. 专项研判模块第{idx}部分\n"
                f"{detail_filler}。\n\n"
                f"| 模块{idx}指标 | 台账登记值 | 核验结论 |\n"
                f"| --- | --- | --- |\n"
                f"| 在途项目群-{idx} | {idx * 1200}.00万元 | 方案深度对接中 |\n"
                f"| 协同产线-{idx} | 海尔智慧楼宇+卡奥斯 | 具备标杆复制价值 |\n\n"
                f"> **口径说明：** 模块{idx}内部台账源自政企CRM-MCP（2026-12-14），外部标讯源自中国政府采购网（可信度：高）。"
            )
        sections.append("预算取消的影响范围待核实。")
        oversized_report = "\n\n".join(sections)

        cards_raw = split_haier_final_cards_v2(
            oversized_report,
            is_high_risk=False,
            chat_id="oc_split_v2_group",
            chat_type="group",
            execution_trace_summary="> ⏱️ 运行统计：共输出 52 条真实执行日志，总耗时 44.8s",
        )
        assert len(cards_raw) >= 2, "超 25KB 且含 7 张表的长报告必须自动拆分为多张连续卡片"

        for part_no, raw in enumerate(cards_raw, 1):
            assert _double_escaped_json_bytes(raw) <= FEISHU_V2_CARD_SAFE_MAX_BYTES, f"第 {part_no} 张分片卡超出 24KB 安全上限"
            parsed = json.loads(raw)
            assert parsed["schema"] == "2.0"
            assert parsed["config"]["update_multi"] is True
            tag_labels = [t["text"]["content"] for t in parsed["header"].get("text_tag_list", [])]
            assert parsed["header"]["template"] == "blue"
            assert parsed["header"]["title"]["content"] == "分页客户 · 海尔视角经营看板"
            assert tag_labels == ["重点跟进", f"第 {part_no}/{len(cards_raw)} 页"]
            assert ("核心提示" in raw) == (part_no == 1)

            elems = parsed["body"]["elements"]
            table_cnt = sum(1 for el in elems if el.get("tag") == "table")
            assert table_cnt <= 4, f"第 {part_no} 张分片卡原生 table 数 ({table_cnt}) 超过安全上限 4"
            assert elems[-1].get("tag") != "hr"

            # 校验每张原生 table 紧邻的「口径说明」标注面板均保留在同一张卡片内，且页尾绝无孤立章节标题
            for e_idx, el in enumerate(elems):
                if el.get("tag") == "table":
                    assert e_idx + 1 < len(elems) and elems[e_idx + 1].get("tag") == "interactive_container", (
                        f"第 {part_no} 张卡中表格与其紧随的口径说明面板被错误拆分"
                    )

            buttons_in_card = [n for n in _walk_v2_nodes(elems) if n.get("tag") == "button"]
            if part_no < len(cards_raw):
                assert buttons_in_card == [], f"前序分片报告卡底部不应挂载按钮: {buttons_in_card}"
            else:
                assert len(buttons_in_card) == 1, f"最后一张分片报告卡底部必须附带『开启新的探讨』按钮: {buttons_in_card}"
                assert (buttons_in_card[0].get("text") or {}).get("content") == "开启新的探讨"
                assert (buttons_in_card[0].get("value") or {}).get("action") == "new_opportunity_session"

        combined_all_text = "\n".join(extract_card_v2_text(c) for c in cards_raw)
        for idx in range(1, 8):
            assert f"模块{idx}内部台账源自政企CRM-MCP" in combined_all_text

        # 验证通过 FeishuChannel.send 实际发送超长报告时同样按 Card 2.0 多卡投递
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            await harness.channel.send(
                OutboundMessage(
                    channel_name="feishu",
                    chat_id="oc_split_v2_group",
                    thread_id="df_split_v2_thread",
                    text=oversized_report,
                    is_final=True,
                    thread_ts="om_split_root_01",
                )
            )
            sent_payloads = [m["content_raw"] for m in (harness.client.replied_messages + harness.client.created_messages)]
        assert len(sent_payloads) == len(cards_raw)
        assert all(json.loads(p)["schema"] == "2.0" for p in sent_payloads)

    @pytest.mark.asyncio
    async def test_feishu_230099_compile_error_triggers_automatic_safe_card_v2_downgrade_retry(self, tmp_path, monkeypatch):
        """证明当飞书服务端对复杂元素返回 code=230099 时，_reply_card / _update_card / _create_card 均自动降级为纯安全 Markdown Card 2.0 重试成功。"""
        complex_md = _build_complex_six_table_report()

        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            orig_reply = harness.client.im.v1.message.reply
            orig_patch = harness.client.im.v1.message.patch
            orig_create = harness.client.im.v1.message.create

            counts = {"reply": 0, "patch": 0, "create": 0}

            def _flaky_230099_reply(req: Any, option: Any = None) -> FakeLarkResponse:
                counts["reply"] += 1
                if counts["reply"] == 1:
                    return FakeLarkResponse(code=230099, msg="ErrCode: 200621 card v2 element rejected")
                return orig_reply(req, option)

            def _flaky_230099_patch(req: Any, option: Any = None) -> FakeLarkResponse:
                counts["patch"] += 1
                if counts["patch"] == 1:
                    return FakeLarkResponse(code=230099, msg="ErrCode: 200621 card v2 patch rejected")
                return orig_patch(req, option)

            def _flaky_230099_create(req: Any, option: Any = None) -> FakeLarkResponse:
                counts["create"] += 1
                if counts["create"] == 1:
                    return FakeLarkResponse(code=230099, msg="ErrCode: 200621 card v2 create rejected")
                return orig_create(req, option)

            harness.client.im.v1.message.reply = _flaky_230099_reply
            harness.client.im.v1.message.patch = _flaky_230099_patch
            harness.client.im.v1.message.create = _flaky_230099_create

            # 1. _reply_card 230099 自动降级重试（首张分片卡触发 230099 后自动降级重试成功，随后第 2 张分片卡正常发送 -> 共 3 次 reply）
            await harness.channel.send(
                OutboundMessage(
                    channel_name="feishu",
                    chat_id="oc_230099_group",
                    thread_id="df_230099_thread",
                    text=complex_md,
                    is_final=True,
                    thread_ts="om_230099_root",
                )
            )
            assert counts["reply"] == 3
            downgraded_reply = json.loads(harness.client.replied_messages[0]["content_raw"])
            assert downgraded_reply["schema"] == "2.0"
            reply_tags = {n.get("tag") for n in _walk_v2_nodes(downgraded_reply["body"]["elements"]) if n.get("tag")}
            assert "table" not in reply_tags and "interactive_container" not in reply_tags
            reply_md = "\n".join(
                n["content"] for n in _walk_v2_nodes(downgraded_reply["body"]["elements"])
                if n.get("tag") == "markdown" and isinstance(n.get("content"), str)
            )
            assert "| ---" not in _strip_fenced_code_blocks(reply_md)
            assert "重卡与动力总成" in reply_md
            assert downgraded_reply["header"]["title"]["content"] == "山东重工集团 · 海尔视角经营看板"
            assert "确权主体" in reply_md and "投入建议 重点投入" in reply_md
            assert reply_md.index("数据覆盖") < reply_md.index("核心提示") < reply_md.index("快照说明")

            # 2. _update_card 230099 自动降级重试
            await harness.channel._update_card("om_existing_card_01", complex_md, raw_card_content=False)
            assert counts["patch"] == 2
            downgraded_patch = json.loads(harness.client.patched_messages[-1]["content_raw"])
            assert downgraded_patch["schema"] == "2.0"

            # 3. _create_card 230099 自动降级重试
            await harness.channel._create_card("oc_230099_group", complex_md, raw_card_content=False)
            assert counts["create"] == 2
            downgraded_create = json.loads(harness.client.created_messages[-1]["content_raw"])
            assert downgraded_create["schema"] == "2.0"
