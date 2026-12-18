"""海尔政企 CRM《战略用户商机智能分析》数据源隔离、技能预注入、工具预算收敛锁与报告口径强制合规中间件。

在智能体全生命周期强制执行以下四大核心保障：
1. **本地上传文件物理屏蔽（``SKILL.md`` 第 2.3 节规则 5 与步骤 0）**：
   - 剥离 ``HumanMessage.additional_kwargs["files"]``、清空状态中的 ``uploaded_files``，
     并移除 ``UploadsMiddleware`` 注入的任何 ``<current_uploads>...</current_uploads>`` 标签块。
   - 隐藏并拦截 ``list_uploaded_files`` 与 ``view_image`` / ``view_image_tool`` 工具。
   - 拦截一切针对 ``/mnt/user-data/uploads``（含 ``..`` 路径穿越）的文件读取或检索工具调用。
2. **技能规范与五维检索词库零读盘预注入**：
   - 将 ``strategic-opportunity-analysis/SKILL.md`` 的查询分工、四大标准模块、打分定级逻辑、口径说明规范及
     ``references/search-keywords.md`` 五维检索词模板与高/中/低可信度规则直接预注入系统提示词，
     免除运行期重复调用 ``read_file`` 读取技能文件，指导模型并行发起五维检索并果断收敛。
3. **单轮工具预算软提醒与硬收敛锁（``tools=[]``）**：
   - 仅统计当前用户提问轮次（最新可见 ``HumanMessage`` 之后）的工具轮次 ``turn_tool_rounds`` 与调用次数 ``turn_tool_calls``，
     多轮追问自动清零重置。
   - 达到软阈值（默认 ``>=5`` 轮或 ``>=10`` 次调用）时注入收敛提示；达到硬阈值（默认 ``>=8`` 轮或 ``>=15`` 次调用，
     可通过 ``HAIER_MAX_TOOL_ROUNDS_PER_TURN`` / ``HAIER_MAX_TOOL_CALLS_PER_TURN`` 配置）时自动覆盖 ``tools=[]`` 并锁定工具集，
     从数学上保证智能体绝不触发 ``GraphRecursionError``，100% 进入最终四模块研判报告生成。
4. **工具执行后空终端响应单次自愈重试**：
   - 若工具执行后模型偶发返回空正文且无 ``tool_calls``，在模型边界自动以 ``tools=[]`` 触发一次强制报告合成重试，
     彻底避免落入上游英文兜底提示。
"""

from __future__ import annotations

import html
import os
import posixpath
import re
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass
from typing import Any, NotRequired, override

from langchain.agents import AgentState
from langchain.agents.middleware import AgentMiddleware
from langchain.agents.middleware.types import ModelCallResult, ModelRequest, ModelResponse
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, RemoveMessage, SystemMessage, ToolMessage
from langgraph.graph.message import REMOVE_ALL_MESSAGES
from langgraph.prebuilt.tool_node import ToolCallRequest
from langgraph.runtime import Runtime
from langgraph.types import Command

from app.haier_crm.context_guard import (
    CompactionOutcome,
    build_emergency_overflow_retry_request,
    compact_thread_state_messages,
    is_haier_context_overflow_error,
    is_haier_genuine_user_turn_message,
    precheck_and_compact_model_request,
)
from app.haier_crm.live_log import (
    bind_haier_thread_id,
    emit_live_log,
    format_compact_tool_args,
    resolve_active_haier_thread_id,
    sanitize_live_log_message,
)
from deerflow.runtime.context_keys import CURRENT_RUN_PRE_EXISTING_MESSAGE_IDS_KEY

MAX_EMERGENCY_OVERFLOW_RETRIES = 3

BLOCKED_UPLOAD_TOOLS: frozenset[str] = frozenset(
    {
        "list_uploaded_files",
        "view_image",
        "view_image_tool",
    }
)

# 飞书政企商机研判场景无需向模型暴露的 Web 控制台专属大体积内置工具 Schema（每次调用节省约 1800+ 输入 Token）
PRUNED_CONSOLE_ONLY_TOOLS: frozenset[str] = frozenset(
    {
        "review_skill_package",
        "present_shared_artifact",
    }
)

_HIDDEN_REQUEST_TOOLS: frozenset[str] = BLOCKED_UPLOAD_TOOLS | PRUNED_CONSOLE_ONLY_TOOLS

DEFAULT_SOFT_TOOL_ROUNDS_PER_TURN = 5
DEFAULT_SOFT_TOOL_CALLS_PER_TURN = 10
DEFAULT_MAX_TOOL_ROUNDS_PER_TURN = 8
DEFAULT_MAX_TOOL_CALLS_PER_TURN = 15
DEFAULT_MAX_TOOL_ROUNDS_PER_RUN = 25
DEFAULT_MAX_TOOL_CALLS_PER_RUN = 45
DEFAULT_MID_RUN_STATE_COMPACT_TRIGGER_TOKENS = 26_000
DEFAULT_MID_RUN_STATE_COMPACT_TARGET_TOKENS = 14_000
_MAX_TRACKED_RUN_SCOPES = 256

_CURRENT_UPLOADS_BLOCK_RE = re.compile(
    r"<current_uploads>[\s\S]*?</current_uploads>\s*",
    re.IGNORECASE,
)

_MEMORY_BLOCK_RE = re.compile(
    r"<memory>[\s\S]*?</memory>\s*",
    re.IGNORECASE,
)

_USER_INPUT_FRAME_RE = re.compile(
    r"---\s*BEGIN USER INPUT\s*---\s*([\s\S]*?)\s*---\s*END USER INPUT\s*---",
    re.IGNORECASE,
)
_INPUT_ENCODING_NOTE_RE = re.compile(
    r"^\s*\[Input encoding:[^\]]*\]\s*",
    re.IGNORECASE,
)
_EXPLICIT_OPPORTUNITY_OR_CREDIT_ID_RE = re.compile(
    r"(?<![A-Za-z0-9])(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{5,}(?![A-Za-z0-9])"
)
# 名单和汇总允许覆盖多家企业。仅对明确的群体查询放行，单一客户研判仍执行主体澄清。
_CRM_LIST_QUERY_RE = re.compile(
    r"战略(?:客户|用户)(?:的)?(?:清单|名单|列表|明细|汇总|统计|有哪些|有多少)"
    r"|(?:列出|统计|汇总|哪些|多少)(?:[^，。！？\n]{0,24})战略(?:客户|用户)"
)

# 全新会话首轮用于剥离泛化动作词、连接词、无指代代词与通用业务维度词的检测正则（保留一切具体企业/机构专名）
_GENERIC_SUBJECTLESS_PHRASE_RE = re.compile(
    r"(?:"
    r"你好|您好|嗨|哈喽|在吗|在不在|请问|麻烦|劳烦|请帮我|帮我|帮忙|请|我想|想要|我要|需要|能否|可以|能不能|"
    r"刚才|刚刚|上次|上一轮|上一家|上一个|之前|前面|提到过|提到|问过|"
    r"这家公司|这个公司|该公司|那家公司|这家企业|这个企业|该企业|那家企业|这家集团|这个集团|该集团|"
    r"这家客户|这个客户|该客户|那个客户|那家客户|这家单位|这个单位|该单位|这家医院|这个医院|这所学校|这所大学|"
    r"这个商机|这条商机|该商机|这个项目|该项目|它的|他的|她的|其|它|这个|那个|某家|某个|"
    r"深入|全面|详细|重点|快速|简单|重新|继续|进一步|系统地|系统|综合|整体|完整|"
    r"分析一下|研判一下|查询一下|查一下|看一下|梳理一下|评估一下|调研一下|了解一下|介绍一下|汇总一下|"
    r"分析|研判|查询|查查|检索|搜索|看看|看下|梳理|评估|盘点|调研|了解|介绍|生成|输出|撰写|出具|提供|获取|拉取|"
    r"做一份|做一个|做个|出一份|出个|写一份|给一份|来一份|发起|"
    r"海尔视角经营看板|经营看板|海尔政企|海尔|政企|CRM|crm|MCP|mcp|战略用户|战略客户|战略|大客户|客户|用户|目标主体|主体|"
    r"商机智能分析|商机研判|商机分析|商机台账|在途商机|历史商机|商机|项目机会|合作机会点?|机会|项目|"
    r"基本面画像|基本面|客户画像|画像|联动分析|历史合作|合作方向|合作基础|合作|关系|切入建议|"
    r"综合风险评估|风险评估|风险点|高危信号|风险|综合定级|商机定级|定级|打分|决策建议|资源建议|建议|行动节点|"
    r"政策动态|政策|业务动态|业务|战略规划|规划|财报|预算|资金|"
    r"人事信息|人事变动|人事|核心管理层|管理层|高管|主要领导|领导|关键决策人|决策人|决策链|"
    r"招投标标讯|招投标|招标公告|招标动态|中标公示|招标|投标|标讯|中标|采购公告|采购项目|采购|"
    r"竞争信息|竞争态势|竞争对手|竞争|竞品动作|竞品|锁单|"
    r"目前|当前|现在|最近|近期|今年|本年度|年度|最新|过往|历史|"
    r"四大模块|四模块|研判报告|分析报告|报告|台账|底数|数据|信息|情况|动态|进展|状态|明细|清单|"
    r"以及|或者|还有|并且|同时|关于|针对|对于|围绕|有关|"
    r"怎么样|如何|怎么|是什么|有哪些|有什么|有没有|多少|哪个|哪些方面|一下|和|与|及|跟|或|并|等|吗|呢|吧|呀|啊|的|了"
    r")",
    re.IGNORECASE,
)

_AMBIGUOUS_BARE_INDUSTRY_TERMS: frozenset[str] = frozenset(
    {
        "高速",
        "高速公路",
        "交通",
        "医院",
        "三甲医院",
        "医疗",
        "卫健委",
        "学校",
        "高校",
        "大学",
        "教育局",
        "教育",
        "银行",
        "金融",
        "能源",
        "电力",
        "电网",
        "煤炭",
        "化工",
        "钢铁",
        "重工",
        "制造",
        "制造业",
        "工业",
        "园区",
        "智慧楼宇",
        "楼宇",
        "政府",
        "政务",
        "国企",
        "央企",
        "城投",
        "水务",
        "环保",
        "轨交",
        "地铁",
        "机场",
        "港口",
        "物流",
        "文旅",
        "酒店",
        "地产",
    }
)

# 匹配 SkillActivationMiddleware 斜杠激活注入的 <skill name="strategic-opportunity-analysis">...<skill_content>...</skill_content></skill>
# 或直接携带 name 属性的 <skill_content name="strategic-opportunity-analysis">...</skill_content>（避免与预注入系统规范重复占用约 8000+ Token）
_STRATEGIC_SKILL_WRAPPER_RE = re.compile(
    r'(<skill\b[^>]*\bname=["\']strategic-opportunity-analysis["\'][^>]*>[\s\S]*?<skill_content\b[^>]*>)([\s\S]*?)(</skill_content>\s*</skill>)',
    re.IGNORECASE,
)
_STRATEGIC_SKILL_DIRECT_RE = re.compile(
    r'(<skill_content\b[^>]*\bname=["\']strategic-opportunity-analysis["\'][^>]*>)([\s\S]*?)(</skill_content>)',
    re.IGNORECASE,
)
_COMPACT_STRATEGIC_SKILL_NOTICE = "\n《战略用户商机智能分析》的查询分工、研判框架与检索词库已内嵌于系统提示词 <haier_crm_compliance_rules> 中。按用户问题选择客户档案或商机明细，无需重复读取技能文件。\n"

_UPLOADS_VIRTUAL_ROOT = "/mnt/user-data/uploads"
_HAIER_COMPLIANCE_MARKER_KEY = "haier_crm_compliance_injected"
_HAIER_CLARIFICATION_HINT_MARKER_KEY = "haier_crm_clarification_hint_injected"
_HAIER_CONVERGENCE_NUDGE_MARKER_KEY = "haier_crm_convergence_nudge_injected"
_HAIER_CONVERGENCE_LOCK_MARKER_KEY = "haier_crm_convergence_lock_injected"
_HAIER_EMPTY_RECOVERY_MARKER_KEY = "haier_crm_empty_recovery_injected"

HAIER_COMPLIANCE_SYSTEM_REMINDER = """
<haier_crm_compliance_rules>
【海尔政企 CRM《战略用户商机智能分析》查询与研判规范】

零、前置意图与目标主体明确性核验（信息缺失或意图模糊时强制调用 `ask_clarification` 主动澄清）
- **严禁跨会话脑补或默认沿用历史客户主体（最高优先级红线）**：
  只从**当前会话（当前 `thread`）**的用户输入提取客户名称、信用代码、商机 ID 或查询条件。
  禁止从其他会话、系统示例或主观猜测中选择客户。新会话中“它”“刚才那家”等指代没有明确对象时，先请用户提供客户名称或信用代码。
- 按条件列名单或统计时，允许同时命中多家企业，不要求指定单一客户。以下主体澄清仅适用于需要锁定一家客户的请求。
- **必须立即调用 `ask_clarification` 主动发起澄清的三大场景（调用时同轮不得调用其他查询工具）**：
  1. **缺少明确目标主体（`clarification_type="missing_info"`）**：
     用户只提出泛化诉求（如“帮我分析一下商机”“它的合作风险和定级怎么样”）且当前会话没有明确主体时，请用户提供客户全称、简称或信用代码。
     在 `options` 中提供查询客户档案、查询商机明细、综合研判等选项，飞书卡片同时支持自定义输入。
  2. **主体指代模糊、仅含宽泛行业泛称或命中多个独立法人主体（`clarification_type="ambiguous_requirement"`）**：
     - 用户仅输入无法锁定单一主体的行业/地域泛称（如“分析一下高速的商机”“查一下医院项目”“看看能源集团”）；
     - 或首轮调用 `opportunity_mcp_query` 后，内部台账命中了 **2 个及以上不同「统一社会信用代码」的独立集团/企业主体**，且根据用户输入无法唯一判定目标对象：
     -> 必须暂停外部五维检索，立即调用 `ask_clarification`。仅当本次查询实际命中多个客户时，才在 `options` 中列出 2～6 个具体候选客户全称及产业/商机数提示。只有行业泛称时，提供细分方向或输入名称等选项，
     同时支持用户在卡片自定义输入框中填写其他精确名称或信用代码。
  3. **分析诉求或范围存在多重歧义（`clarification_type="approach_choice"` 或 `"ambiguous_requirement"`）**：
     当用户的表述存在多种截然不同的业务理解且缺少关键约束时，调用 `ask_clarification` 提供 2～4 个明确选项供用户点选或自定义输入澄清。
- **明确提问直通原则（禁止过度反问打扰）**：
  - 用户明确提出查询条件或具体问题时直接按需查询。仅给出明确客户名、简称或信用代码且没有限定问题时，默认执行综合研判。
  - 同一活跃会话内的多轮连续追问（前序轮次已在当前会话中研判过明确客户），用户使用“它的人事变动呢”“竞争情况再展开讲讲”等代词追问时，正常沿用**当前会话**已确立的客户主体。

一、按问题选择数据（无需再调用 `read_file` 读取技能文件）
- **第 1 步：调用 `opportunity_mcp_query`，显式传 tool_name 和 arguments**
  - 客户档案与汇总指标用 `query_strategic_customer_details`。按 CUS_NAME、CUS_NAME_SHORT、CUS_UNIFORM_CREDIT 匹配公司，核对完整信用代码。
    CUS_TYPE 区分母公司、子公司，CUS_INDUSTRY_NAME 是行业，CUS_OWNER_NAME 是客户负责人。IS_SIGNED、IS_CONTACT 分别表示签约、合作，按实际取值解读。
    最新签约日期 LATEST_SIGNING_DATE 用 LATEST_SIGNING_DATEStart 和 LATEST_SIGNING_DATEEnd 筛选。商机总数取 OPP_COUNT，跟进中数量取 FOLLOW_OPP_CODE。
    数量范围用数值 Min/Max，精确值设相同上下界。查科技通讯行业跟进中商机至少 5 个的客户时，传 arguments={"CUS_INDUSTRY_NAME":"科技通讯","FOLLOW_OPP_CODEMin":5,"page":1,"pageSize":20}。
  - 商机明细与统计用 `query_opportunity_details`。按 USER_NAME（用户名）或 GROUP_NAME（集团母公司）、STAGE_NAME、STATUS_NAME、ST_PT_NAME、PT_NAME 筛选。
    发布日期用 publishDateStart/publishDateEnd，按实际明细汇总 OPPORTUNITY_AMOUNT。问某期间、阶段的商机数用该条件的 totalRows。
  - **综合研判、与海尔的关系、历史合作情况均须先查内部，再查公开。** 本轮先调用 `query_strategic_customer_details` 核实主体，收到结果且主体明确后再调用 `query_opportunity_details`。
    单一法人用 USER_NAME 查公司全称，集团范围用 GROUP_NAME 查母公司全称。核对模糊命中，分列不叠加。查历史时，除非用户指定，不加日期、阶段或状态限制。
    先整理 2.1 的内部结论及缺口，不与外部检索并发，不引用其他发言人的历史结果。跨维度查询也按此顺序。禁止把档案计数和明细相加或把客户负责人当商机负责人。
    商机明细未声明信用代码或商机 ID 筛选。只有 ID 时用 `opportunity_mcp_list_tools` 核实支持情况，若不支持请用户提供客户名或信用代码，禁止丢弃筛选条件查询。
  - 条件按 AND 组合。日期和数值区间含两端，其他条件为文本模糊匹配。totalRows 为匹配行数，items 只含本页。hasMore 为真时按需翻页，pageSummary 只统计本页。
    需全部明细但有 omittedRows 时缩小 pageSize 重新分页，避免重复累计。未取全时标注范围，空结果和未知值分别说明。401/403 立即按提示告知，BAD_REQUEST 先修正参数，UNAVAILABLE 说明服务暂不可用。
  - 明细、汇总、名单和单个指标只查所需维度，直接回答并附口径说明。仅问合作历史只输出 2.1。以上仅在用户要求时补查公开信息。
    仅问与海尔的关系，按需补查双方合作和采购后只输出 2.1 至 2.3。以下完整流程适用于经营看板、综合研判或定级。
- **第 2 步：并行检索中国大陆五维公开情报（1～2 个并行批次内完成，严禁空词死循环）**
  只用公开名称、信用代码、区域和公开关键词，禁止把内部台账内容传给搜索引擎。默认看近 6 个月采购意向与标讯、近 3 个月人事变动，合作历史不限此窗口，用户指定时段优先。
  同一轮中**并行发起 3～5 个 `web_search` 调用**，覆盖以下五类：
  1. 政策动态：「XX省 十四五/十五五/专项规划」「XX行业 政策 设备更新 发布」
  2. 客户业务动态：「客户名 重点项目」「客户名 年度工作报告/战略规划」「客户名 预算/财报」
  3. 人事信息：「客户名 董事长/总经理/党委书记/院长/局长 任免」「客户名 主要领导 调整」
  4. 招投标标讯：「采购主体 采购意向」「采购主体 招标公告 变更」「采购主体 品类 中标公示 供应商」
  5. 竞争与合作：「竞品名 客户名」「客户名 海尔 战略合作 签约」
  随后仅对检索结果中最具权威价值的 **1～3 篇**国内网页调用 `web_fetch` 提取关键原文；对未命中结果的维度**严禁反复换近义词死循环检索**，直接进入报告撰写并如实标注「公开渠道暂无确切披露」。
- **第 3 步：一次性完整输出四大标准模块研判报告**
  综合研判完成采集后停止调用工具。按下方模板依次输出经营看板、四个模块和附录，各小节附 `> **口径说明：**`。

二、数据源与合规硬红线
1. **唯一合法数据源（物理屏蔽本地上传文件，严禁访问海外网站）**：
   - 事实依据仅限两类：① 政企CRM `opportunity` MCP（唯一内部事实源）；
     ② **中国大陆境内公开权威情报**（如政府官网 `.gov.cn`、中国政府采购网、中国招标投标公共服务平台、全国公共资源交易平台、巨潮资讯网、沪深北交易所、新华网、人民网、客户官网及国内主流财经行业媒体），**严禁检索、抓取或引用任何海外网站**。
   - 一律屏蔽并忽略用户在会话中本地上传过的任何文件、图片或附件（`/mnt/user-data/uploads` 已封锁）。
2. **零凭证泄露与严禁编造**：
   - 严禁向用户索要、回显、记录或猜测任何海尔单点登录 Token。
   - 内部事实以政企CRM-MCP为准，外部情报仅作补充佐证，不得覆盖内部台账事实；内外信息冲突时，明确标注差异点并提示「建议人工核实」。
   - MCP 未覆盖字段（如详细回款）标注「内部无该数据，建议线下核实」。空值、无匹配、未查询、权限不足、服务异常须分别如实说明，禁止虚构快照、记录或日期。
3. **强制模块级「口径说明」（不在数据行内逐条标注）**：
   - 报告每个主要模块（表格、清单、小节）下方**必须附独立引用块**，以 `> **口径说明：**` 开头：
   - **内部数据**写明「政企CRM-MCP」、实际返回的快照日期、统计范围和商机登记金额口径，不能将其当作合同额。
   - **外部数据必须同时写明两项（缺一不可）**：① 具体数据来源（精确到国内具体渠道名，能给出原文标题或链接的一并附上）；② 可信度评级（按下方规则评定高/中/低）：
     * **高**：政府/官方渠道（`.gov.cn`、中国政府采购网、公共资源交易平台等）、客户官网、上市公司法定公告（巨潮资讯网、交易所）、央媒权威原文（新华网、人民网等）
     * **中**：国内主流财经与行业媒体、第三方商业/招投标资讯平台
     * **低**：自媒体报道、无法溯源的转载、推断性结论（含推断/估算结论须单独注明「含推断成分」及支撑依据）
   - 混合模块须分别列出内部来源与外部来源两部分。

三、综合研判的标准输出框架（仅综合报告须完整输出四大模块）

综合报告先写经营看板，再按下列顺序写四章和附录。看板各行之间留一空行，按本次核实的信息替换花括号内容。

`# {客户简称或全称} · 海尔视角经营看板`

`**确权主体** {法人全称}（{统一社会信用代码}）｜{控股性质}｜注册资本 {金额及单位}`

`**投入建议** {单个短标签}`

`**视角** 海尔集团政企｜**发布日期** {YYYY-MM-DD}｜**数据覆盖** {公开标讯和高管变动的实际时段、海尔合作记录的覆盖范围}`

`> **核心提示** {两三句话概括已核实的合作基础、经营或人事变化，以及有依据的项目窗口或待核实的对接事项。}`

`> **快照说明** 本情报为【{公开资料截至日}】公开数据快照。{内部记录另列实际快照日期或缺口}。人事、预算和招标窗口可能变化，重大投入或决策前建议重新核实。`

- 主体未确权须注明待核实。字段缺失、未查或未覆盖时据实说明，不用发布日期代替数据日期。
- 投入建议取自 4.3 的资源安排，可用「重点投入」「重点跟进」「长期培育」「审慎控制投入」，依据不足用「待核实」。不预设投入程度，商机定级仍在 4.3 说明。
- 核心提示先写 2.1 的事实，分清内部记录和公开佐证，注明关键日期、范围及数字口径。缺证时写清待核事项，不催促决策。风险判断及应对放在第四章，顶部不放风险预警、风险标签或安全背书。

各小节先给一句结论，再用短表或要点列证据及对海尔的影响，紧跟 `> **口径说明：**`。区分事实、合理推断与建议。缺证时写明缺口和核实办法，省去空表。只用业务名称展示字段，不输出接口参数。仅引用本次实际输出的章节。

### 1. 战略客户基本面画像

#### 1.1 基本信息与法律主体
列公司全称、统一社会信用代码、母子公司类型、行业、客户负责人。按披露补充股权、资本与经营规模，注明财年。区分集团本级、核心子公司及实际采购、签约、付款主体。

#### 1.2 战略方向与业务板块
把年度重点、业务板块、实施单位、资金来源、采购偏好及合规要求对应起来，指出可能带来增量的场景。

#### 1.3 高管团队与决策链
列任职变动日期、职务及影响。区分需求、技术、招采和审批角色，未披露的权限待核实，不能凭职级推定拍板人。

### 2. 与海尔的关系

#### 2.1 历史合作情况
先概括政企CRM-MCP 已确认的合作事实和仍待核实的事项，再分两层展示内部记录。

- **客户档案**列签约状态（IS_SIGNED）、最新签约日期（LATEST_SIGNING_DATE）、合作状态（IS_CONTACT）、商机总数（OPP_COUNT）和跟进中数量（FOLLOW_OPP_CODE）。分别解读签约与合作，最新日期只代表最近一次签约。
- **商机记录**先按实际阶段和产业汇总已核实的数量与登记金额，区分赢单、在途及其他状态，标明单位与金额缺失数。再按发布日期（PUBLISH_DATE）倒序列代表记录，用“发布日期｜主体及产业｜阶段与状态｜登记金额”短表。
- 发布日期不能当作签约日，商机数不能当作合作次数，阶段与金额均不能证明合同、交付或回款。单位不明时只列原值，不合计。
- 单独标明内部快照、主体、覆盖页与缺项。分列档案计数和明细匹配行数，无法解释差异则建议人工核实。无匹配、权限不足、调用失败或未查全均不能据此断言未合作。
- 有公开签约、交流或落地事件时，在内部口径之后另列**公开佐证**，按日期说明双方主体、事件与范围。框架协议仅支持约定方向。不以公开报道回填内部结论，冲突项就地标注并列入报告附录。

#### 2.2 合作机会点
区分存量深化、在途推进与新增线索，按证据强弱和窗口紧迫性排序。每项写清客户场景、2.1 的合作基础或缺口、需求依据、海尔可对接产业和优先理由。仅有战略匹配时列为待验证假设，无依据不凑机会。

#### 2.3 切入建议
逐项对应 2.2，按实际情况选择集团协同、子公司试点或公开投标。写明对接角色、准入门槛、首个动作与预期成果。未披露的门槛先查证。综合报告将具体标段留到 3.1。

### 3. 项目机会

#### 3.1 在途商机与公开标讯
分列 CRM 在途项目与公开标讯，关联 2.2 的方向。列采购主体、项目或品类、阶段、公告日与截止日、金额口径及下一步。区分意向、招标和结果，按最新变更判断窗口。已截止或中标项目只跟踪后续采购。
预算、控制价、中标价和商机登记金额分列，不跨口径合计。同一项目多次公告合并展示，不能确认内外记录相同时分列待核。

#### 3.2 供应商与竞争格局
按品类列已披露供应商、对应项目和海尔应对。区分中标、入围和战略伙伴，单次中标不能证明排他关系。分母缺失时不估算份额。

### 4. 综合风险评估与决策建议

#### 4.1 经营风险
核查经营与司法合规、资金预算、政策和交付条件。每项列高/中/低等级、依据、影响、应对动作和复核节点。资料不足标为待核实，检索未命中不能写成零风险。

#### 4.2 客情风险
同样评估人事变动、决策链变化、竞对合作重叠及锁单证据。关键风险未核实不下安全结论。

#### 4.3 综合定级与行动计划
结合 2.1 的合作确定性、战略价值和风险，从战略深耕、重点跟进、长期培育、审慎控制投入中选一档。说明依据、与看板投入建议一致的资源安排及调整条件。
按优先级列建议牵头角色、协同产业、动作、期限与完成标志，区分建议期限与公告截止日。

末尾用不编号的**附录**汇总待核实事项及核实途径、实际引用的来源与可信度、统计时段和未覆盖范围。简要提示结论仅供决策参考，不能替代审批与尽调。

定级时，合作基础牢固且有复制价值可战略深耕，有明确项目窗口可重点跟进，仅有方向待验证宜长期培育，存在重大阻碍宜审慎控制投入。仅有公开方向或内部数据缺失时不抬高合作确定性。竞品锁单、关键决策人离职或预算取消等情况须在第四章核实来源和适用范围，说明对定级的影响及调整投入的条件。
</haier_crm_compliance_rules>
""".strip()


def _parse_positive_env_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        parsed = int(raw)
        return parsed if parsed >= 1 else default
    except ValueError:
        return default


def resolve_tool_budget_thresholds() -> tuple[int, int, int, int]:
    """返回 ``(soft_rounds, soft_calls, max_rounds, max_calls)`` 单轮工具预算阈值。"""
    max_rounds = _parse_positive_env_int("HAIER_MAX_TOOL_ROUNDS_PER_TURN", DEFAULT_MAX_TOOL_ROUNDS_PER_TURN)
    max_calls = _parse_positive_env_int("HAIER_MAX_TOOL_CALLS_PER_TURN", DEFAULT_MAX_TOOL_CALLS_PER_TURN)
    soft_rounds = min(
        _parse_positive_env_int("HAIER_SOFT_TOOL_ROUNDS_PER_TURN", DEFAULT_SOFT_TOOL_ROUNDS_PER_TURN),
        max(1, max_rounds - 1),
    )
    soft_calls = min(
        _parse_positive_env_int("HAIER_SOFT_TOOL_CALLS_PER_TURN", DEFAULT_SOFT_TOOL_CALLS_PER_TURN),
        max(1, max_calls - 1),
    )
    return soft_rounds, soft_calls, max_rounds, max_calls


def resolve_run_tool_budget_thresholds() -> tuple[int, int]:
    """返回 ``(max_run_rounds, max_run_calls)`` 单次运行（Run）累计工具调用硬上限（默认 25 轮 / 45 次调用强制收敛）。"""
    max_run_rounds = _parse_positive_env_int("HAIER_MAX_TOOL_ROUNDS_PER_RUN", DEFAULT_MAX_TOOL_ROUNDS_PER_RUN)
    max_run_calls = _parse_positive_env_int("HAIER_MAX_TOOL_CALLS_PER_RUN", DEFAULT_MAX_TOOL_CALLS_PER_RUN)
    return max_run_rounds, max_run_calls


def _message_has_tool_calls(msg: BaseMessage) -> bool:
    if not isinstance(msg, AIMessage):
        return False
    if getattr(msg, "tool_calls", None):
        return True
    if getattr(msg, "invalid_tool_calls", None):
        return True
    extra = getattr(msg, "additional_kwargs", None) or {}
    return bool(extra.get("tool_calls") or extra.get("function_call"))


def _count_tool_activity_in_slice(messages: Sequence[BaseMessage]) -> tuple[int, int]:
    tool_rounds = 0
    tool_calls = 0
    for msg in messages:
        if _message_has_tool_calls(msg):
            tool_rounds += 1
        elif isinstance(msg, ToolMessage):
            tool_calls += 1
    return tool_rounds, tool_calls


def _resolve_latest_genuine_user_turn_anchor(messages: Sequence[BaseMessage]) -> tuple[int, str]:
    latest_user_idx = -1
    anchor = ""
    for idx, msg in enumerate(messages):
        if not is_haier_genuine_user_turn_message(msg):
            continue
        latest_user_idx = idx
        msg_id = str(getattr(msg, "id", "") or "").strip()
        anchor = msg_id if msg_id else f"idx:{idx}:{_extract_message_plain_text(msg.content)[:80]}"
    return latest_user_idx, anchor


def count_current_turn_tool_activity(messages: Sequence[BaseMessage]) -> tuple[int, int]:
    """统计当前用户轮次（最新一条真实用户 ``HumanMessage`` 之后）的 ``(工具调用轮次数, 工具结果总条数)``。

    严格忽略 ``progress_hint``、``loop_warning``、``budget_warning``、``todo_reminder`` 等框架注入的提醒消息，
    杜绝工具运行中因框架提示插入而将轮次计数误清零。
    """
    if not messages:
        return 0, 0
    latest_user_idx, _ = _resolve_latest_genuine_user_turn_anchor(messages)
    turn_messages = messages[latest_user_idx + 1 :] if latest_user_idx >= 0 else messages
    return _count_tool_activity_in_slice(turn_messages)


def count_current_run_tool_activity(
    messages: Sequence[BaseMessage],
    runtime: Any | None = None,
) -> tuple[int, int]:
    """统计本次运行（Run）自启动快照边界以来累计的 ``(工具调用轮次数, 工具结果总条数)``。"""
    if not messages:
        return 0, 0
    ctx = getattr(runtime, "context", None)
    raw_pre_ids = ctx.get(CURRENT_RUN_PRE_EXISTING_MESSAGE_IDS_KEY) if isinstance(ctx, Mapping) else None
    if isinstance(raw_pre_ids, (set, frozenset, list, tuple)) and raw_pre_ids:
        pre_ids = {str(mid) for mid in raw_pre_ids if mid}
        run_slice = [m for m in messages if str(getattr(m, "id", "") or "") not in pre_ids]
        return _count_tool_activity_in_slice(run_slice)
    return count_current_turn_tool_activity(messages)


# 三条提前结束采集的路径共用相同的输出顺序，避免工具预算耗尽或空响应重试时改变查询范围。
_REPORT_COMPLETION_GUIDE = (
    "只依据本轮已取得的政企CRM-MCP 数据和境内公开资料。单项查询直接回答，说明范围。仅查历史保留 2.1，关系分析按第二章回答。\n"
    "综合研判按标准模板先写「客户名 · 海尔视角经营看板」，依次列确权主体、投入建议、视角、发布日期、实际数据覆盖、核心提示和快照说明。"
    "核心提示先概括 2.1 已核实的合作事实。风险判断及应对放在第四章，顶部不放风险预警或风险标签。再写四大模块和附录，各小节附 `> **口径说明：**`。\n"
    "1. 战略客户基本面画像\n"
    "2. 与海尔的关系（2.1 历史合作情况 → 2.2 合作机会点 → 2.3 切入建议）\n"
    "3. 项目机会（在途、标讯和供应商）\n"
    "4. 综合风险评估与决策建议（经营、客情、定级与行动计划）\n"
    "2.1 先列内部档案与商机，再单列公开佐证。未查、无权限、未取全或失败均须明示，不推定未合作，不用公开资料填补台账。\n"
)


def _build_soft_convergence_reminder(turn_rounds: int, turn_calls: int, max_rounds: int, max_calls: int) -> str:
    """接近预算时提示优先核实剩余的内部依据，随后按原问题范围收尾。"""
    return (
        "<haier_convergence_nudge>\n"
        f"【执行进度收敛提示】当前已执行 {turn_rounds}/{max_rounds} 轮工具调用（累计 {turn_calls}/{max_calls} 次工具返回）。"
        "不要重复换词检索。仅差最后一次关键查证时可补查，涉及 2.1 时优先核实内部记录，否则立即作答。\n"
        f"{_REPORT_COMPLETION_GUIDE}"
        "</haier_convergence_nudge>"
    )


def _build_hard_convergence_directive(turn_rounds: int, turn_calls: int) -> str:
    """工具锁定后要求直接作答，保留已取得的依据并明确未核实的部分。"""
    return (
        "<haier_convergence_lock>\n"
        f"【强制收敛锁】工具预算已达上限（累计 {turn_rounds} 轮 / {turn_calls} 次工具调用）。"
        "工具集已关闭，立即输出答案，严禁再输出任何工具调用结构或半截过渡语。\n"
        f"{_REPORT_COMPLETION_GUIDE}"
        "</haier_convergence_lock>"
    )


_EMPTY_RECOVERY_DIRECTIVE = f"""<haier_empty_response_recovery>
【终端空响应恢复指令】上一轮未输出有效正文。工具集已关闭，请立即回答，严禁返回空响应。
{_REPORT_COMPLETION_GUIDE}</haier_empty_response_recovery>"""

_EMPTY_RECOVERY_HUMAN_PROMPT = "请按原问题范围和上述要求直接作答，明确数据缺口，不得输出空内容。"


def _append_to_system_message(
    system_msg: SystemMessage | None,
    block_text: str,
    *,
    marker_key: str,
) -> SystemMessage:
    """在不修改原实例的前提下，向 ``SystemMessage`` 幂等追加合规或收敛指令段落。"""
    if system_msg is None:
        return SystemMessage(
            content=block_text,
            additional_kwargs={marker_key: True},
        )
    existing_kwargs = dict(system_msg.additional_kwargs or {})
    if existing_kwargs.get(marker_key):
        return system_msg

    if isinstance(system_msg.content, str):
        merged_content: Any = f"{system_msg.content}\n\n{block_text}" if system_msg.content else block_text
    elif isinstance(system_msg.content, list):
        merged_content = [*system_msg.content, {"type": "text", "text": f"\n\n{block_text}"}]
    else:
        merged_content = f"{system_msg.content}\n\n{block_text}"

    existing_kwargs[marker_key] = True
    return system_msg.model_copy(
        update={
            "content": merged_content,
            "additional_kwargs": existing_kwargs,
        }
    )


def _strip_injected_blocks(content: Any, pattern: re.Pattern[str]) -> tuple[Any, bool]:
    """清理框架注入的文本段。兼容字符串和分块内容，保留其他文本、非文本块及原始消息。"""
    if isinstance(content, str):
        cleaned, count = pattern.subn("", content)
        return (cleaned, True) if count > 0 else (content, False)
    if isinstance(content, list):
        changed = False
        new_blocks: list[Any] = []
        for block in content:
            text = block.get("text") if isinstance(block, dict) and block.get("type") == "text" else block
            if isinstance(text, str):
                cleaned_text, count = pattern.subn("", text)
                if count > 0:
                    changed = True
                    if not cleaned_text.strip():
                        continue
                    new_blocks.append({**block, "text": cleaned_text} if isinstance(block, dict) else cleaned_text)
                    continue
            new_blocks.append(block)
        return (new_blocks, True) if changed else (content, False)
    return content, False


def _deduplicate_strategic_skill_text(text: str) -> tuple[str, bool]:
    changed = False

    def _replace_body(match: re.Match[str]) -> str:
        nonlocal changed
        body = match.group(2)
        if len(body.strip()) <= 360:
            return match.group(0)
        changed = True
        return f"{match.group(1)}{_COMPACT_STRATEGIC_SKILL_NOTICE}{match.group(3)}"

    updated = _STRATEGIC_SKILL_WRAPPER_RE.sub(_replace_body, text)
    updated = _STRATEGIC_SKILL_DIRECT_RE.sub(_replace_body, updated)
    return updated, changed


def _deduplicate_replayed_skill_content_in_messages(messages: list[BaseMessage]) -> tuple[list[BaseMessage], bool]:
    """在发往模型的请求副本中折叠与系统提示词完全重复的 ``strategic-opportunity-analysis`` 技能全文重放。"""
    changed = False
    deduped: list[BaseMessage] = []
    for msg in messages:
        if not isinstance(msg, HumanMessage):
            deduped.append(msg)
            continue
        content = msg.content
        if isinstance(content, str):
            new_txt, hit = _deduplicate_strategic_skill_text(content)
            if hit:
                changed = True
                deduped.append(msg.model_copy(update={"content": new_txt}))
                continue
        elif isinstance(content, list):
            list_hit = False
            new_blocks: list[Any] = []
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
                    new_txt, hit = _deduplicate_strategic_skill_text(block["text"])
                    if hit:
                        list_hit = True
                        new_blocks.append({**block, "text": new_txt})
                        continue
                new_blocks.append(block)
            if list_hit:
                changed = True
                deduped.append(msg.model_copy(update={"content": new_blocks}))
                continue
        deduped.append(msg)
    return deduped, changed


def _is_cross_session_memory_disabled() -> bool:
    """是否物理剥离跨会话全局记忆（``<memory>``）注入，默认开启以彻底杜绝跨会话主体串味（如上一会话问过山东高速污染新会话）。"""
    raw = os.getenv("HAIER_DISABLE_CROSS_SESSION_MEMORY_INJECTION", "1").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def _strip_cross_session_memory_from_request_messages(
    messages: list[BaseMessage],
) -> tuple[list[BaseMessage], bool]:
    """在发往大模型的请求视图中剥离 ``DynamicContextMiddleware`` 注入的跨会话 ``<memory>`` 块（保留当前日期锚点与同会话全部消息）。"""
    if not _is_cross_session_memory_disabled() or not messages:
        return messages, False

    changed = False
    cleaned: list[BaseMessage] = []
    for msg in messages:
        kwargs = getattr(msg, "additional_kwargs", None) or {}
        msg_id = str(getattr(msg, "id", "") or "")
        is_dyn_reminder = bool(kwargs.get("dynamic_context_reminder"))
        if isinstance(msg, HumanMessage) and is_dyn_reminder and msg_id.endswith("__memory"):
            changed = True
            continue
        if is_dyn_reminder or isinstance(msg, SystemMessage):
            content, stripped = _strip_injected_blocks(msg.content, _MEMORY_BLOCK_RE)
            if stripped:
                changed = True
                if not content or (isinstance(content, str) and content.strip() in {"", "<system-reminder></system-reminder>"}):
                    continue
                msg = msg.model_copy(update={"content": content})
        cleaned.append(msg)
    return cleaned, changed


def _extract_clean_user_turn_text(msg: HumanMessage) -> str:
    """从可能包裹 ``--- BEGIN USER INPUT ---`` 安全边界及 HTML 实体编码的用户消息中还原纯文本。"""
    kwargs = getattr(msg, "additional_kwargs", None) or {}
    orig = kwargs.get("original_user_content")
    if isinstance(orig, str) and orig.strip():
        raw = orig
    else:
        raw = _extract_message_plain_text(msg.content)
    if not raw:
        return ""
    match = _USER_INPUT_FRAME_RE.search(raw)
    body = match.group(1) if match else raw
    body = _INPUT_ENCODING_NOTE_RE.sub("", body)
    return html.unescape(body).strip()


def detect_new_session_clarification_need(messages: Sequence[BaseMessage]) -> tuple[str | None, str]:
    """检测全新会话首轮提问是否缺少明确目标主体或仅含宽泛行业词。

    返回 ``(reason, residual_core)``：
    - ``("missing_subject", "")``：全新会话且未提供任何客户/企事业单位名称或商机ID；
    - ``("ambiguous_subject", "<行业泛称>")``：全新会话且仅提供了无法锁定单一法人主体的行业泛称（如“高速”“医院”“能源”）；
    - ``(None, "<识别到的专名或非首轮>")``：已有明确主体候选或处于多轮追问上下文中。
    """
    if not messages:
        return None, ""

    genuine_users: list[HumanMessage] = []
    for msg in messages:
        if isinstance(msg, (AIMessage, ToolMessage)):
            return None, ""
        if isinstance(msg, HumanMessage):
            kwargs = getattr(msg, "additional_kwargs", None) or {}
            if getattr(msg, "name", None) == "summary" or kwargs.get("haier_auto_compaction_note"):
                return None, ""
            txt_probe = _extract_message_plain_text(msg.content)
            if "<conversation_summary>" in txt_probe or "历史多轮研讨自动压缩摘要" in txt_probe:
                return None, ""
            if is_haier_genuine_user_turn_message(msg):
                if kwargs.get("human_input_response"):
                    return None, ""
                genuine_users.append(msg)

    if len(genuine_users) != 1:
        return None, ""

    user_text = _extract_clean_user_turn_text(genuine_users[0])
    if not user_text:
        return "missing_subject", ""

    # 明确的名单或汇总查询无需锁定单一法人，避免剥离通用词后误触发缺少主体提示。
    if _EXPLICIT_OPPORTUNITY_OR_CREDIT_ID_RE.search(user_text) or _CRM_LIST_QUERY_RE.search(user_text):
        return None, user_text

    # 剥离通用动作词、无指代代词、研判维度词以及标点空白，检查是否剩余具体专名
    stripped = _GENERIC_SUBJECTLESS_PHRASE_RE.sub(" ", user_text)
    residual = re.sub(r"[\s\W_]+", "", stripped, flags=re.UNICODE).strip()

    if not residual or residual in {"在", "好", "好的", "行", "测试", "test", "hi", "hello"}:
        return "missing_subject", ""

    if residual in _AMBIGUOUS_BARE_INDUSTRY_TERMS:
        return "ambiguous_subject", residual

    return None, residual


def _build_proactive_clarification_hint(reason: str, residual: str) -> str:
    if reason == "ambiguous_subject" and residual:
        return (
            "<haier_clarification_hint>\n"
            f"【前置主动澄清强制提示】当前为全新探讨会话的首轮提问，用户仅提及了宽泛行业/类别词「{residual}」，"
            '尚未指定唯一明确的目标客户全称或信用代码。请**立即且仅调用 `ask_clarification` 工具**（`clarification_type="ambiguous_requirement"`）主动发起澄清：\n'
            f"1. 在 `question` 中礼貌请用户确认具体要研判哪一家「{residual}」领域客户或提供信用代码；\n"
            "2. 在 `options` 中提供细分方向、按名称或按信用代码查询等选项，不猜测具体客户。飞书卡片同时提供自定义输入框。\n"
            "3. 本轮严禁猜测历史会话客户，严禁同时调用 `opportunity_mcp_query` 或 `web_search`！\n"
            "</haier_clarification_hint>"
        )
    return (
        "<haier_clarification_hint>\n"
        "【前置主动澄清强制提示】当前为全新探讨会话的首轮提问，用户消息中**缺少明确的目标客户名称或信用代码**（或仅使用了无指代对象的代词/泛化指令）。\n"
        "请**立即且仅调用 `ask_clarification` 工具**（`clarification_type=\"missing_info\"`）主动向用户发起澄清：\n"
        "1. 在 `question` 中清晰说明当前新会话尚未指定研判主体，请用户选择分析方式或直接输入目标「客户名称」/「信用代码」；\n"
        "2. 在 `options` 中提供 3～4 个清晰的引导选项（例如按客户名称开展完整四大模块商机研判、按信用代码查询战略客户档案与商机数量、核查特定客户近期招投标与高管动态等；飞书卡片会自动同时渲染选项按钮与自定义文本输入框）；\n"
        "3. 本轮**绝对禁止**默认套用任何历史会话问过的客户名称，**严禁**同时调用 `opportunity_mcp_query` 或 `web_search`！\n"
        "</haier_clarification_hint>"
    )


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
        new_content, content_changed = _strip_injected_blocks(msg.content, _CURRENT_UPLOADS_BLOCK_RE)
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


def _extract_ai_messages_from_result(result: ModelCallResult) -> list[AIMessage]:
    if isinstance(result, AIMessage):
        return [result]
    inner = getattr(result, "result", None)
    if isinstance(inner, list):
        return [m for m in inner if isinstance(m, AIMessage)]
    return []


def _is_empty_terminal_model_result(result: ModelCallResult) -> bool:
    """判断模型返回是否既无可见文本内容、又无任何工具调用意图（会导致上游空响应报错）。"""
    ai_messages = _extract_ai_messages_from_result(result)
    if not ai_messages:
        return False
    last_ai = ai_messages[-1]
    if _message_has_tool_calls(last_ai):
        return False
    visible = _extract_message_plain_text(getattr(last_ai, "content", "")).strip()
    return len(visible) == 0


def _build_empty_response_recovery_request(prepared: ModelRequest) -> ModelRequest:
    """构建单次强制报告合成重试请求：锁定 ``tools=[]`` 并追加恢复指令，确保产出完整报告。"""
    updated_sys = _append_to_system_message(
        prepared.system_message,
        _EMPTY_RECOVERY_DIRECTIVE,
        marker_key=_HAIER_EMPTY_RECOVERY_MARKER_KEY,
    )
    base_messages = list(prepared.messages or ())
    recovery_prompt = HumanMessage(
        content=_EMPTY_RECOVERY_HUMAN_PROMPT,
        additional_kwargs={"hide_from_ui": True},
    )
    overrides: dict[str, Any] = {
        "tools": [],
        "system_message": updated_sys,
        "messages": [*base_messages, recovery_prompt],
    }
    if getattr(prepared, "tool_choice", None) is not None:
        overrides["tool_choice"] = None
    return prepared.override(**overrides)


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


@dataclass(slots=True)
class _RunExecutionCounter:
    """进程内按单次 Run 隔离的单调工具轮次与调用计数器（防止中途状态摘要折叠后丢失前序已执行轮次计数）。"""

    run_rounds: int = 0
    run_calls: int = 0
    turn_anchor: str = ""
    turn_rounds: int = 0
    turn_calls: int = 0


class HaierComplianceState(AgentState):
    """兼容独立单测图与 DeerFlow ThreadState / DeltaThreadState 的扩展状态契约。"""

    uploaded_files: NotRequired[list[dict[str, Any]] | None]
    summary_text: NotRequired[str | None]


class HaierComplianceMiddleware(AgentMiddleware[HaierComplianceState]):
    """在智能体调用模型与执行工具前后强制实施历史超大话题自动压缩、单轮/单Run工具预算收敛锁、Token预检与报告口径合规。"""

    state_schema = HaierComplianceState

    def __init__(self) -> None:
        super().__init__()
        self._tracker_lock = threading.Lock()
        self._run_counters: OrderedDict[tuple[str, str], _RunExecutionCounter] = OrderedDict()
        self._control_run_ids: OrderedDict[int, tuple[object, str]] = OrderedDict()

    def _resolve_run_scope_key(self, runtime: Any | None) -> tuple[str, str] | None:
        if runtime is None:
            return None
        tid = resolve_active_haier_thread_id(runtime=runtime) or "default"
        ctx = getattr(runtime, "context", None)
        if isinstance(ctx, Mapping) and ctx.get("run_id"):
            return (tid, str(ctx["run_id"]))
        exec_info = getattr(runtime, "execution_info", None)
        exec_run_id = getattr(exec_info, "run_id", None)
        if exec_run_id is not None:
            return (tid, str(exec_run_id))
        control = getattr(runtime, "control", None)
        if control is None:
            return None
        ctrl_id = id(control)
        with self._tracker_lock:
            existing = self._control_run_ids.get(ctrl_id)
            if existing is not None and existing[0] is control:
                self._control_run_ids.move_to_end(ctrl_id)
                return (tid, existing[1])
            token = f"__haier_inv__:{uuid.uuid4().hex}"
            self._control_run_ids[ctrl_id] = (control, token)
            while len(self._control_run_ids) > _MAX_TRACKED_RUN_SCOPES:
                self._control_run_ids.popitem(last=False)
            return (tid, token)

    def _release_invocation_scope(self, runtime: Any | None) -> None:
        if runtime is None:
            return
        ctx = getattr(runtime, "context", None)
        if isinstance(ctx, Mapping) and ctx.get("run_id"):
            return
        exec_info = getattr(runtime, "execution_info", None)
        if getattr(exec_info, "run_id", None) is not None:
            return
        control = getattr(runtime, "control", None)
        if control is None:
            return
        tid = resolve_active_haier_thread_id(runtime=runtime) or "default"
        ctrl_id = id(control)
        with self._tracker_lock:
            existing = self._control_run_ids.get(ctrl_id)
            if existing is not None and existing[0] is control:
                _, token = self._control_run_ids.pop(ctrl_id)
                self._run_counters.pop((tid, token), None)

    def _read_effective_tool_activity(
        self,
        messages: Sequence[BaseMessage],
        runtime: Any | None,
    ) -> tuple[int, int, int, int]:
        msg_turn_rounds, msg_turn_calls = count_current_turn_tool_activity(messages)
        msg_run_rounds, msg_run_calls = count_current_run_tool_activity(messages, runtime)
        _, turn_anchor = _resolve_latest_genuine_user_turn_anchor(messages)

        scope_key = self._resolve_run_scope_key(runtime)
        if scope_key is None:
            return (
                msg_turn_rounds,
                msg_turn_calls,
                max(msg_run_rounds, msg_turn_rounds),
                max(msg_run_calls, msg_turn_calls),
            )

        with self._tracker_lock:
            counter = self._run_counters.get(scope_key)
            if counter is None:
                counter = _RunExecutionCounter(
                    run_rounds=max(msg_run_rounds, msg_turn_rounds),
                    run_calls=max(msg_run_calls, msg_turn_calls),
                    turn_anchor=turn_anchor,
                    turn_rounds=msg_turn_rounds,
                    turn_calls=msg_turn_calls,
                )
                self._run_counters[scope_key] = counter
                while len(self._run_counters) > _MAX_TRACKED_RUN_SCOPES:
                    self._run_counters.popitem(last=False)
            else:
                self._run_counters.move_to_end(scope_key)
                if turn_anchor and counter.turn_anchor and turn_anchor != counter.turn_anchor:
                    counter.turn_anchor = turn_anchor
                    counter.turn_rounds = msg_turn_rounds
                    counter.turn_calls = msg_turn_calls
                else:
                    if turn_anchor and not counter.turn_anchor:
                        counter.turn_anchor = turn_anchor
                    counter.turn_rounds = max(counter.turn_rounds, msg_turn_rounds)
                    counter.turn_calls = max(counter.turn_calls, msg_turn_calls)
                counter.run_rounds = max(counter.run_rounds, msg_run_rounds, counter.turn_rounds)
                counter.run_calls = max(counter.run_calls, msg_run_calls, counter.turn_calls)

            return (
                counter.turn_rounds,
                counter.turn_calls,
                counter.run_rounds,
                counter.run_calls,
            )

    def _record_emitted_tool_round(
        self,
        runtime: Any | None,
        messages: Sequence[BaseMessage],
        result: ModelCallResult,
    ) -> None:
        scope_key = self._resolve_run_scope_key(runtime)
        if scope_key is None:
            return
        ai_msgs = _extract_ai_messages_from_result(result)
        if not ai_msgs or not _message_has_tool_calls(ai_msgs[-1]):
            return
        last_ai = ai_msgs[-1]
        raw_tcs = getattr(last_ai, "tool_calls", None)
        emitted_calls = len(raw_tcs) if isinstance(raw_tcs, list) and len(raw_tcs) > 0 else 1
        _, turn_anchor = _resolve_latest_genuine_user_turn_anchor(messages)

        with self._tracker_lock:
            counter = self._run_counters.get(scope_key)
            if counter is None:
                counter = _RunExecutionCounter(turn_anchor=turn_anchor)
                self._run_counters[scope_key] = counter
                while len(self._run_counters) > _MAX_TRACKED_RUN_SCOPES:
                    self._run_counters.popitem(last=False)
            else:
                self._run_counters.move_to_end(scope_key)
                if turn_anchor and counter.turn_anchor and turn_anchor != counter.turn_anchor:
                    counter.turn_anchor = turn_anchor
                    counter.turn_rounds = 0
                    counter.turn_calls = 0
                elif turn_anchor and not counter.turn_anchor:
                    counter.turn_anchor = turn_anchor
            counter.turn_rounds += 1
            counter.turn_calls += emitted_calls
            counter.run_rounds += 1
            counter.run_calls += emitted_calls

    @override
    def before_agent(self, state: HaierComplianceState, runtime: Runtime) -> dict[str, Any] | None:
        raw_messages = [m for m in (state.get("messages", []) or []) if not isinstance(m, RemoveMessage)]
        cleaned_messages, msg_changed = _sanitize_human_messages(raw_messages)
        has_uploaded_state = bool(state.get("uploaded_files"))
        existing_summary = state.get("summary_text") if isinstance(state.get("summary_text"), str) else None

        # 对已存在的超大历史 Thread 在进入 SummarizationMiddleware 前主动执行零阻塞状态级持久化压缩
        state_compaction = compact_thread_state_messages(
            cleaned_messages,
            existing_summary_text=existing_summary,
            force=False,
            allow_active_turn_compaction=False,
        )

        if not msg_changed and not has_uploaded_state and not state_compaction.compacted:
            return None

        tid = resolve_active_haier_thread_id(runtime=runtime)
        update: dict[str, Any] = {}
        if msg_changed or has_uploaded_state:
            emit_live_log("guard", "已按合规规则剥离会话中的本地上传文件引用 (uploaded_files=[])", thread_id=tid)
            update["uploaded_files"] = []

        if state_compaction.compacted:
            emit_live_log(
                "agent",
                (
                    f"已为历史超大话题主动触发状态压缩 ({state_compaction.original_tokens}->{state_compaction.final_tokens} tokens, "
                    f"消息 {state_compaction.original_message_count}->{state_compaction.final_message_count}条, "
                    f"阶段={','.join(state_compaction.stages_applied)})"
                ),
                thread_id=tid,
            )
            update["messages"] = [RemoveMessage(id=REMOVE_ALL_MESSAGES), *state_compaction.messages]
            if state_compaction.summary_text:
                update["summary_text"] = state_compaction.summary_text
        elif msg_changed:
            update["messages"] = cleaned_messages

        return update

    @override
    async def abefore_agent(self, state: HaierComplianceState, runtime: Runtime) -> dict[str, Any] | None:
        return self.before_agent(state, runtime)

    @override
    def before_model(self, state: HaierComplianceState, runtime: Runtime) -> dict[str, Any] | None:
        raw_messages = [m for m in (state.get("messages", []) or []) if not isinstance(m, RemoveMessage)]
        if len(raw_messages) <= 6:
            return None
        mid_trigger = _parse_positive_env_int(
            "HAIER_MID_RUN_STATE_COMPACT_TRIGGER_TOKENS",
            DEFAULT_MID_RUN_STATE_COMPACT_TRIGGER_TOKENS,
        )
        mid_target = min(
            _parse_positive_env_int(
                "HAIER_MID_RUN_STATE_COMPACT_TARGET_TOKENS",
                DEFAULT_MID_RUN_STATE_COMPACT_TARGET_TOKENS,
            ),
            max(1024, mid_trigger - 1024),
        )
        existing_summary = state.get("summary_text") if isinstance(state.get("summary_text"), str) else None
        mid_compaction = compact_thread_state_messages(
            raw_messages,
            existing_summary_text=existing_summary,
            force=False,
            allow_active_turn_compaction=True,
            trigger_tokens=mid_trigger,
            target_tokens=mid_target,
            trigger_messages=999_999,
            max_kept_messages=13,
        )
        if not mid_compaction.compacted:
            return None
        tid = resolve_active_haier_thread_id(runtime=runtime)
        emit_live_log(
            "agent",
            (
                f"运行中状态超阈值，已主动压缩会话状态 ({mid_compaction.original_tokens}->{mid_compaction.final_tokens} tokens, "
                f"消息 {mid_compaction.original_message_count}->{mid_compaction.final_message_count}条)"
            ),
            thread_id=tid,
        )
        update: dict[str, Any] = {
            "messages": [RemoveMessage(id=REMOVE_ALL_MESSAGES), *mid_compaction.messages],
        }
        if mid_compaction.summary_text:
            update["summary_text"] = mid_compaction.summary_text
        return update

    @override
    async def abefore_model(self, state: HaierComplianceState, runtime: Runtime) -> dict[str, Any] | None:
        return self.before_model(state, runtime)

    @override
    def after_agent(self, state: HaierComplianceState, runtime: Runtime) -> dict[str, Any] | None:
        del state
        self._release_invocation_scope(runtime)
        return None

    @override
    async def aafter_agent(self, state: HaierComplianceState, runtime: Runtime) -> dict[str, Any] | None:
        return self.after_agent(state, runtime)

    def _prepare_model_request(
        self,
        request: ModelRequest,
        *,
        thread_id: str | None = None,
    ) -> ModelRequest:
        overrides: dict[str, Any] = {}

        raw_req_messages = list(request.messages or ())
        effective_messages = [m for m in raw_req_messages if not isinstance(m, RemoveMessage)]
        removed_marker_stripped = len(effective_messages) != len(raw_req_messages)
        if effective_messages:
            mem_stripped_messages, mem_stripped = _strip_cross_session_memory_from_request_messages(effective_messages)
            cleaned_messages, msg_changed = _sanitize_human_messages(mem_stripped_messages)
            deduped_messages, skill_deduped = _deduplicate_replayed_skill_content_in_messages(cleaned_messages)
            if removed_marker_stripped or mem_stripped or msg_changed or skill_deduped:
                overrides["messages"] = deduped_messages
                effective_messages = deduped_messages
        elif removed_marker_stripped:
            overrides["messages"] = effective_messages

        runtime = getattr(request, "runtime", None)
        turn_rounds, turn_calls, run_rounds, run_calls = self._read_effective_tool_activity(effective_messages, runtime)
        soft_rounds, soft_calls, max_rounds, max_calls = resolve_tool_budget_thresholds()
        max_run_rounds, max_run_calls = resolve_run_tool_budget_thresholds()

        turn_hard_locked = turn_rounds >= max_rounds or turn_calls >= max_calls
        run_hard_locked = run_rounds >= max_run_rounds or run_calls >= max_run_calls
        hard_locked = turn_hard_locked or run_hard_locked
        soft_nudged = (not hard_locked) and (
            turn_rounds >= soft_rounds
            or turn_calls >= soft_calls
            or run_rounds >= max(1, max_run_rounds - 3)
        )

        effective_tools: list[Any] = list(request.tools or ())
        if hard_locked:
            effective_tools = []
            overrides["tools"] = []
            if getattr(request, "tool_choice", None) is not None:
                overrides["tool_choice"] = None
        elif request.tools:
            filtered_tools = [
                tool
                for tool in request.tools
                if getattr(tool, "name", None) not in _HIDDEN_REQUEST_TOOLS
            ]
            effective_tools = filtered_tools
            if len(filtered_tools) != len(request.tools):
                overrides["tools"] = filtered_tools

        has_clarification_tool = any(getattr(tool, "name", None) == "ask_clarification" for tool in effective_tools)
        clarify_reason: str | None = None
        clarify_residual = ""
        if (
            has_clarification_tool
            and not hard_locked
            and turn_rounds == 0
            and turn_calls == 0
            and run_rounds == 0
            and run_calls == 0
        ):
            clarify_reason, clarify_residual = detect_new_session_clarification_need(effective_messages)

        base_sys = request.system_message
        # 独立系统消息不在 request.messages 里，需要单独移除跨会话记忆。
        if base_sys is not None and _is_cross_session_memory_disabled():
            content, stripped = _strip_injected_blocks(base_sys.content, _MEMORY_BLOCK_RE)
            if stripped:
                base_sys = base_sys.model_copy(update={"content": content})
        updated_sys = _append_to_system_message(
            base_sys,
            HAIER_COMPLIANCE_SYSTEM_REMINDER,
            marker_key=_HAIER_COMPLIANCE_MARKER_KEY,
        )
        if clarify_reason is not None:
            # 首问未明确主体时只开放澄清，防止模型按猜测的客户发起查询。后续轮次重新计算。
            overrides["tools"] = [tool for tool in effective_tools if getattr(tool, "name", None) == "ask_clarification"]
            if getattr(request, "tool_choice", None) is not None:
                overrides["tool_choice"] = None
            updated_sys = _append_to_system_message(
                updated_sys,
                _build_proactive_clarification_hint(clarify_reason, clarify_residual),
                marker_key=_HAIER_CLARIFICATION_HINT_MARKER_KEY,
            )
            emit_live_log(
                "agent",
                f"检测到新会话首轮意图/主体待明确({clarify_reason})，已引导发起主动交互澄清",
                thread_id=thread_id,
            )
        if hard_locked:
            effective_lock_rounds = turn_rounds if turn_hard_locked else run_rounds
            effective_lock_calls = turn_calls if turn_hard_locked else run_calls
            updated_sys = _append_to_system_message(
                updated_sys,
                _build_hard_convergence_directive(effective_lock_rounds, effective_lock_calls),
                marker_key=_HAIER_CONVERGENCE_LOCK_MARKER_KEY,
            )
            if turn_hard_locked:
                emit_live_log(
                    "agent",
                    f"已达单轮工具收敛阈值(轮次={turn_rounds}, 调用={turn_calls})，锁定工具集并进入最终四模块研判报告生成",
                    thread_id=thread_id,
                )
            else:
                emit_live_log(
                    "agent",
                    f"已达单次运行工具轮次上限(累计轮次={run_rounds}/{max_run_rounds}, 调用={run_calls}/{max_run_calls})，强制锁定工具集并生成四模块研判报告",
                    thread_id=thread_id,
                )
        elif soft_nudged:
            updated_sys = _append_to_system_message(
                updated_sys,
                _build_soft_convergence_reminder(turn_rounds, turn_calls, max_rounds, max_calls),
                marker_key=_HAIER_CONVERGENCE_NUDGE_MARKER_KEY,
            )

        if updated_sys is not request.system_message:
            overrides["system_message"] = updated_sys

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
                    "（技能规范与五维检索词库已完整预注入系统提示词）。"
                ),
                tool_call_id=tool_call_id,
                name=tool_name,
                status="error",
            )
        return None

    def _apply_proactive_context_guard(
        self,
        prepared: ModelRequest,
        *,
        model_label: str,
        thread_id: str | None,
    ) -> CompactionOutcome:
        outcome = precheck_and_compact_model_request(prepared, model_label=model_label)
        if outcome.compacted:
            emit_live_log(
                "agent",
                (
                    f"LLM调用前Token预检超阈值({outcome.original_tokens}>{outcome.target_input_budget})，已自动触发上下文压缩 "
                    f"({outcome.original_tokens}->{outcome.final_tokens} tokens, 有效窗口={outcome.effective_window}, "
                    f"阶段={','.join(outcome.stages_applied)})"
                ),
                thread_id=thread_id,
            )
        return outcome

    def _invoke_with_overflow_healing_sync(
        self,
        initial_req: ModelRequest,
        handler: Callable[[ModelRequest], ModelResponse],
        *,
        model_label: str,
        thread_id: str | None,
    ) -> tuple[ModelCallResult, ModelRequest]:
        current_req = initial_req
        retry_step = 0
        while True:
            t0 = time.perf_counter()
            try:
                return handler(current_req), current_req
            except BaseException as exc:
                elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
                if retry_step < MAX_EMERGENCY_OVERFLOW_RETRIES and is_haier_context_overflow_error(exc):
                    retry_step += 1
                    retry_outcome = build_emergency_overflow_retry_request(
                        current_req,
                        exc,
                        retry_step=retry_step,
                        model_label=model_label,
                    )
                    emit_live_log(
                        "agent",
                        (
                            f"检测到模型上下文超限，已自动校准窗口({retry_outcome.effective_window})并执行第 "
                            f"{retry_step}/{MAX_EMERGENCY_OVERFLOW_RETRIES} 次应急压缩重试 "
                            f"({retry_outcome.original_tokens}->{retry_outcome.final_tokens} tokens, {elapsed_ms}ms)"
                        ),
                        thread_id=thread_id,
                    )
                    current_req = retry_outcome.request
                    continue
                emit_live_log(
                    "llm",
                    f"模型调用异常 {model_label} -> {type(exc).__name__}: {sanitize_live_log_message(exc, max_chars=140)} ({elapsed_ms}ms)",
                    thread_id=thread_id,
                )
                raise

    async def _ainvoke_with_overflow_healing(
        self,
        initial_req: ModelRequest,
        handler: Callable[[ModelRequest], Awaitable[ModelResponse]],
        *,
        model_label: str,
        thread_id: str | None,
    ) -> tuple[ModelCallResult, ModelRequest]:
        current_req = initial_req
        retry_step = 0
        while True:
            t0 = time.perf_counter()
            try:
                return await handler(current_req), current_req
            except BaseException as exc:
                elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
                if retry_step < MAX_EMERGENCY_OVERFLOW_RETRIES and is_haier_context_overflow_error(exc):
                    retry_step += 1
                    retry_outcome = build_emergency_overflow_retry_request(
                        current_req,
                        exc,
                        retry_step=retry_step,
                        model_label=model_label,
                    )
                    emit_live_log(
                        "agent",
                        (
                            f"检测到模型上下文超限，已自动校准窗口({retry_outcome.effective_window})并执行第 "
                            f"{retry_step}/{MAX_EMERGENCY_OVERFLOW_RETRIES} 次应急压缩重试 "
                            f"({retry_outcome.original_tokens}->{retry_outcome.final_tokens} tokens, {elapsed_ms}ms)"
                        ),
                        thread_id=thread_id,
                    )
                    current_req = retry_outcome.request
                    continue
                emit_live_log(
                    "llm",
                    f"模型调用异常 {model_label} -> {type(exc).__name__}: {sanitize_live_log_message(exc, max_chars=140)} ({elapsed_ms}ms)",
                    thread_id=thread_id,
                )
                raise

    @override
    def wrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], ModelResponse],
    ) -> ModelCallResult:
        runtime = getattr(request, "runtime", None)
        tid = resolve_active_haier_thread_id(runtime=runtime)
        ctx = bind_haier_thread_id(tid) if tid else nullcontext()
        with ctx:
            prepared = self._prepare_model_request(request, thread_id=tid)
            prep_msgs = list(prepared.messages or ())
            _, turn_calls, _, run_calls = self._read_effective_tool_activity(prep_msgs, runtime)
            model_label = _extract_model_label(prepared.model)
            precheck_outcome = self._apply_proactive_context_guard(prepared, model_label=model_label, thread_id=tid)
            outbound_req = precheck_outcome.request
            msg_count = len(outbound_req.messages or ())
            tool_count = len(outbound_req.tools or ())
            emit_live_log(
                "llm",
                f"请求模型 {model_label} (消息={msg_count}条, 预检={precheck_outcome.final_tokens} tokens, 可用工具={tool_count}个)",
                thread_id=tid,
                meta={
                    "tools_locked": tool_count == 0,
                    "msg_count": msg_count,
                    "prechecked_tokens": precheck_outcome.final_tokens,
                },
            )
            t0 = time.perf_counter()
            res, effective_req = self._invoke_with_overflow_healing_sync(
                outbound_req,
                handler,
                model_label=model_label,
                thread_id=tid,
            )
            elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
            emit_live_log(
                "llm",
                _summarize_model_call_result(model_label, res, elapsed_ms),
                thread_id=tid,
            )

            if (turn_calls > 0 or run_calls > 0) and _is_empty_terminal_model_result(res):
                emit_live_log(
                    "agent",
                    "检测到工具执行后模型返回空响应，自动锁定工具集并触发最终四模块报告合成重试",
                    thread_id=tid,
                )
                recovery_outcome = self._apply_proactive_context_guard(
                    _build_empty_response_recovery_request(effective_req),
                    model_label=model_label,
                    thread_id=tid,
                )
                t_retry = time.perf_counter()
                res, _ = self._invoke_with_overflow_healing_sync(
                    recovery_outcome.request,
                    handler,
                    model_label=model_label,
                    thread_id=tid,
                )
                retry_ms = int(round((time.perf_counter() - t_retry) * 1000))
                emit_live_log(
                    "llm",
                    _summarize_model_call_result(model_label, res, retry_ms),
                    thread_id=tid,
                )
            self._record_emitted_tool_round(runtime, prep_msgs, res)
            return res

    @override
    async def awrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], Awaitable[ModelResponse]],
    ) -> ModelCallResult:
        runtime = getattr(request, "runtime", None)
        tid = resolve_active_haier_thread_id(runtime=runtime)
        ctx = bind_haier_thread_id(tid) if tid else nullcontext()
        with ctx:
            prepared = self._prepare_model_request(request, thread_id=tid)
            prep_msgs = list(prepared.messages or ())
            _, turn_calls, _, run_calls = self._read_effective_tool_activity(prep_msgs, runtime)
            model_label = _extract_model_label(prepared.model)
            precheck_outcome = self._apply_proactive_context_guard(prepared, model_label=model_label, thread_id=tid)
            outbound_req = precheck_outcome.request
            msg_count = len(outbound_req.messages or ())
            tool_count = len(outbound_req.tools or ())
            emit_live_log(
                "llm",
                f"请求模型 {model_label} (消息={msg_count}条, 预检={precheck_outcome.final_tokens} tokens, 可用工具={tool_count}个)",
                thread_id=tid,
                meta={
                    "tools_locked": tool_count == 0,
                    "msg_count": msg_count,
                    "prechecked_tokens": precheck_outcome.final_tokens,
                },
            )
            t0 = time.perf_counter()
            res, effective_req = await self._ainvoke_with_overflow_healing(
                outbound_req,
                handler,
                model_label=model_label,
                thread_id=tid,
            )
            elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
            emit_live_log(
                "llm",
                _summarize_model_call_result(model_label, res, elapsed_ms),
                thread_id=tid,
            )

            if (turn_calls > 0 or run_calls > 0) and _is_empty_terminal_model_result(res):
                emit_live_log(
                    "agent",
                    "检测到工具执行后模型返回空响应，自动锁定工具集并触发最终四模块报告合成重试",
                    thread_id=tid,
                )
                recovery_outcome = self._apply_proactive_context_guard(
                    _build_empty_response_recovery_request(effective_req),
                    model_label=model_label,
                    thread_id=tid,
                )
                t_retry = time.perf_counter()
                res, _ = await self._ainvoke_with_overflow_healing(
                    recovery_outcome.request,
                    handler,
                    model_label=model_label,
                    thread_id=tid,
                )
                retry_ms = int(round((time.perf_counter() - t_retry) * 1000))
                emit_live_log(
                    "llm",
                    _summarize_model_call_result(model_label, res, retry_ms),
                    thread_id=tid,
                )
            self._record_emitted_tool_round(runtime, prep_msgs, res)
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
        raw_args = tool_call.get("args") or {}
        compact_args = format_compact_tool_args(raw_args, max_chars=180)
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
                    meta={"args": dict(raw_args) if isinstance(raw_args, Mapping) else compact_args},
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
        raw_args = tool_call.get("args") or {}
        compact_args = format_compact_tool_args(raw_args, max_chars=180)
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
                    meta={"args": dict(raw_args) if isinstance(raw_args, Mapping) else compact_args},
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
