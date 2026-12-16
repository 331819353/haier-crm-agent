"""海尔政企战略商机研判——真实运行事件到业务可读进度的确定性转换与步骤聚合模块。

设计目标：
1. **100% 真实事件驱动（零假进度、零定时器心跳）**：每一条业务进度均由运行期真实发生的模型规划、
   海尔政企 CRM-MCP 台账查询、五维公开情报检索或权威网页正文精读事件驱动生成。
2. **步骤级降噪折叠（进行中 -> 已完成原地更新）**：将单次工具调用触发的多条底层网络探针日志
   （如 MCP 握手/发现/响应、多搜索引擎并发请求/反爬跳过/过滤统计、网页重定向/字符集解码）折叠为单条
   面向决策领导层与战略客户经理的清晰业务动作。
3. **全链路敏感凭证脱敏**：所有动态提取的客户名、商机编号、检索词、渠道名与网页标题均强制经过
   :func:`redact_sensitive_text` 清洗，确保零明文凭证残留。
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlparse

from app.haier_crm.mcp_bridge import CUSTOMER_DETAILS_TOOL, OPPORTUNITY_DETAILS_TOOL
from app.haier_crm.secret import redact_sensitive_text

LiveLogStyle = Literal["business", "technical"]

BUSINESS_VISIBLE_MAX_STEPS = 8

_TECHNICAL_STYLE_VALUES: frozenset[str] = frozenset({"technical", "tech", "raw", "terminal", "debug"})

# 五维外部公开情报关键词分类正则（严格对齐 SKILL.md 第 2.2 节与 references/search-keywords.md）
_BIDDING_INTEL_RE = re.compile(
    r"(?:招标|中标|采购|标讯|集采|竞标|开标|评标|候选人|政采|流标|废标|标段|磋商|询价|单一来源)"
)
_PERSONNEL_INTEL_RE = re.compile(
    r"(?:任免|董事长|总经理|总裁|书记|院长|局长|厅长|主任|副总|高管|管理层|领导|人事|履新|离职|调任|被查|换届)"
)
_POLICY_INTEL_RE = re.compile(
    r"(?:十四五|十五五|专项规划|政策|指导意见|实施方案|行动计划|补贴|国资委|发改委|工信部|设备更新|双碳|节能改造)"
)
_COMPETITION_INTEL_RE = re.compile(
    r"(?:战略合作|签约|竞品|竞争|锁单|美的|格力|大金|约克|开利|特灵|麦克维尔|华为|浪潮|生态合作|联合中标)"
)

# 兼容从无 meta 的技术日志文本中提取关键指标的解析正则
_MCP_RECORDS_RE = re.compile(r"记录=(\d+)条")
_CN_SEARCH_KEPT_RE = re.compile(r"保留境内=(\d+)条")
_CN_SEARCH_DOMAINS_RE = re.compile(r"域名=\[([^\]]*)\]")
_CN_FETCH_URL_RE = re.compile(r"^GET\s+(\S+)\s+->\s+(.+)$")
_TOOL_CALL_RE = re.compile(r"^调用\s+([A-Za-z0-9_.:-]+)\((.*)\)$")
_TOOL_RET_RE = re.compile(r"^(返回|异常|失败)\s+([A-Za-z0-9_.:-]+)\s+->\s+(.*)$")
_ARTICLE_HEADER_SOURCE_RE = re.compile(r"来源渠道：([^｜|\n\]]+)")
_ARTICLE_HEADER_CRED_RE = re.compile(r"可信度参考：([高中低])")
_ARTICLE_HEADER_TITLE_RE = re.compile(r"网页标题：([^\n]+)")


def get_live_log_style() -> LiveLogStyle:
    """读取飞书流式运行进度展示风格（默认 ``business`` 业务语言视图，支持 ``technical`` 技术排障视图）。"""
    raw = os.getenv("HAIER_LIVE_LOG_STYLE", "business").strip().lower()
    if raw in _TECHNICAL_STYLE_VALUES:
        return "technical"
    return "business"


def _clean_business_text(raw: Any, *, max_chars: int = 80) -> str:
    """对业务展示字段执行敏感凭证脱敏、空白折叠与长度裁剪。"""
    if raw is None:
        return ""
    text = redact_sensitive_text(str(raw))
    text = text.replace("```", "").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = re.sub(r"\s+", " ", text).strip()
    if max_chars > 4 and len(text) > max_chars:
        return text[: max_chars - 1].rstrip() + "…"
    return text


def classify_intel_dimension(query: str) -> str:
    """根据公开情报检索关键词自动识别对应的五维研判维度名称。"""
    q = (query or "").strip()
    if not q:
        return "公开情报"
    if _BIDDING_INTEL_RE.search(q):
        return "招投标标讯"
    if _PERSONNEL_INTEL_RE.search(q):
        return "高层人事动态"
    if _POLICY_INTEL_RE.search(q):
        return "行业政策动态"
    if _COMPETITION_INTEL_RE.search(q):
        return "竞争与合作动态"
    return "客户业务动态"


def _concise_source_label(raw_name: str) -> str:
    """将渠道全称精简为紧凑易读的中文权威渠道名称。"""
    cleaned = _clean_business_text(raw_name, max_chars=28)
    # 剥离括号内的冗长补充说明（如「巨潮资讯网（上市公司官方披露）」->「巨潮资讯网」）
    cleaned = re.sub(r"（[^）]{4,}）|\([^)]{4,}\)", "", cleaned).strip()
    return cleaned


def resolve_chinese_source_label(url_or_domain: str, title: str = "") -> tuple[str, str]:
    """将域名或 URL 映射为业务可读的中文渠道名与可信度提示 ``(渠道名, 可信度)``。"""
    raw = (url_or_domain or "").strip()
    if not raw:
        return ("国内公开信源", "中")
    try:
        from app.haier_crm.cn_web_tools import classify_cn_source, normalize_hostname

        candidate_url = raw if "://" in raw else f"https://{raw}"
        source_name, cred, _ = classify_cn_source(candidate_url, title)
        concise = _concise_source_label(source_name)
        if concise and concise not in {"国内公开网络信源", "未知公开来源"}:
            return (concise, cred)
        host = normalize_hostname(candidate_url)
        if host.endswith(".gov.cn"):
            return ("政府官方门户", "高")
        if host.endswith(".edu.cn"):
            return ("高校官方门户", "高")
        if host:
            return (f"企业/机构官网（{host}）", cred)
    except Exception:
        pass
    try:
        host = (urlparse(raw if "://" in raw else f"https://{raw}").hostname or "").lower()
    except ValueError:
        host = ""
    return (f"公开网页（{host}）" if host else "国内公开信源", "中")


def summarize_chinese_sources(items: Iterable[str], *, max_items: int = 3) -> list[str]:
    """从一组域名、URL 或渠道名中提取去重后的中文权威渠道列表。"""
    named: list[str] = []
    for item in items:
        s = str(item or "").strip()
        if not s:
            continue
        if "." in s or "://" in s:
            label, _ = resolve_chinese_source_label(s)
            if label.startswith(("公开网页（", "企业/机构官网（", "国内公开")):
                continue
        else:
            label = _concise_source_label(s)
            if label in {"国内公开网络信源", "国内公开信源", "未知公开来源"}:
                continue
        if label and label not in named:
            named.append(label)
        if len(named) >= max_items:
            break
    return named


def _parse_json_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, Mapping):
        return dict(raw)
    if isinstance(raw, str):
        stripped = raw.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, Mapping):
                    return dict(parsed)
            except Exception:
                return {}
    return {}


def describe_crm_query_target(args: Mapping[str, Any] | None) -> str:
    """从 ``opportunity_mcp_query`` 入参提取面向业务人员的查询对象描述（自动剔除任何敏感字段）。"""
    if not isinstance(args, Mapping) or not args:
        return "目标客户商机底数"

    nested = args.get("arguments")
    nested_map = dict(nested) if isinstance(nested, Mapping) else {}

    def _pick(*keys: str) -> str:
        for k in keys:
            if any(sec in k.lower() for sec in ("token", "secret", "auth", "hdr", "header", "password")):
                continue
            val = args.get(k)
            if val is None and nested_map:
                val = nested_map.get(k)
            if isinstance(val, (str, int)) and str(val).strip():
                return _clean_business_text(val, max_chars=36)
        return ""

    opp_id = _pick("opportunity_id", "OPPORTUNITY_ID", "opportunityId", "sj_id")
    credit_code = _pick("credit_code", "CUS_UNIFORM_CREDIT", "CREDIT_CODE", "creditCode", "unified_social_credit_code")
    customer = _pick("customer_name", "CUS_NAME", "CUS_NAME_SHORT", "USER_NAME", "GROUP_NAME", "customerName", "userName")
    industry = _pick("PT_NAME", "ST_PT_NAME", "industry")
    generic_q = _pick("query", "keyword")

    parts: list[str] = []
    if customer:
        parts.append(f"客户：{customer}")
    if opp_id:
        parts.append(f"商机编号：{opp_id}")
    if credit_code and not opp_id:
        short_code = credit_code if len(credit_code) <= 20 else f"{credit_code[:18]}…"
        parts.append(f"信用代码：{short_code}")
    if args.get("tool_name") == CUSTOMER_DETAILS_TOOL:
        industry_name = _pick("CUS_INDUSTRY_NAME")
        if industry_name:
            parts.append(f"行业：{industry_name}")
        return "｜".join(parts) or "战略客户档案"
    if industry and len(parts) < 2:
        parts.append(f"产业：{industry}")
    if not parts and generic_q:
        parts.append(f"关键词：{generic_q}")

    return "｜".join(parts) if parts else "目标客户商机底数"


@dataclass(slots=True)
class BusinessStepItem:
    """单条面向业务人员展示的聚合核验步骤（支持从 ``running`` 原地更新为 ``done``/``info``/``warn``）。"""

    key: str
    kind: str
    status: Literal["running", "done", "info", "warn"]
    text: str


@dataclass
class BusinessProgressTracker:
    """单轮商机研判的业务语义进度状态机与真实数据核验统计器。"""

    stage_label: str = "正在解析研判需求"
    steps: list[BusinessStepItem] = field(
        default_factory=lambda: [
            BusinessStepItem(
                key="init",
                kind="init",
                status="running",
                text="已接收商机研判请求，正在解析目标客户与核验范围…",
            )
        ]
    )
    crm_query_count: int = 0
    crm_record_total: int = 0
    crm_customer_total: int = 0
    search_round_count: int = 0
    search_hit_total: int = 0
    fetched_article_count: int = 0
    covered_dimensions: list[str] = field(default_factory=list)
    verified_sources: list[str] = field(default_factory=list)
    _open_step_keys_by_kind: dict[str, list[str]] = field(default_factory=dict)
    _step_index_by_key: dict[str, int] = field(default_factory=lambda: {"init": 0})
    _crm_targets_by_key: dict[str, str] = field(default_factory=dict)
    _crm_customer_keys: set[str] = field(default_factory=set)
    _search_queries_by_key: dict[str, tuple[str, str]] = field(default_factory=dict)
    _fetch_sources_by_key: dict[str, str] = field(default_factory=dict)
    _counted_done_keys: set[str] = field(default_factory=set)
    _has_started_tools: bool = False
    _in_synthesis: bool = False
    _anon_seq: int = 0

    def _next_key(self, prefix: str, explicit_id: str | None = None) -> str:
        if isinstance(explicit_id, str) and explicit_id.strip():
            return f"{prefix}:{explicit_id.strip()}"
        self._anon_seq += 1
        return f"{prefix}:auto_{self._anon_seq}"

    def _record_source(self, label: str) -> None:
        cleaned = _concise_source_label(label)
        if (
            cleaned
            and not cleaned.startswith(("公开网页（", "企业/机构官网（", "国内公开"))
            and cleaned not in {"未知公开来源", "国内公开网络信源"}
            and cleaned not in self.verified_sources
        ):
            self.verified_sources.append(cleaned)

    def _record_dimension(self, dim: str) -> None:
        if dim and dim != "公开情报" and dim not in self.covered_dimensions:
            self.covered_dimensions.append(dim)

    def _upsert_step(
        self,
        key: str,
        kind: str,
        status: Literal["running", "done", "info", "warn"],
        text: str,
    ) -> bool:
        cleaned_text = _clean_business_text(text, max_chars=160)
        if not cleaned_text:
            return False
        idx = self._step_index_by_key.get(key)
        if idx is not None and 0 <= idx < len(self.steps):
            item = self.steps[idx]
            if item.status == status and item.text == cleaned_text:
                return False
            item.status = status
            item.text = cleaned_text
        else:
            self._step_index_by_key[key] = len(self.steps)
            self.steps.append(BusinessStepItem(key=key, kind=kind, status=status, text=cleaned_text))

        open_list = self._open_step_keys_by_kind.setdefault(kind, [])
        if status == "running":
            if key not in open_list:
                open_list.append(key)
        elif key in open_list:
            open_list.remove(key)
        return True

    def _find_open_key(self, kind: str, explicit_id: str | None = None) -> str | None:
        if isinstance(explicit_id, str) and explicit_id.strip():
            candidate = f"{kind}:{explicit_id.strip()}"
            if candidate in self._step_index_by_key:
                return candidate
        open_list = self._open_step_keys_by_kind.get(kind) or []
        if open_list:
            return open_list[0]
        return None

    def _complete_init_step_if_running(self) -> bool:
        idx = self._step_index_by_key.get("init")
        if idx is not None and 0 <= idx < len(self.steps) and self.steps[idx].status == "running":
            return self._upsert_step(
                "init",
                "init",
                "done",
                "已明确商机研判重点，启动内外部权威数据核验",
            )
        return False

    def _start_crm_step(self, key: str, target: str, remote_tool: Any) -> bool:
        """记录这次查询的业务维度，供工具回执和 MCP 子事件共用。"""
        self._crm_targets_by_key[key] = target
        if remote_tool == CUSTOMER_DETAILS_TOOL:
            self._crm_customer_keys.add(key)
        label = "战略客户档案" if key in self._crm_customer_keys else "内部商机台账"
        self.stage_label = "核验海尔政企 CRM 内部台账"
        return self._upsert_step(key, "crm", "running", f"正在核验海尔政企 CRM {label}（{target}）…")

    def _finish_crm_step(self, key: str, target: str, count: int | None) -> bool:
        """按查询维度分别累计实际返回的行数，同一工具的多个事件只计一次。"""
        customer_query = key in self._crm_customer_keys
        if key not in self._counted_done_keys:
            self._counted_done_keys.add(key)
            self.crm_query_count += 1
            if count and count > 0:
                if customer_query:
                    self.crm_customer_total += count
                else:
                    self.crm_record_total += count
        if count is None:
            return self._upsert_step(key, "crm", "done", f"已完成海尔政企 CRM 内部台账数据核验（{target}）")
        label = "客户档案" if customer_query else "商机记录"
        outcome = f"调取到 {count} 条{label}" if count else "台账暂无匹配记录"
        return self._upsert_step(key, "crm", "done", f"已核验海尔政企 CRM 内部台账（{target}） → {outcome}")

    def ingest_tool_start(self, tool_name: str, args: Any, *, tool_call_id: str | None = None) -> bool:
        """记录工具调用开始事件，转换为面向业务人员的『正在核验…』步骤。"""
        name = (tool_name or "").strip()
        if not name or name == "ask_clarification":
            return False

        self._has_started_tools = True
        changed = self._complete_init_step_if_running()
        args_map = _parse_json_dict(args)

        if name in {"opportunity_mcp_query", "opportunity_mcp_list_tools"} or "mcp" in name.lower():
            existing_open = self._find_open_key("crm", tool_call_id)
            if existing_open and not tool_call_id:
                return changed
            key = self._next_key("crm", tool_call_id)
            target = (
                "内部台账服务连通性校验"
                if name == "opportunity_mcp_list_tools"
                else describe_crm_query_target(args_map)
            )
            return self._start_crm_step(key, target, args_map.get("tool_name")) or changed

        if name in {"web_search", "cn_web_search_tool"}:
            existing_open = self._find_open_key("search", tool_call_id)
            if existing_open and not tool_call_id:
                return changed
            key = self._next_key("search", tool_call_id)
            raw_q = str(args_map.get("query") or "")
            short_q = _clean_business_text(raw_q, max_chars=34) or "目标客户公开动态"
            dim = classify_intel_dimension(raw_q)
            self._record_dimension(dim)
            self._search_queries_by_key[key] = (dim, short_q)
            self.stage_label = f"检索五维公开情报 · {dim}"
            if self._upsert_step(key, "search", "running", f"正在检索【{dim}】公开情报：「{short_q}」…"):
                changed = True
            return changed

        if name in {"web_fetch", "cn_web_fetch_tool"}:
            existing_open = self._find_open_key("fetch", tool_call_id)
            if existing_open and not tool_call_id:
                return changed
            key = self._next_key("fetch", tool_call_id)
            raw_url = str(args_map.get("url") or "")
            source_label, _ = resolve_chinese_source_label(raw_url)
            self._fetch_sources_by_key[key] = source_label
            self.stage_label = "精读权威信源原文"
            if self._upsert_step(key, "fetch", "running", f"正在精读公开信源原文（{source_label}）…"):
                changed = True
            return changed

        if name in {"read_file", "read_file_tool", "ls", "glob", "grep"}:
            # 规范与词库加载合并为单条业务准备步骤，不暴露服务器沙箱路径
            self.stage_label = "加载战略商机研判标准"
            if self._upsert_step(
                "skill_spec",
                "spec",
                "done",
                "已加载海尔战略商机五维研判标准与权威信源评级规范",
            ):
                changed = True
            return changed

        return changed

    def ingest_tool_end(
        self,
        tool_name: str,
        raw_content: Any = None,
        *,
        tool_call_id: str | None = None,
        is_error: bool = False,
    ) -> bool:
        """记录工具调用返回结果，将对应的『正在核验…』步骤原地升级为『已完成』业务结论。"""
        name = (tool_name or "").strip()
        if not name or name == "ask_clarification":
            return False

        text_content = "" if raw_content is None else str(raw_content)

        if name in {"opportunity_mcp_query", "opportunity_mcp_list_tools"} or "mcp" in name.lower():
            key = self._find_open_key("crm", tool_call_id) or self._next_key("crm", tool_call_id)
            # 若 [mcp] 子事件已经将该步骤标记为完成，则不覆盖更精细的条数结论
            idx = self._step_index_by_key.get(key)
            if idx is not None and self.steps[idx].status != "running":
                return False
            target = self._crm_targets_by_key.get(key, "目标客户商机底数")
            # 正常档案中的信用代码可能含 401 或 403，只在明确的错误响应内判断鉴权状态。
            if is_error or text_content.lstrip().startswith(("⚠", "🔐", "⛔", "HTTP 401", "HTTP 403", "未认证")):
                if "403" in text_content or "无权" in text_content or "权限" in text_content:
                    return self._upsert_step(
                        key,
                        "crm",
                        "warn",
                        f"当前账号暂无该项政企 CRM 数据的查看权限（{target}），将按规范标注线下核实",
                    )
                if "401" in text_content or "未认证" in text_content or "过期" in text_content or "登录" in text_content:
                    return self._upsert_step(
                        key,
                        "crm",
                        "warn",
                        "您的海尔登录凭证待更新，请完成专属认证后自动继续核验",
                    )
                return self._upsert_step(key, "crm", "warn", f"政企 CRM 查询未完成（{target}），请核实查询条件或服务状态")

            if name == "opportunity_mcp_list_tools":
                return self._upsert_step(key, "crm", "done", "已完成海尔政企 CRM 内部台账接口连通核验")
            return self._finish_crm_step(key, target, _estimate_crm_records_from_text(text_content))

        if name in {"web_search", "cn_web_search_tool"}:
            key = self._find_open_key("search", tool_call_id) or self._next_key("search", tool_call_id)
            idx = self._step_index_by_key.get(key)
            if idx is not None and self.steps[idx].status != "running":
                return False
            parsed = _parse_json_dict(text_content)
            raw_q = str(parsed.get("query") or "")
            dim, short_q = self._search_queries_by_key.get(
                key,
                (classify_intel_dimension(raw_q), _clean_business_text(raw_q, max_chars=34) or "目标客户公开动态"),
            )
            self._record_dimension(dim)
            results = parsed.get("results") if isinstance(parsed.get("results"), list) else []
            kept = parsed.get("total_results") if isinstance(parsed.get("total_results"), int) else (len(results) if results else None)
            src_candidates = [
                str(r.get("source_name") or r.get("domain") or r.get("url") or "")
                for r in results
                if isinstance(r, Mapping)
            ]
            named_sources = summarize_chinese_sources(src_candidates, max_items=3)
            for s in named_sources:
                self._record_source(s)

            if key not in self._counted_done_keys:
                self._counted_done_keys.add(key)
                self.search_round_count += 1
                if isinstance(kept, int) and kept > 0:
                    self.search_hit_total += kept

            if is_error or parsed.get("error"):
                return self._upsert_step(
                    key,
                    "search",
                    "info",
                    f"已检索【{dim}】：「{short_q}」 → 部分公开渠道网络波动，已切换备用信源",
                )
            if kept == 0:
                return self._upsert_step(
                    key,
                    "search",
                    "info",
                    f"已检索【{dim}】：「{short_q}」 → 公开渠道暂未见确切披露",
                )
            if isinstance(kept, int) and kept > 0:
                src_clause = f"（涵盖{'、'.join(named_sources)}等）" if named_sources else ""
                return self._upsert_step(
                    key,
                    "search",
                    "done",
                    f"已检索【{dim}】：「{short_q}」 → 筛选出 {kept} 条公开线索{src_clause}",
                )
            return self._upsert_step(key, "search", "done", f"已完成【{dim}】公开情报检索：「{short_q}」")

        if name in {"web_fetch", "cn_web_fetch_tool"}:
            key = self._find_open_key("fetch", tool_call_id) or self._next_key("fetch", tool_call_id)
            idx = self._step_index_by_key.get(key)
            if idx is not None and self.steps[idx].status != "running":
                return False
            source_label = self._fetch_sources_by_key.get(key, "国内公开信源")
            if is_error or text_content.lstrip().startswith(("错误：", "Error:")):
                return self._upsert_step(
                    key,
                    "fetch",
                    "info",
                    f"目标页面暂不可直读（{source_label}），已自动切换其他公开信源交叉核实",
                )
            src_m = _ARTICLE_HEADER_SOURCE_RE.search(text_content[:300])
            cred_m = _ARTICLE_HEADER_CRED_RE.search(text_content[:300])
            title_m = _ARTICLE_HEADER_TITLE_RE.search(text_content[:400])
            if src_m:
                source_label = _concise_source_label(src_m.group(1)) or source_label
            cred = cred_m.group(1) if cred_m else ""
            title = _clean_business_text(title_m.group(1), max_chars=36) if title_m else ""
            if title in {"(未标注标题)", "未标注标题"}:
                title = ""

            if key not in self._counted_done_keys:
                self._counted_done_keys.add(key)
                self.fetched_article_count += 1
                self._record_source(source_label)

            cred_badge = "｜高可信度" if cred == "高" else ""
            title_clause = f"：《{title}》" if title else ""
            return self._upsert_step(
                key,
                "fetch",
                "done",
                f"已精读核验原文（{source_label}{cred_badge}）{title_clause}",
            )

        if name in {"read_file", "read_file_tool", "ls", "glob", "grep"}:
            if is_error or "数据源屏蔽" in text_content:
                return self._upsert_step(
                    "guard_upload",
                    "guard",
                    "info",
                    "已按合规规则忽略本地上传附件，确保事实仅源自政企 CRM 与权威公开渠道",
                )
            return self._upsert_step(
                "skill_spec",
                "spec",
                "done",
                "已加载海尔战略商机五维研判标准与权威信源评级规范",
            )

        return False

    def ingest_live_log_event(self, event: Any) -> bool:
        """消费来自 :class:`ThreadExecutionLogBus` 的真实运行事件并转换为聚合后的业务进度步骤。"""
        if event is None:
            return False

        if isinstance(event, str):
            # 纯文本自定义消息：清洗技术标签后作为一般提示步骤
            cleaned = re.sub(r"^\[\d{2}:\d{2}:\d{2}\]\s*", "", event.strip())
            cleaned = re.sub(r"^\[[A-Za-z0-9_.-]+\]\s*", "", cleaned)
            if not cleaned:
                return False
            return self._upsert_step(self._next_key("note"), "note", "info", cleaned)

        tag = str((event.get("tag") if isinstance(event, Mapping) else getattr(event, "tag", "")) or "").strip().lower()
        msg = str((event.get("message") if isinstance(event, Mapping) else getattr(event, "message", "")) or "").strip()
        tool_call_id = (
            event.get("tool_call_id") if isinstance(event, Mapping) else getattr(event, "tool_call_id", None)
        )
        tool_name = event.get("tool_name") if isinstance(event, Mapping) else getattr(event, "tool_name", None)
        phase = event.get("phase") if isinstance(event, Mapping) else getattr(event, "phase", None)
        raw_meta = event.get("meta") if isinstance(event, Mapping) else getattr(event, "meta", None)
        meta = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}

        # 1. 数据合规护栏事件
        if tag == "guard":
            return self._upsert_step(
                "guard_upload",
                "guard",
                "info",
                "已启用数据合规保护：自动忽略会话本地附件，仅采信政企 CRM 台账与权威公开信源",
            )

        # 2. 智能体收敛合成阶段事件（隐藏底层重试/阈值技术术语）
        if tag == "agent":
            if any(k in msg for k in ("收敛", "报告生成", "报告合成", "四模块")):
                self._in_synthesis = True
                self.stage_label = "撰写四模块战略商机研判报告"
                changed = self._complete_init_step_if_running()
                if self._upsert_step(
                    "synthesis",
                    "synthesis",
                    "running",
                    "内外部事实交叉核验完毕，正在撰写四模块战略商机研判报告…",
                ):
                    changed = True
                return changed
            return False

        # 3. 模型规划与推理事件（仅在首轮规划、最终报告撰写或异常时更新阶段，彻底消除中间轮次刷屏）
        if tag == "llm":
            if "模型调用异常" in msg or meta.get("status") == "error":
                self.stage_label = "模型网关连接重试中"
                return self._upsert_step("llm_err", "llm", "warn", "智能研判模型服务响应波动，正在尝试恢复连接…")
            if msg.startswith("请求模型"):
                if not self._has_started_tools and not self._in_synthesis:
                    self.stage_label = "解析研判需求并规划核验路径"
                    return self._upsert_step(
                        "init",
                        "init",
                        "running",
                        "正在解析目标客户与商机诉求，规划内外部数据核验路径…",
                    )
                if meta.get("tools_locked") or "可用工具=0个" in msg:
                    self._in_synthesis = True
                    self.stage_label = "撰写四模块战略商机研判报告"
                    return self._upsert_step(
                        "synthesis",
                        "synthesis",
                        "running",
                        "已完成多源数据交叉比对，正在组织生成四模块研判报告…",
                    )
                return False
            if msg.startswith("响应模型"):
                if "触发工具调用=" in msg:
                    return self._complete_init_step_if_running()
                if "输出文本=" in msg and not msg.startswith("响应模型 ") or ("输出文本=" in msg and "输出文本=0字符" not in msg):
                    changed = self._complete_init_step_if_running()
                    syn_idx = self._step_index_by_key.get("synthesis")
                    if syn_idx is not None and self.steps[syn_idx].status == "running":
                        if self._upsert_step("synthesis", "synthesis", "done", "已完成四模块战略商机研判报告撰写"):
                            changed = True
                    return changed
            return False

        # 4. 通用工具包装事件 [tool]
        if tag == "tool":
            t_name = str(tool_name or "")
            if phase == "start" or msg.startswith("调用 "):
                call_m = _TOOL_CALL_RE.match(msg)
                if not t_name and call_m:
                    t_name = call_m.group(1)
                args_payload = meta.get("args") if "args" in meta else (call_m.group(2) if call_m else "{}")
                return self.ingest_tool_start(t_name, args_payload, tool_call_id=tool_call_id)
            if phase == "end" or msg.startswith(("返回 ", "异常 ", "失败 ")):
                ret_m = _TOOL_RET_RE.match(msg)
                if not t_name and ret_m:
                    t_name = ret_m.group(2)
                is_err = bool(meta.get("is_error")) or msg.startswith(("异常 ", "失败 ")) or "状态=error" in msg
                snippet = meta.get("preview") or (ret_m.group(3) if ret_m else msg)
                return self.ingest_tool_end(t_name, snippet, tool_call_id=tool_call_id, is_error=is_err)
            return False

        # 5. 海尔政企 CRM-MCP 子事件 [mcp]（屏蔽底层 POST/initialize/tools/list 握手噪音，提取真实命中记录条数）
        if tag == "mcp":
            remote_tool = meta.get("tool_name")
            key = self._find_open_key("crm", tool_call_id)
            # 两类查询可并行返回。没有调用 ID 的子事件优先匹配同一维度，避免交叉记账。
            if not tool_call_id and remote_tool in (CUSTOMER_DETAILS_TOOL, OPPORTUNITY_DETAILS_TOOL):
                for candidate in self._open_step_keys_by_kind.get("crm", []):
                    if (candidate in self._crm_customer_keys) == (remote_tool == CUSTOMER_DETAILS_TOOL):
                        key = candidate
                        break
            if msg.startswith("连接 POST ") or msg.startswith("响应 tools/list"):
                if key is None:
                    key = self._next_key("crm")
                    self._has_started_tools = True
                    self._complete_init_step_if_running()
                    return self._start_crm_step(key, describe_crm_query_target(meta), remote_tool)
                return False

            if msg.startswith("发现远端工具="):
                if key is not None and meta:
                    enriched_target = describe_crm_query_target(meta)
                    if remote_tool == CUSTOMER_DETAILS_TOOL or (enriched_target != "目标客户商机底数" and self._crm_targets_by_key.get(key) == "目标客户商机底数"):
                        return self._start_crm_step(key, enriched_target, remote_tool)
                return False

            key = key or self._next_key("crm", tool_call_id)
            if remote_tool == CUSTOMER_DETAILS_TOOL:
                self._crm_customer_keys.add(key)
            target = (
                describe_crm_query_target(meta)
                if meta and describe_crm_query_target(meta) != "目标客户商机底数"
                else self._crm_targets_by_key.get(key, "目标客户商机底数")
            )
            self._crm_targets_by_key[key] = target
            self._has_started_tools = True
            self._complete_init_step_if_running()

            status_code = meta.get("status_code")
            if status_code == 401 or "HTTP 401" in msg or "UNAUTHORIZED/401" in msg or "未找到当前发言人有效内存凭证" in msg:
                return self._upsert_step(
                    key,
                    "crm",
                    "warn",
                    "您的海尔单点登录凭证待更新，请完成专属认证后自动继续核验",
                )
            if status_code == 403 or "HTTP 403" in msg or "FORBIDDEN/403" in msg or "权限不足" in msg:
                return self._upsert_step(
                    key,
                    "crm",
                    "warn",
                    f"当前账号暂无该项政企 CRM 数据的查看权限（{target}），将按规范标注线下核实",
                )
            if "状态=error" in msg or "传输异常" in msg or "参数映射错误" in msg or meta.get("is_error"):
                return self._upsert_step(
                    key,
                    "crm",
                    "warn",
                    f"政企 CRM 台账服务暂时连接受限（{target}），报告将如实标注线下核实",
                )

            rec_count = meta.get("record_count")
            if not isinstance(rec_count, int):
                rec_m = _MCP_RECORDS_RE.search(msg)
                rec_count = int(rec_m.group(1)) if rec_m else None

            return self._finish_crm_step(key, target, rec_count)

        # 6. 国内多引擎公开检索子事件 [cn_search]（完全折叠单搜索引擎请求与验证码跳过，仅在聚合过滤完成时更新业务结果）
        if tag == "cn_search":
            if msg.startswith("请求 ") and "过滤完成" not in msg:
                # 若外层尚未登记 search 步骤（如直接单元测试调用 search_cn_web），则创建一条进行中步骤
                if self._find_open_key("search") is None:
                    raw_q = str(meta.get("query") or "")
                    q_m = re.search(r"[?&](?:q|wd)=([^&\s]+)", msg)
                    if not raw_q and q_m:
                        from urllib.parse import unquote

                        raw_q = unquote(q_m.group(1))
                    dim = classify_intel_dimension(raw_q)
                    short_q = _clean_business_text(raw_q, max_chars=34) or "目标客户公开动态"
                    key = self._next_key("search")
                    self._record_dimension(dim)
                    self._search_queries_by_key[key] = (dim, short_q)
                    self._has_started_tools = True
                    self._complete_init_step_if_running()
                    self.stage_label = f"检索五维公开情报 · {dim}"
                    return self._upsert_step(key, "search", "running", f"正在检索【{dim}】公开情报：「{short_q}」…")
                return False

            if "过滤完成" in msg or meta.get("kind") == "cn_search_summary":
                key = self._find_open_key("search") or self._next_key("search")
                raw_q = str(meta.get("query") or "")
                dim, short_q = self._search_queries_by_key.get(
                    key,
                    (
                        classify_intel_dimension(raw_q),
                        _clean_business_text(raw_q, max_chars=34) or "目标客户公开动态",
                    ),
                )
                self._record_dimension(dim)
                self._has_started_tools = True
                self._complete_init_step_if_running()

                kept = meta.get("kept_count")
                if not isinstance(kept, int):
                    km = _CN_SEARCH_KEPT_RE.search(msg)
                    kept = int(km.group(1)) if km else 0

                raw_sources: list[str] = []
                if isinstance(meta.get("sources"), list):
                    raw_sources.extend(str(x) for x in meta["sources"])
                else:
                    dm = _CN_SEARCH_DOMAINS_RE.search(msg)
                    if dm and dm.group(1).strip():
                        raw_sources.extend(part.strip() for part in dm.group(1).split(",") if part.strip())

                named_sources = summarize_chinese_sources(raw_sources, max_items=3)
                for s in named_sources:
                    self._record_source(s)

                if key not in self._counted_done_keys:
                    self._counted_done_keys.add(key)
                    self.search_round_count += 1
                    if kept > 0:
                        self.search_hit_total += kept

                if kept <= 0:
                    return self._upsert_step(
                        key,
                        "search",
                        "info",
                        f"已检索【{dim}】：「{short_q}」 → 公开渠道暂未见确切披露",
                    )
                src_clause = f"（涵盖{'、'.join(named_sources)}等）" if named_sources else ""
                return self._upsert_step(
                    key,
                    "search",
                    "done",
                    f"已检索【{dim}】：「{short_q}」 → 筛选出 {kept} 条公开线索{src_clause}",
                )
            return False

        # 7. 国内权威网页正文精读子事件 [cn_fetch]（隐藏重定向、字节数与字符编码，展示中文权威渠道名与文章标题）
        if tag == "cn_fetch":
            if "重定向至" in msg:
                return False

            raw_url = str(meta.get("url") or "")
            if not raw_url:
                fm = _CN_FETCH_URL_RE.match(msg)
                if fm:
                    raw_url = fm.group(1)

            key = self._find_open_key("fetch") or self._next_key("fetch")
            raw_title = _clean_business_text(meta.get("title") or "", max_chars=36)
            if raw_title in {"(未标注标题)", "未标注标题"}:
                raw_title = ""

            if isinstance(meta.get("source_name"), str) and meta["source_name"].strip():
                source_label = _concise_source_label(meta["source_name"])
                cred = str(meta.get("credibility") or "")
            elif raw_url:
                source_label, cred = resolve_chinese_source_label(raw_url, raw_title)
            else:
                source_label, cred = (self._fetch_sources_by_key.get(key, "国内公开信源"), "")

            self._has_started_tools = True
            self._complete_init_step_if_running()

            is_ok = meta.get("ok") if isinstance(meta.get("ok"), bool) else ("提取正文=" in msg and "HTTP 2" in msg)
            if not is_ok:
                return self._upsert_step(
                    key,
                    "fetch",
                    "info",
                    f"目标页面暂不可直读（{source_label}），已自动切换其他公开信源交叉核实",
                )

            if key not in self._counted_done_keys:
                self._counted_done_keys.add(key)
                self.fetched_article_count += 1
                self._record_source(source_label)

            cred_badge = "｜高可信度" if cred == "高" else ""
            title_clause = f"：《{raw_title}》" if raw_title else ""
            return self._upsert_step(
                key,
                "fetch",
                "done",
                f"已精读核验原文（{source_label}{cred_badge}）{title_clause}",
            )

        return False

    @staticmethod
    def _status_icon(status: Literal["running", "done", "info", "warn"]) -> str:
        if status == "done":
            return "✅"
        if status == "running":
            return "🔄"
        if status == "warn":
            return "⚠️"
        return "ℹ️"

    def _build_compact_verification_clause(self) -> str:
        clauses: list[str] = []
        if self.crm_query_count > 0:
            if self.crm_customer_total > 0:
                clauses.append(f"已核验政企 CRM 客户档案 {self.crm_customer_total} 条")
            if self.crm_record_total > 0:
                clauses.append(f"已核验政企 CRM 商机 {self.crm_record_total} 条")
            elif not self.crm_customer_total:
                clauses.append("已完成政企 CRM 台账核验")
        if self.search_round_count > 0:
            clauses.append(f"检索五维公开情报 {self.search_round_count} 轮")
        if self.fetched_article_count > 0:
            clauses.append(f"精读权威原文 {self.fetched_article_count} 篇")
        return "、".join(clauses) if clauses else "已完成多源数据整理"

    def render_card_markdown(
        self,
        latest_text: str = "",
        *,
        elapsed_seconds: float = 0.0,
        max_visible_steps: int = BUSINESS_VISIBLE_MAX_STEPS,
    ) -> str:
        """渲染面向业务人员的飞书 Card 2.0 进度面板 Markdown（引用块自动编译为圆角标注容器，告别黑框代码终端）。"""
        elapsed_sec_int = max(1, int(round(elapsed_seconds))) if elapsed_seconds >= 0.5 else 0
        time_clause = f" · 已用时 {elapsed_sec_int}s" if elapsed_sec_int > 0 else ""

        if latest_text:
            verified_clause = self._build_compact_verification_clause()
            banner = f"> 🔄 **正在实时生成研判报告**（{verified_clause}{time_clause}）"
            return f"{banner}\n\n---\n\n{latest_text} ▉"

        visible = self.steps[-max(1, max_visible_steps) :]
        lines = [f"> 📊 **智能研判核验进度**（当前阶段：{self.stage_label}{time_clause}）"]
        for item in visible:
            icon = self._status_icon(item.status)
            lines.append(f"> - {icon} {item.text}")
        return "\n".join(lines)

    def build_final_summary_line(self, *, elapsed_seconds: float) -> str:
        """构建终版报告底部的业务数据核验背书摘要（替代原『共输出 N 条真实执行日志』技术文案）。"""
        elapsed_f = round(max(0.1, elapsed_seconds), 1)
        parts: list[str] = []

        if self.crm_query_count > 0:
            if self.crm_customer_total > 0:
                parts.append(f"已核验政企 CRM 客户档案 **{self.crm_customer_total}** 条")
            if self.crm_record_total > 0:
                parts.append(f"已核验政企 CRM 内部商机 **{self.crm_record_total}** 条")
            elif not self.crm_customer_total:
                parts.append("已完成政企 CRM 内部台账核查")

        if self.search_round_count > 0:
            parts.append(f"交叉检索五维公开情报 **{self.search_round_count}** 轮")

        if self.fetched_article_count > 0:
            top_srcs = self.verified_sources[:3]
            src_note = f"（涵盖{'、'.join(top_srcs)}等）" if top_srcs else ""
            parts.append(f"精读权威信源原文 **{self.fetched_article_count}** 篇{src_note}")
        elif self.verified_sources:
            top_srcs = self.verified_sources[:3]
            parts.append(f"覆盖{'、'.join(top_srcs)}等权威公开渠道")

        if not parts:
            parts.append("已基于当前话题核验上下文完成综合研判")

        parts.append(f"总耗时 **{elapsed_f:.1f}s**")
        return f"> 📌 **本次研判数据核验摘要**：{' ｜ '.join(parts)}"


def _estimate_crm_records_from_text(text: str) -> int | None:
    """从 CRM 工具返回文本中提取真实记录条数（无把握时返回 ``None``，绝不虚构）。"""
    if not text:
        return None
    m = re.search(r"共\s*(\d+)\s*条|记录[=：:]\s*(\d+)\s*条?", text)
    if m:
        val = m.group(1) or m.group(2)
        return int(val) if val is not None else None
    # 工具回执可能带快照标题。超长客户页按压缩前的行数计，避免只统计保留的样本。
    if text.startswith("【政企CRM-MCP"):
        text = text.partition("\n")[2]
    parsed = _parse_json_dict(text)
    if parsed:
        summary = parsed.get("pageSummary")
        if isinstance(summary, Mapping) and isinstance(summary.get("returnedRows"), int):
            return summary["returnedRows"]
        for list_key in ("records", "data", "list", "items", "opportunities"):
            sub = parsed.get(list_key)
            if isinstance(sub, list):
                return len(sub)
            if isinstance(sub, Mapping):
                for inner_k in ("records", "list", "items", "rows"):
                    if isinstance(sub.get(inner_k), list):
                        return len(sub[inner_k])
    return None


def build_initial_business_progress_text() -> str:
    """构建飞书收到商机提问后首张进度卡片的业务友好型初始面板文本。"""
    return (
        "> 📊 **智能研判核验进度**（当前阶段：正在解析研判需求）\n"
        "> - 🔄 已接收商机研判请求，正在解析目标客户与核验范围…"
    )
