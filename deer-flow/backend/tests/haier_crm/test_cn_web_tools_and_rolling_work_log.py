"""验证套件 5：中国大陆境内直连公开情报检索/网页抓取（cn_web_tools）与飞书实时滚动工作日志校验。"""

from __future__ import annotations

import ipaddress
import json
import os
from typing import Any

import httpx
import pytest


class TestMainlandChinaWebSearchAndFetch:
    """验证 cn_web_search_tool 与 cn_web_fetch_tool 的海外站点拦截、防 SSRF、GBK/UTF-8 解码、权威排序与直连实测。"""

    @pytest.mark.parametrize(
        "blocked_url",
        [
            "https://en.wikipedia.org/wiki/Haier",
            "https://zh.wikipedia.org/wiki/Haier",
            "https://www.wikidata.org/wiki/Q12345",
            "https://www.reddit.com/r/technology/comments/abc",
            "https://www.bloomberg.com/news/articles/2026-12-01/sample",
            "https://www.reuters.com/world/china/sample",
            "https://www.nytimes.com/2026/12/01/business/sample.html",
            "https://www.wsj.com/articles/sample",
            "https://www.bbc.co.uk/news/world-asia-china",
            "https://r.jina.ai/https://www.gov.cn",
            "https://duckduckgo.com/?q=haier",
            "https://www.google.com/search?q=haier",
            "https://www.google.com.hk/search?q=haier",
            "https://www.youtube.com/watch?v=12345",
            "https://x.com/haier_official",
            "https://tw.yahoo.com/news/sample",
            "https://news.example.com.tw/article/1",
            "https://portal.example.hk/report",
            "https://corp.example.co.jp/ir",
            "https://media.example.co.uk/story",
            "https://agency.energy.gov/report",
        ],
    )
    def test_overseas_and_non_mainland_domains_are_strictly_blocked(self, blocked_url: str):
        from app.haier_crm.cn_web_tools import (
            fetch_cn_webpage,
            is_overseas_or_blocked_domain,
            validate_cn_public_fetch_target,
        )

        assert is_overseas_or_blocked_domain(blocked_url) is True, f"应当判定为受屏蔽海外/非大陆域名: {blocked_url}"
        err = validate_cn_public_fetch_target(blocked_url)
        assert err is not None and "海外网站" in err

        # fetch_cn_webpage 必须在发起任何网络请求前直接拦截
        transport = httpx.MockTransport(lambda req: pytest.fail(f"严禁向海外站点发起任何 HTTP 请求: {req.url}"))
        fetched = fetch_cn_webpage(blocked_url, transport=transport)
        assert "拦截海外网站" in fetched

    @pytest.mark.parametrize(
        "ssrf_url",
        [
            "http://127.0.0.1:8001/health",
            "http://localhost:8001/api/haier-auth/login",
            "http://10.138.20.55/internal",
            "http://172.16.10.5/admin",
            "http://192.168.110.190:8001/health",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.100.100.200/latest/meta-data/",
            "http://198.18.0.208/crm-mcp-server/mcp",
            "https://pregecrm.haier.net/crm-mcp-server/mcp",
            "https://iama.haier.net/api/oauth/token/code",
            "https://modelapi.haier.net/model/v1/models",
        ],
    )
    def test_ssrf_guard_blocks_loopback_intranet_cloud_metadata_and_internal_haier_net(self, ssrf_url: str):
        from app.haier_crm.cn_web_tools import fetch_cn_webpage, validate_cn_public_fetch_target

        err = validate_cn_public_fetch_target(ssrf_url)
        assert err is not None and "错误" in err

        transport = httpx.MockTransport(lambda req: pytest.fail(f"严禁向内网或海尔内部系统发起 SSRF 请求: {req.url}"))
        out = fetch_cn_webpage(ssrf_url, transport=transport)
        assert out.startswith("错误：")

    def test_ssrf_guard_blocks_dns_rebinding_and_malicious_redirect_hops(self):
        from app.haier_crm.cn_web_tools import fetch_cn_webpage

        # 1. 公开域名 DNS 重绑定到内网 10.0.0.8 时必须被拒绝
        rebind_out = fetch_cn_webpage(
            "https://news.example.com.cn/article/1",
            resolver=lambda host: [ipaddress.ip_address("10.0.0.8")],
            transport=httpx.MockTransport(lambda req: pytest.fail("DNS 重绑定到内网地址时不得发起连接")),
        )
        assert "SSRF" in rebind_out

        # 2. 首跳为合法国内公网站点，但 302 跳转到海外 wikipedia.org 或内网 127.0.0.1 时必须在第二跳拦截
        def public_resolver(host: str):
            """固定首跳解析结果，仅在模拟传输层校验重定向，不访问真实 DNS。"""
            return [ipaddress.ip_address("111.206.100.10")]

        def _redirect_to_overseas(request: httpx.Request) -> httpx.Response:
            if request.url.host == "portal.example.com.cn":
                return httpx.Response(302, headers={"Location": "https://en.wikipedia.org/wiki/Leak"})
            pytest.fail(f"重定向到海外域名时必须在跳转前阻断: {request.url}")

        hop_overseas = fetch_cn_webpage(
            "https://portal.example.com.cn/jump",
            resolver=public_resolver,
            transport=httpx.MockTransport(_redirect_to_overseas),
        )
        assert "拦截海外网站" in hop_overseas

        def _redirect_to_intranet(request: httpx.Request) -> httpx.Response:
            if request.url.host == "portal.example.com.cn":
                return httpx.Response(302, headers={"Location": "http://127.0.0.1:8001/health"})
            pytest.fail(f"重定向到回环地址时必须在跳转前阻断: {request.url}")

        hop_intranet = fetch_cn_webpage(
            "https://portal.example.com.cn/jump_local",
            resolver=public_resolver,
            transport=httpx.MockTransport(_redirect_to_intranet),
        )
        assert "SSRF" in hop_intranet

    def test_gbk_gb18030_and_utf8_smart_decoding_without_mojibake(self):
        from app.haier_crm.cn_web_tools import fetch_cn_webpage

        def public_resolver(host: str):
            """为编码测试提供稳定的域名解析结果，避免离线环境中等待 DNS。"""
            return [ipaddress.ip_address("123.125.114.144")]

        # 模拟常见国内政府/招投标老旧门户：HTTP 头误报 ISO-8859-1，但 HTML <meta charset="gb2312"> 实际采用 GBK/GB18030 编码
        gbk_html = (
            '<html><head><meta http-equiv="Content-Type" content="text/html; charset=gb2312">'
            "<title>山东省政府采购网-智慧园区节能改造招标公告</title></head>"
            "<body><div id='zoom'><p>采购人：山东重工集团有限公司</p>"
            "<p>预算金额：2850.00万元，项目阶段：公开招标公告发布。</p></div></body></html>"
        ).encode("gb18030")

        utf8_html = ('<html><head><meta charset="utf-8"><title>巨潮资讯网-年度数字化转型战略规划披露</title></head><body><article><p>公司本年度重点推进智慧楼宇与工业互联网产线升级。</p></article></body></html>').encode()

        def _charset_handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "www.ccgp-shandong.gov.cn":
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/html; charset=ISO-8859-1"},
                    content=gbk_html,
                )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                content=utf8_html,
            )

        transport = httpx.MockTransport(_charset_handler)

        gbk_extracted = fetch_cn_webpage(
            "http://www.ccgp-shandong.gov.cn/notice/20261214.html",
            resolver=public_resolver,
            transport=transport,
        )
        assert "山东省政府采购网-智慧园区节能改造招标公告" in gbk_extracted
        assert "山东重工集团有限公司" in gbk_extracted
        assert "2850.00万元" in gbk_extracted
        assert "来源渠道：" in gbk_extracted and "可信度参考：高" in gbk_extracted

        utf8_extracted = fetch_cn_webpage(
            "https://www.cninfo.com.cn/new/disclosure/detail?stockCode=000001",
            resolver=public_resolver,
            transport=transport,
        )
        assert "巨潮资讯网-年度数字化转型战略规划披露" in utf8_extracted
        assert "智慧楼宇与工业互联网产线升级" in utf8_extracted
        assert "巨潮资讯网" in utf8_extracted and "可信度参考：高" in utf8_extracted

    def test_authority_ranking_source_metadata_and_overseas_filtering_in_search(self):
        from app.haier_crm.cn_web_tools import cn_web_search_tool, set_cn_search_provider_override

        def _mock_mixed_candidates(query: str, cap: int) -> list[dict[str, Any]]:
            return [
                {
                    "title": "Wikipedia Overseas Entry",
                    "url": "https://en.wikipedia.org/wiki/Shandong_Heavy_Industry",
                    "content": "Should be stripped immediately",
                    "engine": "测试源",
                },
                {
                    "title": "普通门户转载资讯",
                    "url": "https://www.sohu.com/a/88990011",
                    "content": "一般商业门户报道内容",
                    "engine": "360搜索",
                },
                {
                    "title": "Internal Haier CRM Leak Attempt",
                    "url": "https://pregecrm.haier.net/internal/opp",
                    "content": "Should be stripped by internal domain filter",
                    "engine": "测试源",
                },
                {
                    "title": "山东重工智慧园区项目公开招标公告",
                    "url": "http://www.ccgp.gov.cn/cggg/zygg/gkzb/202612/t20261214_01.htm",
                    "content": "中国政府采购网官方公开招标公告",
                    "engine": "必应中国",
                },
                {
                    "title": "公司重大装备数字化投资公告",
                    "url": "http://www.cninfo.com.cn/new/disclosure/detail/20261214",
                    "content": "上市公司法定信息披露平台公告",
                    "engine": "360搜索",
                },
                {
                    "title": "山东省人民政府关于推进制造业数字化转型的意见",
                    "url": "http://www.shandong.gov.cn/art/2026/12/14/art_1001.html",
                    "content": "地方政府官方十四五产业政策文件",
                    "engine": "百度搜索",
                },
            ]

        set_cn_search_provider_override(_mock_mixed_candidates)
        raw_json = cn_web_search_tool.invoke({"query": "山东重工 招标公告 数字化转型"})
        payload = json.loads(raw_json)

        assert payload["region"] == "CN-Mainland"
        results = payload["results"]
        urls = [r["url"] for r in results]

        # 1. 海外域名与 *.haier.net 内部域名已被彻底剔除
        assert all("wikipedia.org" not in u and "haier.net" not in u for u in urls)
        assert len(results) == 4

        # 2. 中国政府采购网（ccgp.gov.cn）、巨潮资讯网（cninfo.com.cn）、地方政府官网（*.gov.cn）排在普通门户（sohu.com）之前
        top_three_domains = [r["domain"] for r in results[:3]]
        assert "www.ccgp.gov.cn" in top_three_domains
        assert "www.cninfo.com.cn" in top_three_domains
        assert "www.shandong.gov.cn" in top_three_domains
        assert results[-1]["domain"] == "www.sohu.com"

        # 3. 权威渠道均携带准确中文 source_name 与 credibility_hint
        assert results[0]["source_name"] == "中国政府采购网"
        assert results[0]["credibility_hint"] == "高"
        assert results[-1]["credibility_hint"] == "中"

    @pytest.mark.live
    @pytest.mark.skipif(os.getenv("DEER_FLOW_RUN_LIVE_TESTS") != "1" or bool(os.getenv("CI")), reason="在线测试仅供本机显式启用")
    def test_live_mainland_china_direct_search_smoke_trust_env_false(self, monkeypatch):
        """在线直连冒烟测试（trust_env=False）：验证在无代理直连模式下能够真实检索返回中国大陆境内网站且零海外站点。"""
        from app.haier_crm.cn_web_tools import (
            is_internal_restricted_domain,
            is_overseas_or_blocked_domain,
            search_cn_web,
            should_use_env_proxy_for_cn_web,
        )

        monkeypatch.delenv("HAIER_CN_WEB_USE_ENV_PROXY", raising=False)
        assert should_use_env_proxy_for_cn_web() is False

        live_payload = search_cn_web("海尔集团 智慧楼宇 招标", max_results=6)
        assert live_payload["region"] == "CN-Mainland"
        results = live_payload.get("results") or []
        assert len(results) >= 1, f"国内直连多引擎搜索应至少返回 1 条国内公开网页结果: {live_payload}"

        for item in results:
            assert item["url"].startswith(("http://", "https://"))
            assert is_overseas_or_blocked_domain(item["url"]) is False, f"实测结果中不应混入海外站点: {item}"
            assert is_internal_restricted_domain(item["url"]) is False
            assert item.get("source_name")
            assert item.get("credibility_hint") in {"高", "中"}


class TestFeishuRealTimeRollingWorkLog:
    """验证飞书卡片 100% 真实运行日志流式终端（零预设假阶段、```text 代码块、工具执行期子步骤实时推送、thread_id 隔离与脱敏）。"""

    def test_crm_progress_counts_customer_files_separately_from_opportunities(self):
        """同一轮先查档案再查商机，确认子事件与工具回执只记一次，摘要区分两类记录。"""
        from app.haier_crm.business_log import BusinessProgressTracker

        tracker = BusinessProgressTracker()
        tool = "opportunity_mcp_query"
        args = {"tool_name": "query_strategic_customer_details", "arguments": {"CUS_NAME": "甲公司"}}
        tracker.ingest_tool_start(tool, args, tool_call_id="customer")
        tracker.ingest_live_log_event({"tag": "mcp", "message": "响应 query_strategic_customer_details -> 状态=ok", "meta": {**args, "record_count": 2}})
        tracker.ingest_tool_end(tool, tool_call_id="customer")
        assert tracker.crm_record_total == 0
        assert tracker.crm_customer_total == 2
        assert "甲公司" in tracker.render_card_markdown()
        tracker.ingest_tool_start(tool, {"tool_name": "query_opportunity_details"}, tool_call_id="opportunity")
        tracker.ingest_tool_end(tool, '{"items":[{},{},{}]}', tool_call_id="opportunity")
        assert tracker.crm_query_count == 2
        assert tracker.crm_record_total == 3
        summary = tracker.build_final_summary_line(elapsed_seconds=1)
        assert "客户档案 **2** 条" in summary and "内部商机 **3** 条" in summary

        # 信用代码及返回行数里可能出现 401/403，这些数值不能触发登录或权限警告。
        tracker.ingest_tool_start(tool, args, tool_call_id="credit")
        tracker.ingest_tool_end(tool, '{"items":[{"CUS_UNIFORM_CREDIT":"91440101XXXXXXXXXX"}]}', tool_call_id="credit")
        tracker.ingest_live_log_event({"tag": "mcp", "message": "响应 query_strategic_customer_details -> 状态=ok 记录=403条", "meta": {**args, "record_count": 403}})
        assert tracker.crm_customer_total == 406

    def test_zero_canned_stage_templates_and_authentic_terminal_log_rendering_with_secret_redaction(self, monkeypatch):
        import re
        import uuid

        import app.channels.feishu_haier as feishu_haier_mod
        from app.channels.feishu_haier import (
            ROLLING_LOG_MAX_VISIBLE_LINES,
            ROLLING_LOG_STREAMING_VISIBLE_LINES,
            HaierRollingWorkLog,
            build_initial_rolling_work_log_text,
        )
        from app.haier_crm.live_log import LiveLogEvent

        from .conftest import make_test_jwt

        # 1. 严格断言所有预设阶段话术模板与假心跳函数均已彻底物理删除
        assert not hasattr(feishu_haier_mod, "_HEARTBEAT_STAGE_TEMPLATES")
        assert not hasattr(feishu_haier_mod, "ROLLING_LOG_HEARTBEAT_INTERVAL_SECONDS")
        assert not hasattr(HaierRollingWorkLog, "record_heartbeat")
        assert ROLLING_LOG_MAX_VISIBLE_LINES == 12
        assert ROLLING_LOG_STREAMING_VISIBLE_LINES == 5

        forbidden_canned_phrases = (
            "📖 正在读取商机研判技能规范",
            "🧠 正在深度交叉核验",
            "🧠 正在深度解析商机诉求",
            "📝 正在汇总多维事实依据",
        )

        init_biz_md = build_initial_rolling_work_log_text()
        assert "📊 **智能研判核验进度**" in init_biz_md
        assert "```text" not in init_biz_md
        for canned in forbidden_canned_phrases:
            assert canned not in init_biz_md

        # 验证可通过 style="technical" 显式切换技术排障终端视图
        init_tech_md = build_initial_rolling_work_log_text(style="technical")
        assert "🖥️ **Agent 实时运行日志**" in init_tech_md
        assert "```text\n" in init_tech_md and init_tech_md.endswith("\n```")
        assert re.search(r"\[\d{2}:\d{2}:\d{2}\] \[agent\]", init_tech_md) is not None

        synthetic_ai_key = f"sk-live-terminal-{uuid.uuid4().hex}"
        monkeypatch.setenv("AI_API_KEY", synthetic_ai_key)
        accidental_jwt = make_test_jwt(sub="H_TERM_REDACT_01")

        # A. 默认业务友好视图（style="business"）：彻底消除黑框代码终端、HTTP状态码、字符集、毫秒耗时与多引擎刷屏噪音
        biz_log = HaierRollingWorkLog(started_at=100.0)
        assert biz_log.style == "business"

        biz_log.ingest_live_log_event(
            LiveLogEvent(
                timestamp="[21:15:01]",
                tag="llm",
                message="请求模型 DeepSeek-V4-Flash (消息=3条, 可用工具=8个)",
                formatted="[21:15:01] [llm] 请求模型 DeepSeek-V4-Flash (消息=3条, 可用工具=8个)",
                seq=1,
                thread_id="df_t1",
            )
        )
        biz_log.ingest_live_log_event(
            LiveLogEvent(
                timestamp="[21:15:02]",
                tag="tool",
                message=f'调用 opportunity_mcp_query({{"customer_name":"山东重工","opportunity_id":"SJ2026098812","hdr":"Bearer {accidental_jwt}"}})',
                formatted="",
                seq=2,
                thread_id="df_t1",
                meta={"args": {"customer_name": "山东重工", "opportunity_id": "SJ2026098812", "hdr": f"Bearer {accidental_jwt}"}},
            )
        )
        assert biz_log.record_tool_call(
            "tc_crm_01",
            "opportunity_mcp_query",
            {"opportunity_id": "SJ2026098812"},
        ) is False

        biz_log.ingest_live_log_event(
            LiveLogEvent(
                timestamp="[21:15:03]",
                tag="mcp",
                message="响应 query_opportunity_details -> 状态=ok 字节=1842B 记录=5条 (168ms)",
                formatted="",
                seq=3,
                thread_id="df_t1",
                meta={"customer_name": "山东重工", "opportunity_id": "SJ2026098812", "record_count": 5},
            )
        )
        assert biz_log.record_tool_result(
            "tc_crm_01",
            "opportunity_mcp_query",
            f'{{"records":5,"snippet":"```injected```","secret":"{synthetic_ai_key}"}}',
        ) is True

        # 模拟一次五维公开情报检索（多个引擎并发请求 + 验证码跳过 + 过滤汇总 -> 在业务视图中必须折叠为单条清晰业务动作）
        biz_log.ingest_live_log_event(
            LiveLogEvent(
                timestamp="[21:15:05]",
                tag="tool",
                message='调用 web_search({"query":"山东重工 招标公告 中标"})',
                formatted="",
                seq=4,
                thread_id="df_t1",
                tool_call_id="tc_search_01",
                tool_name="web_search",
                phase="start",
                meta={"args": {"query": "山东重工 招标公告 中标"}},
            )
        )
        biz_log.ingest_live_log_event(
            LiveLogEvent(
                timestamp="[21:15:06]",
                tag="cn_search",
                message="请求 百度搜索 GET https://www.baidu.com/s?wd=山东重工 -> HTTP 200 触发安全验证页跳过 原始命中=0条 (110ms)",
                formatted="",
                seq=5,
                thread_id="df_t1",
            )
        )
        biz_log.ingest_live_log_event(
            LiveLogEvent(
                timestamp="[21:15:07]",
                tag="cn_search",
                message="过滤完成 -> 保留境内=8条 拦截海外=2条 域名=[ccgp.gov.cn, ggzy.gov.cn]",
                formatted="",
                seq=6,
                thread_id="df_t1",
                meta={
                    "kind": "cn_search_summary",
                    "query": "山东重工 招标公告 中标",
                    "kept_count": 8,
                    "sources": ["中国政府采购网", "全国公共资源交易平台"],
                },
            )
        )
        biz_log.ingest_live_log_event(
            LiveLogEvent(
                timestamp="[21:15:09]",
                tag="cn_fetch",
                message="GET http://www.ccgp.gov.cn/p1.htm -> HTTP 200 编码=GB18030 原始=16384B 提取正文=2048字符 (125ms)",
                formatted="",
                seq=7,
                thread_id="df_t1",
                meta={
                    "url": "http://www.ccgp.gov.cn/p1.htm",
                    "ok": True,
                    "source_name": "中国政府采购网",
                    "credibility": "高",
                    "title": "山东重工智慧园区项目公开招标公告",
                },
            )
        )

        biz_tool_md = biz_log.render_card_markdown("", now=115.0)
        assert "📊 **智能研判核验进度**" in biz_tool_md
        assert "已核验海尔政企 CRM 内部台账（客户：山东重工｜商机编号：SJ2026098812） → 调取到 5 条商机记录" in biz_tool_md
        assert "已检索【招投标标讯】：「山东重工 招标公告 中标」 → 筛选出 8 条公开线索（涵盖中国政府采购网、全国公共资源交易平台等）" in biz_tool_md
        assert "已精读核验原文（中国政府采购网｜高可信度）：《山东重工智慧园区项目公开招标公告》" in biz_tool_md
        # 严格校验技术黑话、单引擎跳过噪音与敏感密钥 100% 不暴露给业务人员
        for tech_noise in ("```text", "HTTP 200", "GB18030", "16384B", "168ms", "125ms", "触发安全验证页跳过", "[llm]", "[cn_fetch]"):
            assert tech_noise not in biz_tool_md, f"业务进度视图不应暴露底层技术术语 {tech_noise}: {biz_tool_md}"
        assert accidental_jwt not in biz_tool_md
        assert synthetic_ai_key not in biz_tool_md

        # 正文流式输出期：顶部自动折叠为单行生成状态条
        biz_stream_md = biz_log.render_card_markdown("### 1. 战略客户基本面画像\n山东重工集团核心业务稳健", now=118.4)
        assert "🔄 **正在实时生成研判报告**" in biz_stream_md
        assert "已核验政企 CRM 商机 5 条" in biz_stream_md
        assert biz_stream_md.endswith("▉")
        assert accidental_jwt not in biz_stream_md
        assert synthetic_ai_key not in biz_stream_md

        biz_summary = biz_log.build_final_summary(now=120.2)
        assert biz_summary is not None
        assert "本次研判数据核验摘要" in biz_summary["summary_line"]
        assert "已核验政企 CRM 内部商机 **5** 条" in biz_summary["summary_line"]
        assert "交叉检索五维公开情报 **1** 轮" in biz_summary["summary_line"]
        assert "精读权威信源原文 **1** 篇" in biz_summary["summary_line"]
        assert "中国政府采购网" in biz_summary["summary_line"]

        # B. 技术排障模式（HAIER_LIVE_LOG_STYLE=technical）：完整保留 12/5 行滚动终端代码块与技术统计
        work_log = HaierRollingWorkLog(started_at=100.0, style="technical")

        work_log.ingest_live_log_event(
            LiveLogEvent(
                timestamp="[21:15:01]",
                tag="llm",
                message="请求模型 DeepSeek-V4-Flash (消息=3条, 可用工具=8个)",
                formatted="[21:15:01] [llm] 请求模型 DeepSeek-V4-Flash (消息=3条, 可用工具=8个)",
                seq=1,
                thread_id="df_t1",
            )
        )
        work_log.ingest_live_log_event(
            LiveLogEvent(
                timestamp="[21:15:02]",
                tag="tool",
                message=f'调用 opportunity_mcp_query({{"opportunity_id":"SJ2026098812","hdr":"Bearer {accidental_jwt}"}})',
                formatted="",
                seq=2,
                thread_id="df_t1",
            )
        )
        assert work_log.record_tool_call(
            "tc_crm_01",
            "opportunity_mcp_query",
            {"opportunity_id": "SJ2026098812"},
        ) is False

        work_log.ingest_live_log_event(
            LiveLogEvent(
                timestamp="[21:15:03]",
                tag="mcp",
                message="响应 query_opportunity_details -> 状态=ok 字节=1842B 记录=2条 (168ms)",
                formatted="",
                seq=3,
                thread_id="df_t1",
            )
        )
        assert work_log.record_tool_result(
            "tc_crm_01",
            "opportunity_mcp_query",
            f'{{"records":2,"snippet":"```injected```","secret":"{synthetic_ai_key}"}}',
        ) is True

        for i in range(12):
            work_log.ingest_live_log_event(
                LiveLogEvent(
                    timestamp=f"[21:15:{10 + i:02d}]",
                    tag="cn_search" if i % 2 == 0 else "cn_fetch",
                    message=(
                        f"请求 360搜索 GET https://www.so.com/s?q=step{i} -> HTTP 200 原始命中={i + 3}条 ({95 + i}ms)"
                        if i % 2 == 0
                        else f"GET http://www.ccgp.gov.cn/p{i}.htm -> HTTP 200 编码=GB18030 原始=16384B 提取正文=2048字符 ({120 + i}ms)"
                    ),
                    formatted="",
                    seq=10 + i,
                    thread_id="df_t1",
                )
            )

        tool_phase_md = work_log.render_card_markdown("", now=115.0)
        assert tool_phase_md.startswith("🖥️ **Agent 实时运行日志**（已输出 ")
        assert tool_phase_md.count("```") == 2, f"终端日志代码块围栏必须严格成对闭合: {tool_phase_md}"
        code_body = tool_phase_md.split("```text\n", 1)[1].rsplit("\n```", 1)[0]
        visible_lines = code_body.splitlines()
        assert len(visible_lines) == 12, f"工具执行期应滚动展示最新 12 条真实日志，实际 {len(visible_lines)} 条"
        assert "HTTP 200" in code_body and "GB18030" in code_body and "ms)" in code_body
        assert accidental_jwt not in tool_phase_md
        assert synthetic_ai_key not in tool_phase_md
        for canned in forbidden_canned_phrases:
            assert canned not in tool_phase_md

        stream_phase_md = work_log.render_card_markdown("### 1. 战略客户基本面画像\n山东重工集团核心业务稳健", now=118.4)
        assert "🖥️ **Agent 实时运行日志**（已输出 " in stream_phase_md
        stream_code_body = stream_phase_md.split("```text\n", 1)[1].split("\n```\n\n---\n\n", 1)[0]
        assert len(stream_code_body.splitlines()) == 5
        assert stream_phase_md.endswith("▉")
        assert accidental_jwt not in stream_phase_md
        assert synthetic_ai_key not in stream_phase_md

        summary = work_log.build_final_summary(now=120.2)
        assert summary is not None
        assert summary["log_count"] >= 15
        assert "运行统计：共输出" in summary["summary_line"]
        assert "条真实执行日志" in summary["summary_line"]

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_real_substep_live_log_emissions_from_mcp_cn_search_cn_fetch_and_compliance_middleware(
        self,
        mock_haier_mcp_server,
    ):
        """实测验证 mcp_bridge、cn_web_tools 与 compliance_middleware 在运行期发射包含 HTTP 状态码、编码、字节数与毫秒耗时的真实日志。"""
        from dataclasses import dataclass, replace
        from types import SimpleNamespace

        from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

        from app.haier_crm import (
            HaierComplianceMiddleware,
            bind_feishu_open_id,
            bind_haier_thread_id,
            call_haier_crm_mcp,
            get_live_log_bus,
            get_token_vault,
        )
        from app.haier_crm.cn_web_tools import (
            fetch_cn_webpage,
            search_cn_web,
            set_cn_search_provider_override,
        )

        from .conftest import make_test_jwt

        @dataclass
        class _FakeModelRequest:
            messages: list[Any]
            system_message: Any
            tools: list[Any]
            model: Any
            runtime: Any

            def override(self, **kwargs: Any) -> _FakeModelRequest:
                return replace(self, **kwargs)

        user_jwt = make_test_jwt(sub="H_LIVE_EMITTER_01")
        get_token_vault().put("ou_emitter_user", user_jwt)
        mock_haier_mcp_server.register_user_token("ou_emitter_user", user_jwt)

        bus = get_live_log_bus()
        tid = "df_live_emitter_thread_01"
        queue = bus.subscribe(tid)

        try:
            with bind_haier_thread_id(tid), bind_feishu_open_id("ou_emitter_user"):
                # 1. 真实 Streamable-HTTP MCP 调用 -> 触发 [mcp] 握手、工具发现、远端调用与字节/记录数耗时日志
                mcp_res = await call_haier_crm_mcp(
                    opportunity_id="SJ2026098812",
                    mcp_url=mock_haier_mcp_server.url,
                )
                assert "SJ2026098812" in mcp_res

                # 2. 真实境内搜索过滤 -> 触发 [cn_search] 原始命中数、HTTP 200、保留境内与拦截海外统计日志
                set_cn_search_provider_override(
                    lambda q, cap: [
                        {
                            "title": "山东重工智慧园区项目公开招标公告",
                            "url": "http://www.ccgp.gov.cn/cggg/20261214.htm",
                            "content": "官方公开招标公告",
                            "engine": "必应中国",
                        },
                        {
                            "title": "Overseas Blocked Result",
                            "url": "https://en.wikipedia.org/wiki/Leak",
                            "content": "Blocked overseas",
                            "engine": "测试源",
                        },
                    ]
                )
                try:
                    search_out = search_cn_web("山东重工 招标")
                    assert search_out["total_results"] == 1
                finally:
                    set_cn_search_provider_override(None)

                # 3. 真实网页抓取 -> 触发 [cn_fetch] URL、HTTP 200、GB18030 编码、原始字节数、提取字符数与 ms 耗时日志
                gbk_page = (
                    '<html><head><meta charset="gb2312"><title>中国政府采购网-公开招标</title></head>'
                    "<body><main><p>采购项目：智慧楼宇集采，预算 1980 万元。</p></main></body></html>"
                ).encode("gb18030")
                fetch_out = fetch_cn_webpage(
                    "http://www.ccgp.gov.cn/cggg/20261214.htm",
                    resolver=lambda host: [ipaddress.ip_address("111.206.100.10")],
                    transport=httpx.MockTransport(
                        lambda req: httpx.Response(200, headers={"Content-Type": "text/html"}, content=gbk_page)
                    ),
                )
                assert "智慧楼宇集采" in fetch_out

            # 4. HaierComplianceMiddleware 模型与工具包装 -> 通过 runtime.config 绑定 thread_id 并触发 [llm] 与 [tool] 真实耗时日志
            mw = HaierComplianceMiddleware()
            fake_runtime = SimpleNamespace(config={"configurable": {"thread_id": tid}}, context={"thread_id": tid})
            fake_model_req = _FakeModelRequest(
                messages=[HumanMessage(content="分析商机 SJ2026098812")],
                system_message=None,
                tools=[SimpleNamespace(name="opportunity_mcp_query"), SimpleNamespace(name="web_search")],
                model=SimpleNamespace(model_name="DeepSeek-V4-Flash"),
                runtime=fake_runtime,
            )

            async def _fake_model_handler(req):
                return AIMessage(
                    content="",
                    tool_calls=[{"id": "tc_1", "name": "web_search", "args": {"query": "山东重工 招标"}, "type": "tool_call"}],
                )

            await mw.awrap_model_call(fake_model_req, _fake_model_handler)

            fake_tool_req = SimpleNamespace(
                tool_call={"id": "tc_1", "name": "web_search", "args": {"query": "山东重工 招标"}},
                runtime=fake_runtime,
            )

            async def _fake_tool_handler(req):
                return ToolMessage(content='{"total_results":3,"region":"CN-Mainland"}', tool_call_id="tc_1", name="web_search")

            await mw.awrap_tool_call(fake_tool_req, _fake_tool_handler)

            emitted: list[Any] = []
            while not queue.empty():
                emitted.append(queue.get_nowait())
        finally:
            bus.unsubscribe(tid, queue)

        tags = [e.tag for e in emitted]
        joined_logs = "\n".join(e.formatted for e in emitted)

        assert "mcp" in tags, f"缺少真实 [mcp] 日志: {joined_logs}"
        assert "cn_search" in tags, f"缺少真实 [cn_search] 日志: {joined_logs}"
        assert "cn_fetch" in tags, f"缺少真实 [cn_fetch] 日志: {joined_logs}"
        assert "llm" in tags, f"缺少真实 [llm] 日志: {joined_logs}"
        assert "tool" in tags, f"缺少真实 [tool] 日志: {joined_logs}"

        assert "initialize + tools/list" in joined_logs
        assert "query_opportunity" in joined_logs
        assert "保留境内=1条 拦截海外=1条" in joined_logs
        assert "HTTP 200" in joined_logs
        assert "GB18030" in joined_logs
        assert "DeepSeek-V4-Flash" in joined_logs
        assert "ms)" in joined_logs
        assert user_jwt not in joined_logs

    @pytest.mark.asyncio
    async def test_true_mid_tool_live_streaming_and_concurrent_thread_isolation_to_feishu_cards(
        self,
        tmp_path,
        monkeypatch,
    ):
        """端到端证明：工具尚未返回前发射的多条子步骤日志可实时流式 PATCH 到飞书卡片，且并发双会话按 thread_id 严格隔离零串台。"""
        import asyncio
        import contextvars
        from concurrent.futures import ThreadPoolExecutor
        from types import SimpleNamespace

        import app.channels.feishu_haier as feishu_haier_mod
        import app.channels.manager as manager_mod
        from app.channels.manager import ChannelManager
        from app.haier_crm import bind_haier_thread_id, get_live_log_bus, get_token_vault

        from .conftest import create_feishu_harness, make_feishu_message_event, make_test_jwt

        monkeypatch.setattr(feishu_haier_mod, "ROLLING_LOG_PATCH_MIN_INTERVAL_SECONDS", 0.02)
        monkeypatch.setattr(manager_mod, "STREAM_UPDATE_MIN_INTERVAL_SECONDS", 0.02)

        user_jwt = make_test_jwt(sub="H_CONCURRENT_STREAM")
        leaked_substep_jwt = make_test_jwt(sub="H_MID_TOOL_SECRET")
        get_token_vault().put("ou_stream_am", user_jwt)

        alpha_report = (
            "### 1. 战略客户基本面画像\n山东重工集团经营稳健。\n\n"
            "> **口径说明：** 来自政企CRM-MCP（数据快照 2026-12-14）。\n\n"
            "### 4. 综合风险评估与决策建议\n商机定级：战略深耕。\n\n"
            "> **口径说明：** 综合政企CRM-MCP与中国政府采购网公开信息。"
        )
        beta_report = (
            "### 1. 战略客户基本面画像\n浪潮集团算力基础设施需求旺盛。\n\n"
            "> **口径说明：** 来自政企CRM-MCP（数据快照 2026-12-14）。"
        )

        mid_tool_patches_observed_before_tool_return = 0

        async with create_feishu_harness(tmp_path, monkeypatch, bot_open_id="ou_haier_bot") as harness:
            # 同一群内两个独立话题并发提问：Alpha（山东重工）与 Beta（浪潮集团）
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_group_live_bus",
                    msg_id="om_topic_alpha",
                    sender_open_id="ou_stream_am",
                    chat_type="group",
                    content={"text": "@_user_1 分析山东重工商机 SJ2026098812"},
                    mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                )
            )
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_group_live_bus",
                    msg_id="om_topic_beta",
                    sender_open_id="ou_stream_am",
                    chat_type="group",
                    content={"text": "@_user_1 分析浪潮集团商机 SJ2026077777"},
                    mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                )
            )
            inbounds = harness.drain_inbound_messages()
            assert len(inbounds) == 2
            msg_alpha, msg_beta = inbounds[0], inbounds[1]

            # 记录两张独立初始进度卡片的 message_id
            assert len(harness.client.replied_messages) == 2
            alpha_card_id = next(
                r["message_id"] for r in harness.client.replied_messages if r["target_message_id"] == "om_topic_alpha"
            )
            beta_card_id = next(
                r["message_id"] for r in harness.client.replied_messages if r["target_message_id"] == "om_topic_beta"
            )

            class _ConcurrentLiveRunsClient:
                async def stream(self, thread_id: str, assistant_id: str, **kwargs: Any):
                    nonlocal mid_tool_patches_observed_before_tool_return
                    bus = get_live_log_bus()

                    if thread_id == "df_thread_alpha":
                        # 仅先发出一个工具启动帧，随后在工具尚未返回 ToolMessage 期间连续发射真实子步骤日志（含跨线程 Worker 发射）
                        yield SimpleNamespace(
                            event="messages-tuple",
                            data=(
                                {
                                    "type": "ai",
                                    "id": "ai_alpha_1",
                                    "content": "",
                                    "tool_calls": [
                                        {
                                            "id": "call_alpha_search",
                                            "name": "web_search",
                                            "args": {"query": "山东重工 招标公告"},
                                        }
                                    ],
                                },
                                {},
                            ),
                        )
                        with bind_haier_thread_id("df_thread_alpha"):
                            bus.emit(
                                "mcp",
                                f"连接 POST https://pregecrm.haier.net/crm-mcp-server/mcp auth=Bearer {leaked_substep_jwt}",
                            )
                            await asyncio.sleep(0.04)
                            ctx = contextvars.copy_context()
                            with ThreadPoolExecutor(max_workers=1) as pool:
                                pool.submit(
                                    ctx.run,
                                    bus.emit,
                                    "cn_search",
                                    "请求 360搜索 GET https://www.so.com/s?q=山东重工 -> HTTP 200 原始命中=8条 (142ms)",
                                ).result()
                            await asyncio.sleep(0.04)
                            bus.emit(
                                "cn_fetch",
                                "GET http://www.ccgp.gov.cn/sdzg.htm -> HTTP 200 编码=GB18030 原始=24576B 提取正文=3120字符 (186ms)",
                            )
                            await asyncio.sleep(0.06)

                        # 关键检查点：此时工具尚未返回 ToolMessage，也尚未输出任何正文，飞书 Alpha 卡片必须已收到实时子步骤 PATCH！
                        await harness.drain()
                        alpha_mid_patches = [
                            p for p in harness.client.patched_messages if p["target_message_id"] == alpha_card_id
                        ]
                        mid_tool_patches_observed_before_tool_return = len(alpha_mid_patches)

                        yield SimpleNamespace(
                            event="messages-tuple",
                            data=(
                                {
                                    "type": "tool",
                                    "id": "tm_alpha_1",
                                    "tool_call_id": "call_alpha_search",
                                    "name": "web_search",
                                    "content": '{"region":"CN-Mainland","total_results":2}',
                                },
                                {},
                            ),
                        )
                        await asyncio.sleep(0.03)
                        yield SimpleNamespace(
                            event="messages-tuple",
                            data=({"type": "AIMessageChunk", "id": "ai_alpha_final", "content": alpha_report[:40]}, {}),
                        )
                        await asyncio.sleep(0.03)
                        yield SimpleNamespace(
                            event="messages-tuple",
                            data=({"type": "AIMessageChunk", "id": "ai_alpha_final", "content": alpha_report[40:]}, {}),
                        )
                        yield SimpleNamespace(
                            event="values",
                            data={
                                "messages": [
                                    {"type": "human", "id": "om_topic_alpha", "content": msg_alpha.text},
                                    {"type": "ai", "id": "ai_alpha_final", "content": alpha_report},
                                ]
                            },
                        )
                    else:
                        # Beta 会话同时并发发射属于浪潮集团的子步骤日志
                        with bind_haier_thread_id("df_thread_beta"):
                            bus.emit(
                                "cn_search",
                                "请求 必应中国 GET https://cn.bing.com/search?q=浪潮集团算力招标 -> HTTP 200 原始命中=6条 (118ms)",
                            )
                            await asyncio.sleep(0.05)
                        yield SimpleNamespace(
                            event="messages-tuple",
                            data=({"type": "AIMessageChunk", "id": "ai_beta_final", "content": beta_report}, {}),
                        )
                        yield SimpleNamespace(
                            event="values",
                            data={
                                "messages": [
                                    {"type": "human", "id": "om_topic_beta", "content": msg_beta.text},
                                    {"type": "ai", "id": "ai_beta_final", "content": beta_report},
                                ]
                            },
                        )

            manager = ChannelManager(bus=harness.bus, store=harness.store)
            fake_client = SimpleNamespace(runs=_ConcurrentLiveRunsClient())

            await asyncio.gather(
                manager._handle_streaming_chat(
                    client=fake_client,
                    msg=msg_alpha,
                    thread_id="df_thread_alpha",
                    assistant_id="lead_agent",
                    run_config={"configurable": {"thread_id": "df_thread_alpha"}},
                    run_context={"thread_id": "df_thread_alpha"},
                    human_message={"role": "user", "content": msg_alpha.text, "id": "om_topic_alpha"},
                ),
                manager._handle_streaming_chat(
                    client=fake_client,
                    msg=msg_beta,
                    thread_id="df_thread_beta",
                    assistant_id="lead_agent",
                    run_config={"configurable": {"thread_id": "df_thread_beta"}},
                    run_context={"thread_id": "df_thread_beta"},
                    human_message={"role": "user", "content": msg_beta.text, "id": "om_topic_beta"},
                ),
            )
            await harness.drain()

            # 1. 证明工具尚未返回前，子步骤真实日志已经实时 PATCH 到飞书卡片
            assert mid_tool_patches_observed_before_tool_return >= 2, (
                f"工具执行期（返回前）应已向飞书推送至少 2 次子步骤真实日志 PATCH，实际 {mid_tool_patches_observed_before_tool_return} 次"
            )

            alpha_patches = [p["content_raw"] for p in harness.client.patched_messages if p["target_message_id"] == alpha_card_id]
            beta_patches = [p["content_raw"] for p in harness.client.patched_messages if p["target_message_id"] == beta_card_id]
            assert len(alpha_patches) >= 3
            assert len(beta_patches) >= 2

            from app.channels.feishu_haier import extract_card_v2_text

            for raw_patch in alpha_patches + beta_patches:
                parsed_patch = json.loads(raw_patch)
                assert parsed_patch.get("schema") == "2.0", f"流式与终版卡片必须统一为 Card Schema 2.0: {parsed_patch}"
                assert parsed_patch.get("config", {}).get("update_multi") is True

            alpha_mid_md = "\n".join(extract_card_v2_text(raw) for raw in alpha_patches[:-1])
            beta_mid_md = "\n".join(extract_card_v2_text(raw) for raw in beta_patches[:-1])
            alpha_final_text = extract_card_v2_text(alpha_patches[-1])
            all_wire_raw = "\n".join(alpha_patches + beta_patches)

            # 2. 校验默认业务视图中间帧：转化为业务可读的核验步骤（五维标签、中文权威渠道名），零技术黑话暴露
            assert "```text" not in alpha_mid_md
            assert "智能研判核验进度" in alpha_mid_md
            assert "正在检索【招投标标讯】公开情报：「山东重工 招标公告」" in alpha_mid_md
            assert "核验海尔政企 CRM 内部商机台账" in alpha_mid_md
            assert "已精读核验原文（中国政府采购网｜高可信度）" in alpha_mid_md
            for raw_jargon in ("HTTP 200", "GB18030", "24576B", "142ms", "[cn_fetch]", "[mcp]", "POST https://"):
                assert raw_jargon not in alpha_mid_md, f"飞书业务卡片不应暴露底层技术日志 {raw_jargon}: {alpha_mid_md}"

            # 3. 严格校验双并发会话按 thread_id 100% 隔离，绝不串台
            assert "浪潮集团" not in "\n".join(alpha_patches)
            assert "山东重工" not in "\n".join(beta_patches)
            assert "浪潮集团算力招标" in beta_mid_md and "招投标标讯" in beta_mid_md

            # 4. 校验全程零敏感凭证泄露，终版卡片展示业务数据核验摘要且底部无冗余认证/注销按钮
            assert leaked_substep_jwt not in all_wire_raw
            assert user_jwt not in all_wire_raw
            assert "本次研判数据核验摘要" in alpha_final_text
            assert "中国政府采购网" in alpha_final_text
            assert "report_open_haier_auth_btn" not in alpha_patches[-1]
            assert "report_logout_haier_btn" not in alpha_patches[-1]
            assert "1. 战略客户基本面画像" in alpha_final_text
            assert "### 1." not in alpha_final_text
            assert "▉" not in alpha_final_text
            assert get_live_log_bus().subscriber_count() == 0


