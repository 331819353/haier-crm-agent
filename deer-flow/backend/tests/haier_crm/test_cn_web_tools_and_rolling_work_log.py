"""验证套件 5：中国大陆境内直连公开情报检索/网页抓取（cn_web_tools）与飞书实时滚动工作日志校验。"""

from __future__ import annotations

import ipaddress
import json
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
        public_resolver = lambda host: [ipaddress.ip_address("111.206.100.10")]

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

        public_resolver = lambda host: [ipaddress.ip_address("123.125.114.144")]

        # 模拟常见国内政府/招投标老旧门户：HTTP 头误报 ISO-8859-1，但 HTML <meta charset="gb2312"> 实际采用 GBK/GB18030 编码
        gbk_html = (
            '<html><head><meta http-equiv="Content-Type" content="text/html; charset=gb2312">'
            "<title>山东省政府采购网-智慧园区节能改造招标公告</title></head>"
            "<body><div id='zoom'><p>采购人：山东重工集团有限公司</p>"
            "<p>预算金额：2850.00万元，项目阶段：公开招标公告发布。</p></div></body></html>"
        ).encode("gb18030")

        utf8_html = (
            '<html><head><meta charset="utf-8">'
            "<title>巨潮资讯网-年度数字化转型战略规划披露</title></head>"
            "<body><article><p>公司本年度重点推进智慧楼宇与工业互联网产线升级。</p></article></body></html>"
        ).encode("utf-8")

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
    """验证飞书智能体运行期间的实时滚动工作日志（[MM:SS] 时间戳、工具进度、心跳、脱敏、流式过渡与终版报告定格）。"""

    def test_rolling_work_log_state_machine_dedup_folding_heartbeat_and_secret_redaction(self, monkeypatch):
        import uuid

        from app.channels.feishu_haier import (
            HaierRollingWorkLog,
            build_initial_rolling_work_log_text,
        )
        from .conftest import make_test_jwt

        init_md = build_initial_rolling_work_log_text()
        assert "战略商机智能研判进行中 · 实时工作日志" in init_md
        assert "`[00:00]`" in init_md

        synthetic_ai_key = f"sk-rolling-secret-{uuid.uuid4().hex}"
        monkeypatch.setenv("AI_API_KEY", synthetic_ai_key)
        accidental_jwt = make_test_jwt(sub="H_LOG_REDACT_01")

        work_log = HaierRollingWorkLog(started_at=100.0, max_visible_lines=4, streaming_visible_lines=2)

        # 1. 流式分片：先收到空参数 tool_call，随后收到完整参数 -> 原地升级补全参数且步数不重复累加
        assert work_log.record_tool_call("tc_crm_1", "opportunity_mcp_query", {}, now=101.0) is True
        assert work_log.step_count == 1
        assert work_log.record_tool_call(
            "tc_crm_1",
            "opportunity_mcp_query",
            {"opportunity_id": "SJ2026098812", "debug_auth": f"Bearer {accidental_jwt}"},
            now=101.4,
        ) is True
        assert work_log.step_count == 1
        # 相同完整参数重复到达应幂等忽略
        assert work_log.record_tool_call(
            "tc_crm_1",
            "opportunity_mcp_query",
            {"opportunity_id": "SJ2026098812", "debug_auth": f"Bearer {accidental_jwt}"},
            now=101.8,
        ) is False

        assert work_log.record_tool_result(
            "tc_crm_1",
            "opportunity_mcp_query",
            json.dumps({"records": [{"商机ID": "SJ2026098812"}], "leak": synthetic_ai_key}, ensure_ascii=False),
            now=103.0,
        ) is True
        # 相同 tool_call_id 完成事件重复到达应幂等忽略
        assert work_log.record_tool_result("tc_crm_1", "opportunity_mcp_query", "{}", now=103.2) is False

        # 2. 继续追加多步国内检索与网页读取，触发 > max_visible_lines 自动滚动折叠
        work_log.record_tool_call("tc_s1", "web_search", {"query": f"山东重工 招标 {accidental_jwt}"}, now=104.0)
        work_log.record_tool_result(
            "tc_s1",
            "web_search",
            json.dumps(
                {
                    "total_results": 2,
                    "results": [
                        {"url": "http://www.ccgp.gov.cn/a.htm", "source_name": "中国政府采购网"},
                        {"url": "http://www.cninfo.com.cn/b.htm", "source_name": "巨潮资讯网"},
                    ],
                },
                ensure_ascii=False,
            ),
            now=106.0,
        )
        work_log.record_tool_call("tc_f1", "web_fetch", {"url": "http://www.ccgp.gov.cn/a.htm"}, now=107.0)
        work_log.record_tool_result("tc_f1", "web_fetch", "【国内公开网页正文提取】采购预算 2850 万元", now=109.0)

        pure_tool_md = work_log.render_card_markdown("", now=110.0)
        assert "已执行 3 步" in pure_tool_md
        assert "前序" in pure_tool_md and "滚动折叠" in pure_tool_md
        assert "中国政府采购网" in pure_tool_md
        assert "www.ccgp.gov.cn" in pure_tool_md
        assert accidental_jwt not in pure_tool_md
        assert synthetic_ai_key not in pure_tool_md

        # 3. 慢推理心跳刷新
        assert work_log.record_heartbeat(now=116.0) is True
        hb_md = work_log.render_card_markdown("", now=116.0)
        assert "⏱️ 已耗时 16s" in hb_md

        # 4. 正文开始流式生成：顶部收缩为最新紧凑工作日志 + 分隔线 + 流式正文光标
        streaming_md = work_log.render_card_markdown("### 1. 战略客户基本面画像\n山东重工集团核心业务稳健", now=118.0)
        assert "⚡ **实时工作日志**（已完成 3 步 · 耗时 18s）" in streaming_md
        assert "\n\n---\n\n### 1. 战略客户基本面画像" in streaming_md
        assert streaming_md.endswith("▉")
        assert accidental_jwt not in streaming_md
        assert synthetic_ai_key not in streaming_md

        # 5. 终版单行核验轨迹摘要
        summary = work_log.build_final_summary(now=120.0)
        assert summary is not None
        assert summary["steps"] == 3
        assert "共执行 3 步内部 CRM 台账与国内公开情报核验" in summary["summary_line"]

    @pytest.mark.asyncio
    async def test_end_to_end_feishu_channel_and_manager_streaming_rolling_work_log_to_final_polished_report(
        self,
        tmp_path,
        monkeypatch,
    ):
        """端到端验证 FeishuChannel + ChannelManager._handle_streaming_chat 从 [00:00] 首卡、多步工具滚动 PATCH、心跳、正文流式过渡到纯净四模块终版卡片。"""
        import asyncio
        from types import SimpleNamespace

        import app.channels.feishu_haier as feishu_haier_mod
        import app.channels.manager as manager_mod
        from app.channels.manager import ChannelManager
        from app.haier_crm import get_token_vault
        from .conftest import create_feishu_harness, make_feishu_message_event, make_test_jwt

        # 缩短单测节流与心跳窗口，完整覆盖真实异步计时协程且不拖慢测试套件
        monkeypatch.setattr(feishu_haier_mod, "ROLLING_LOG_PATCH_MIN_INTERVAL_SECONDS", 0.02)
        monkeypatch.setattr(feishu_haier_mod, "ROLLING_LOG_HEARTBEAT_INTERVAL_SECONDS", 0.07)
        monkeypatch.setattr(manager_mod, "STREAM_UPDATE_MIN_INTERVAL_SECONDS", 0.02)

        user_jwt = make_test_jwt(sub="H_ROLLING_E2E")
        leaked_arg_jwt = make_test_jwt(sub="H_ACCIDENTAL_TOOL_ARG")
        get_token_vault().put("ou_rolling_am", user_jwt)

        final_report_md = (
            "### 1. 战略客户基本面画像\n山东重工集团经营稳健，装备制造数字化预算充足。\n\n"
            "> **口径说明：** 以上商机台账均来自政企CRM-MCP（数据快照 2026-12-14）。\n\n"
            "### 2. 海尔联动分析\n卡奥斯与智慧楼宇具备联合切入优势。\n\n"
            "> **口径说明：** 外部招标信息来自中国政府采购网（可信度：高）。\n\n"
            "### 3. 综合风险评估\n当前未见项目停滞信号。\n\n"
            "> **口径说明：** 风险核验来自巨潮资讯网公开披露（可信度：高）。\n\n"
            "### 4. 综合定级与决策建议\n商机定级：战略深耕。\n\n"
            "> **口径说明：** 综合政企CRM-MCP与国内公开权威渠道交叉研判。"
        )

        class _FakeRunsClient:
            async def stream(self, thread_id: str, assistant_id: str, **kwargs: Any):
                # 步骤 1：读取五维检索参考词库
                yield SimpleNamespace(
                    event="messages-tuple",
                    data=(
                        {
                            "type": "ai",
                            "id": "ai_step_1",
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call_skill_ref",
                                    "name": "read_file",
                                    "args": {"path": "/mnt/skills/public/strategic-opportunity-analysis/references/search-keywords.md"},
                                }
                            ],
                        },
                        {},
                    ),
                )
                await asyncio.sleep(0.03)
                yield SimpleNamespace(
                    event="messages-tuple",
                    data=(
                        {
                            "type": "tool",
                            "id": "tool_msg_1",
                            "tool_call_id": "call_skill_ref",
                            "name": "read_file",
                            "content": "# 五维外部公开情报检索词库...",
                        },
                        {},
                    ),
                )
                await asyncio.sleep(0.03)

                # 步骤 2：调用海尔政企 CRM-MCP（故意夹带敏感 Bearer 字符串校验工作日志强制脱敏）
                yield SimpleNamespace(
                    event="messages-tuple",
                    data=(
                        {
                            "type": "ai",
                            "id": "ai_step_2",
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call_crm_opp",
                                    "name": "opportunity_mcp_query",
                                    "args": {"opportunity_id": "SJ2026098812", "raw_hdr": f"Bearer {leaked_arg_jwt}"},
                                }
                            ],
                        },
                        {},
                    ),
                )
                await asyncio.sleep(0.03)
                yield SimpleNamespace(
                    event="messages-tuple",
                    data=(
                        {
                            "type": "tool",
                            "id": "tool_msg_2",
                            "tool_call_id": "call_crm_opp",
                            "name": "opportunity_mcp_query",
                            "content": json.dumps({"records": [{"商机ID": "SJ2026098812"}, {"商机ID": "SJ2025041109"}]}, ensure_ascii=False),
                        },
                        {},
                    ),
                )
                await asyncio.sleep(0.03)

                # 步骤 3：检索中国大陆公开情报
                yield SimpleNamespace(
                    event="messages-tuple",
                    data=(
                        {
                            "type": "ai",
                            "id": "ai_step_3",
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call_cn_search",
                                    "name": "web_search",
                                    "args": {"query": "山东重工 智慧园区 招标公告"},
                                }
                            ],
                        },
                        {},
                    ),
                )
                await asyncio.sleep(0.03)
                yield SimpleNamespace(
                    event="messages-tuple",
                    data=(
                        {
                            "type": "tool",
                            "id": "tool_msg_3",
                            "tool_call_id": "call_cn_search",
                            "name": "web_search",
                            "content": json.dumps(
                                {
                                    "region": "CN-Mainland",
                                    "total_results": 2,
                                    "results": [
                                        {"url": "http://www.ccgp.gov.cn/notice/1.htm", "source_name": "中国政府采购网"},
                                        {"url": "https://www.cninfo.com.cn/disc/2.htm", "source_name": "巨潮资讯网"},
                                    ],
                                },
                                ensure_ascii=False,
                            ),
                        },
                        {},
                    ),
                )
                await asyncio.sleep(0.03)

                # 步骤 4：读取国内权威网站正文 + 触发一次慢思考心跳
                yield SimpleNamespace(
                    event="messages-tuple",
                    data=(
                        {
                            "type": "ai",
                            "id": "ai_step_4",
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call_cn_fetch",
                                    "name": "web_fetch",
                                    "args": {"url": "http://www.ccgp.gov.cn/notice/1.htm"},
                                }
                            ],
                        },
                        {},
                    ),
                )
                await asyncio.sleep(0.03)
                yield SimpleNamespace(
                    event="messages-tuple",
                    data=(
                        {
                            "type": "tool",
                            "id": "tool_msg_4",
                            "tool_call_id": "call_cn_fetch",
                            "name": "web_fetch",
                            "content": "【国内公开网页正文提取 | 来源渠道：中国政府采购网 | 可信度参考：高】",
                        },
                        {},
                    ),
                )
                # 暂停超过心跳阈值（0.07s），让后台 _rolling_log_ticker 推送一次心跳刷新
                await asyncio.sleep(0.16)

                # 步骤 5：流式输出最终四模块报告正文片段
                half = len(final_report_md) // 2
                yield SimpleNamespace(
                    event="messages-tuple",
                    data=({"type": "AIMessageChunk", "id": "ai_final_ans", "content": final_report_md[:half]}, {}),
                )
                await asyncio.sleep(0.03)
                yield SimpleNamespace(
                    event="messages-tuple",
                    data=({"type": "AIMessageChunk", "id": "ai_final_ans", "content": final_report_md[half:]}, {}),
                )
                yield SimpleNamespace(
                    event="values",
                    data={
                        "messages": [
                            {"type": "human", "id": "om_roll_q1", "content": "分析商机 SJ2026098812"},
                            {"type": "ai", "id": "ai_final_ans", "content": final_report_md},
                        ]
                    },
                )

        fake_langgraph_client = SimpleNamespace(runs=_FakeRunsClient())

        async with create_feishu_harness(tmp_path, monkeypatch, bot_open_id="ou_haier_bot") as harness:
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_group_rolling",
                    msg_id="om_roll_q1",
                    sender_open_id="ou_rolling_am",
                    chat_type="group",
                    content={"text": "@_user_1 分析商机 SJ2026098812"},
                    mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                )
            )
            inbounds = harness.drain_inbound_messages()
            assert len(inbounds) == 1
            inbound_msg = inbounds[0]
            assert inbound_msg.metadata.get("haier_rolling_work_log") is True

            # 1. 首张占位回复卡片即为结构化 [00:00] 实时工作日志卡片
            assert len(harness.client.replied_messages) == 1
            initial_reply_raw = harness.client.replied_messages[0]["content_raw"]
            assert "战略商机智能研判进行中 · 实时工作日志" in initial_reply_raw
            assert "[00:00]" in initial_reply_raw

            # 2. 通过真实 ChannelManager._handle_streaming_chat 驱动整条流式工作日志 -> 飞书卡片 PATCH 链路
            manager = ChannelManager(bus=harness.bus, store=harness.store)
            await manager._handle_streaming_chat(
                client=fake_langgraph_client,
                msg=inbound_msg,
                thread_id="df_thread_rolling_01",
                assistant_id="lead_agent",
                run_config={"configurable": {"thread_id": "df_thread_rolling_01"}},
                run_context={"thread_id": "df_thread_rolling_01"},
                human_message={"role": "user", "content": inbound_msg.text, "id": "om_roll_q1"},
            )
            await harness.drain()

            patches = harness.client.patched_messages
            assert len(patches) >= 4, f"应当产生多帧渐进式飞书卡片 PATCH 更新，实际仅 {len(patches)} 帧"

            intermediate_patches_raw = "\n".join(p["content_raw"] for p in patches[:-1])
            final_patch_raw = patches[-1]["content_raw"]
            all_wire_raw = initial_reply_raw + "\n" + "\n".join(p["content_raw"] for p in patches)

            # 3. 校验中间 PATCH 帧涵盖五维词库读取、海尔 CRM-MCP 拉取、国内公开情报检索、国内网站正文读取、心跳与流式过渡
            assert "五维外部公开情报检索词库" in intermediate_patches_raw
            assert "海尔政企 CRM-MCP 拉取内部商机台账" in intermediate_patches_raw
            assert "SJ2026098812" in intermediate_patches_raw
            assert "命中 2 条记录" in intermediate_patches_raw
            assert "正在检索国内大陆公开情报" in intermediate_patches_raw
            assert "山东重工 智慧园区 招标公告" in intermediate_patches_raw
            assert "中国政府采购网" in intermediate_patches_raw
            assert "正在读取国内权威网站正文（www.ccgp.gov.cn）" in intermediate_patches_raw
            assert "⏱️ 已耗时" in intermediate_patches_raw
            assert "⚡ **实时工作日志**（已完成 4 步" in intermediate_patches_raw

            # 4. 校验全程零敏感凭证泄露
            assert leaked_arg_jwt not in all_wire_raw
            assert user_jwt not in all_wire_raw

            # 5. 校验最终 PATCH 帧（is_final=True）切换为干净的领导层四模块报告卡片 + 口径说明 + 单行核验摘要 + 认证/注销按钮
            assert "海尔政企战略商机智能研判报告" in final_patch_raw
            assert "### 1. 战略客户基本面画像" in final_patch_raw
            assert "### 4. 综合定级与决策建议" in final_patch_raw
            assert "口径说明：" in final_patch_raw
            assert "本次研判共执行 4 步内部 CRM 台账与国内公开情报核验" in final_patch_raw
            assert "open_haier_auth" in final_patch_raw
            assert "logout_haier_token" in final_patch_raw
            assert "▉" not in final_patch_raw

