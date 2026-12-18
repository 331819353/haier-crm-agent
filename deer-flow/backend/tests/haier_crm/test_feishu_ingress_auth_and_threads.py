"""验证套件 4：飞书接入护栏、卡片 2.0 仅本人可见认证、open_haier_auth 按钮、群聊话题路由、全量简体中文与网关加载校验。"""

from __future__ import annotations

import asyncio
import io
import json
import logging
import re
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.channels.connection_identity import lookup_thread_id
from app.channels.message_bus import InboundMessageType, OutboundMessage

from .conftest import (
    create_feishu_harness,
    make_feishu_card_action_event,
    make_feishu_message_event,
    make_test_jwt,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
DEERFLOW_ROOT = REPO_ROOT / "deer-flow"

# 使用 Unicode 转义表示严格仅属于繁体中文的常用技术字集，确保测试源码自身亦保持 100% 简体中文
_STRICT_TRADITIONAL_ONLY_RE = re.compile(
    "["
    "\u50b3\u7d71\u8a8d\u8b49\u6a5f\u7db2\u8cc7\u8a0a\u8a2d\u6b0a\u6191\u6703\u8a71"
    "\u958b\u555f\u95dc\u9589\u932f\u8aa4\u8acb\u8f38\u9ede\u64ca\u50c5\u5c0d\u898b"
    "\u5831\u6578\u64da\u5eab\u52d9\u97ff\u61c9\u8655\u696d\u6230\u7d1a\u98a8\u96aa"
    "\u6c7a\u93c8\u689d\u6a19\u7af6\u9396\u55ae\u96e2\u8077\u9810\u92b7\u6bc0\u904e"
    "\u7121\u614b\u5e6b\u806f\u54e1\u5718\u6236\u9ad4\u8abf\u9a57\u57f7\u8b77\u6514"
    "\u525d\u7e8c\u8f2a\u6b78\u6a94\u7bc0\u983b\u9801"
    "]"
)
_HANZI_RE = re.compile(r"[\u4e00-\u9fff]")


def _walk_card_elements(node: Any) -> list[dict[str, Any]]:
    """递归展开飞书卡片 JSON 结构中的全部字典节点。"""
    found: list[dict[str, Any]] = []
    if isinstance(node, dict):
        found.append(node)
        for val in node.values():
            found.extend(_walk_card_elements(val))
    elif isinstance(node, list):
        for item in node:
            found.extend(_walk_card_elements(item))
    return found


def _extract_button_callback_value(btn: dict[str, Any]) -> dict[str, Any]:
    """兼容提取飞书卡片 2.0 按钮顶层 value 或 behaviors[type=callback].value 字典。"""
    direct = btn.get("value")
    if isinstance(direct, dict) and direct:
        return direct
    for beh in btn.get("behaviors") or []:
        if isinstance(beh, dict) and isinstance(beh.get("value"), dict):
            return beh["value"]
    return {}


def _configure_iam(monkeypatch) -> None:
    """配置仅用于测试链接的海尔应用，所有换票由离线 HTTP 传输模拟。"""
    monkeypatch.setenv("FEISHU_DOMAIN", "https://open.feishu.cn")
    monkeypatch.setenv("HAIER_IAM_HOST", "https://iama.internal.test")
    monkeypatch.setenv("HAIER_IAM_CLIENT_ID", "iam_unit_client")
    monkeypatch.setenv("HAIER_IAM_CLIENT_SECRET", "iam_unit_secret")
    monkeypatch.setenv("HAIER_AUTH_PUBLIC_BASE_URL", "https://haier-bot.internal.test")


def _applink_target(link: str, host: str = "applink.feishu.cn") -> str:
    """按客户端的方式解开一层 AppLink，校验外层只指定端内打开方式与唯一的登录地址。"""
    from urllib.parse import parse_qs, urlsplit

    parsed = urlsplit(link)
    assert (parsed.scheme, parsed.netloc, parsed.path, parsed.fragment) == ("https", host, "/client/web_url/open", "")
    params = parse_qs(parsed.query, strict_parsing=True)
    assert params["mode"] == ["sidebar-semi"]
    assert params["reload"] == ["true"]
    assert params.keys() <= {"url", "mode", "max_width", "reload"}
    (target,) = params["url"]
    return target


def _auth_url(card: dict[str, Any], host: str = "applink.feishu.cn") -> str:
    """校验单聊及群内临时卡的各端入口，不允许表单、明文凭证或外部浏览器直链。"""
    assert card["schema"] == "2.0" and card["config"]["update_multi"] is True
    assert card["config"]["enable_forward"] is False
    nodes = _walk_card_elements(card)
    assert not any(n.get("tag") in {"input", "form"} or n.get("type") == "callback" for n in nodes)
    buttons = [n for n in nodes if n.get("tag") == "button"]
    assert len(buttons) == 1
    (behavior,) = buttons[0]["behaviors"]
    assert behavior["type"] == "open_url"
    assert all(behavior.get(key, behavior["default_url"]) == behavior["default_url"] for key in ("pc_url", "ios_url", "android_url"))
    return _applink_target(behavior["default_url"], host)


async def _complete_iam_login(monkeypatch, url: str, issued: str, *, expect_resume: bool = True) -> None:
    """模拟 IAMA 返回授权码并经真实网关路由换票，确认票据只可消费一次。"""
    from urllib.parse import parse_qs, urlparse

    from fastapi import FastAPI

    from app.haier_crm import haier_auth_router

    def exchange(request: httpx.Request) -> httpx.Response:
        """仅接受指定的授权码，并返回携带有效期的嵌套响应。"""
        assert request.url.path == "/api/oauth/token/code"
        assert json.loads(request.content)["code"] == "code_once"
        return httpx.Response(200, json={"data": {"access_token": issued, "expiresIn": "90"}})

    app = FastAPI()
    app.include_router(haier_auth_router)
    with httpx.Client(transport=httpx.MockTransport(exchange)) as iam:
        monkeypatch.setattr("app.haier_crm.provider._get_shared_oauth_http_client", lambda: iam)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://haier-bot.internal.test") as client:
            redirect = await client.get(url)
            assert redirect.status_code == 302
            location = urlparse(redirect.headers["location"])
            assert location.hostname == "iama.internal.test"
            params = {"code": "code_once", "state": parse_qs(location.query)["state"][0]}
            result = await client.get("/api/haier-auth/callback", params=params, headers={"Accept": "application/json"})
            assert result.status_code == 200 and issued not in result.text
            assert 0 < result.json()["ttl_seconds"] <= 90
            assert result.json()["resumed_pending_query"] is expect_resume
            assert (await client.get("/api/haier-auth/callback", params=params)).status_code == 400


def _all_sent_cards(client) -> list[dict[str, Any]]:
    """提取通过回复、创建、更新及群聊临时卡片接口发送的全部卡片 JSON。"""
    cards: list[dict[str, Any]] = []
    for item in (*client.replied_messages, *client.created_messages, *client.patched_messages):
        c = item.get("content")
        if isinstance(c, dict):
            cards.append(c)
    for raw in client.raw_requests:
        if "/ephemeral/v1/send" in (raw.get("uri") or ""):
            body = raw.get("body") or {}
            card = body.get("card")
            if isinstance(card, str):
                card = json.loads(card)
            if isinstance(card, dict):
                cards.append(card)
            content = body.get("content")
            if isinstance(content, str):
                parsed = json.loads(content)
                if isinstance(parsed, dict):
                    cards.append(parsed)
    return cards


class TestPlaintextTokenGuard:
    """验证 PlaintextTokenGuard 在日志记录与大模型入队前第一时间拦截聊天框误粘贴的明文凭证。"""

    def test_contains_plaintext_token_precision(self):
        from app.haier_crm import contains_plaintext_token

        jwt_sample = make_test_jwt(sub="H0192837")
        assert contains_plaintext_token(jwt_sample) is True
        assert contains_plaintext_token(f"@_user_1 我的单点登录凭证是 {jwt_sample}") is True
        assert contains_plaintext_token("Authorization: Bearer haier_sso_live_token_abcdef1234567890xyz") is True
        assert contains_plaintext_token(f"Bearer {jwt_sample}") is True

        # 绝不能误伤正常商机编号、统一社会信用代码与日常业务提问
        assert contains_plaintext_token("分析商机 SJ2026098812") is False
        assert contains_plaintext_token("查询统一社会信用代码 91370000863000102A 山东重工集团") is False
        assert contains_plaintext_token("@_user_1 /status") is False
        assert contains_plaintext_token("https://pregecrm.haier.net/crm-mcp-server/mcp") is False

    @pytest.mark.asyncio
    async def test_accidental_jwt_in_chat_is_dropped_unlogged_and_prompts_recall_plus_auth_card(
        self,
        tmp_path: Path,
        monkeypatch,
    ):
        from app.haier_crm import get_token_vault

        _configure_iam(monkeypatch)
        canary = f"ACCIDENTAL_CHAT_PASTE_{uuid.uuid4().hex}"
        leaked_jwt = make_test_jwt(sub="H0192837", canary=canary)

        log_buf = io.StringIO()
        handler = logging.StreamHandler(log_buf)
        root_logger = logging.getLogger()
        root_logger.addHandler(handler)

        try:
            async with create_feishu_harness(tmp_path, monkeypatch) as harness:
                event = make_feishu_message_event(
                    chat_id="oc_group_001",
                    sender_open_id="ou_careless_am",
                    chat_type="group",
                    message_type="text",
                    content={"text": f"@_user_1 帮我用这个凭证查商机 {leaked_jwt}"},
                    mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                )
                await harness.deliver_message(event)

                # 1. 在进入消息总线与大模型前直接丢弃
                assert harness.drain_inbound_messages() == []
                # 2. 严禁将聊天框不安全粘贴的明文写入内存保险箱
                assert get_token_vault().get_secret("ou_careless_am") is None
                # 3. 告警提示立即撤回消息，并推送海尔认证链接
                all_cards_json = json.dumps(_all_sent_cards(harness.client), ensure_ascii=False)
                assert "撤回" in all_cards_json
                assert "password" not in all_cards_json and "点击进行海尔认证" in all_cards_json
                assert leaked_jwt not in all_cards_json
        finally:
            root_logger.removeHandler(handler)

        # 4. 日志输出中零明文残留
        logged = log_buf.getvalue()
        assert leaked_jwt not in logged
        assert canary not in logged


class TestStrictGroupMentionAndThreadPerOpportunity:
    """验证群聊严格 @机器人 过滤、无子话题群内平铺回复（reply_in_thread=False）、群组共享历史会话记忆、底部「开启新的探讨」按钮与个人凭证隔离。"""

    @pytest.mark.asyncio
    async def test_group_messages_without_bot_mention_are_strictly_ignored(self, tmp_path: Path, monkeypatch):
        from app.haier_crm import get_token_vault

        get_token_vault().put("ou_user_a", make_test_jwt(sub="H0192837"))

        async with create_feishu_harness(tmp_path, monkeypatch, bot_open_id="ou_haier_bot") as harness:
            # 校验启动阶段已调用 /open-apis/bot/v3/info 自动发现机器人 open_id
            assert any("/bot/v3/info" in (r.get("uri") or "") for r in harness.client.raw_requests)

            # 1. 群内普通讨论未 @机器人 -> 严格忽略
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_group_001",
                    sender_open_id="ou_user_a",
                    chat_type="group",
                    content={"text": "大家看看山东重工商机 SJ2026098812"},
                    mentions=[],
                )
            )
            assert harness.drain_inbound_messages() == []
            assert harness.client.replied_messages == []

            # 2. 群内仅 @人类同事而未 @本机器人 -> 严格忽略
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_group_001",
                    sender_open_id="ou_user_a",
                    chat_type="group",
                    content={"text": "@_user_1 王总请批示商机 SJ2026098812"},
                    mentions=[{"key": "@_user_1", "open_id": "ou_human_vp"}],
                )
            )
            assert harness.drain_inbound_messages() == []

            # 3. 单聊私信无需 @机器人 -> 正常处理
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_p2p_dm_01",
                    sender_open_id="ou_user_a",
                    chat_type="p2p",
                    content={"text": "分析商机 SJ2026098812"},
                    mentions=[],
                )
            )
            p2p_inbounds = harness.drain_inbound_messages()
            assert len(p2p_inbounds) == 1
            assert "SJ2026098812" in p2p_inbounds[0].text

    @pytest.mark.asyncio
    async def test_group_shared_memory_without_topics_and_bottom_new_discussion_button_resets_session(
        self,
        tmp_path: Path,
        monkeypatch,
    ):
        """验证不再采用飞书子话题：群组内有 @询问时基于当前询问与群组历史会话记忆直接回答，返回消息底部带「开启新的探讨」按钮且点击后开启全新会话。"""
        from app.haier_crm import get_token_vault

        vault = get_token_vault()
        vault.put("ou_am_wang", make_test_jwt(sub="H_AM_WANG"))
        vault.put("ou_vp_zhang", make_test_jwt(sub="H_VP_ZHANG"))

        async with create_feishu_harness(tmp_path, monkeypatch, bot_open_id="ou_haier_bot") as harness:
            # ── 1. 群内首次 @机器人 询问：topic_id=None，直接在群聊内回复（不开启飞书子话题 reply_in_thread!=True） ──
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_group_sales",
                    msg_id="om_grp_q1",
                    sender_open_id="ou_am_wang",
                    chat_type="group",
                    content={"text": "@_user_1 分析商机 SJ2026001"},
                    mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                )
            )
            inbounds_1 = harness.drain_inbound_messages()
            assert len(inbounds_1) == 1
            msg_opp_1 = inbounds_1[0]
            assert msg_opp_1.topic_id is None
            assert msg_opp_1.user_id == "ou_am_wang"

            assert harness.client.replied_messages, "应当在群聊中发送进度回复卡片"
            assert all(
                not r["reply_in_thread"]
                for r in harness.client.replied_messages
                if r["target_message_id"] == "om_grp_q1"
            ), f"不再采用飞书话题，群聊回复不得设置 reply_in_thread=True! 实际结果: {harness.client.replied_messages}"

            # 绑定当前群组的活跃会话记忆 df_thread_group_001，并输出首轮回答卡片
            await harness.store.set_thread_id(
                "feishu",
                "oc_group_sales",
                "df_thread_group_001",
                topic_id=None,
                user_id="ou_am_wang",
            )
            await harness.channel.send(
                OutboundMessage(
                    channel_name="feishu",
                    chat_id="oc_group_sales",
                    thread_id="df_thread_group_001",
                    text="### 1. 战略客户基本面画像\n\n> **口径说明：** 以上商机数据均来自政企CRM-MCP（数据快照 2026-12-15）。",
                    is_final=True,
                    thread_ts="om_grp_q1",
                    metadata=dict(msg_opp_1.metadata),
                )
            )

            # 校验返回的终版卡片底部必须包含「开启新的探讨」按钮
            latest_card = (
                harness.client.patched_messages[-1]["content"]
                if harness.client.patched_messages
                else harness.client.replied_messages[-1]["content"]
            )
            all_nodes = _walk_card_elements(latest_card)
            new_disc_btns = [
                n
                for n in all_nodes
                if n.get("tag") == "button"
                and (n.get("text") or {}).get("content") == "开启新的探讨"
            ]
            assert len(new_disc_btns) == 1, f"返回信息底部必须添加『开启新的探讨』按钮: {latest_card}"
            new_disc_payload = _extract_button_callback_value(new_disc_btns[0])
            assert new_disc_payload.get("action") == "new_opportunity_session"
            assert new_disc_payload.get("chat_id") == "oc_group_sales"

            # ── 2. 同一群组中任何新的顶层 @询问（无需进话题）均自动命中该群组历史会话记忆 df_thread_group_001 ──
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_group_sales",
                    msg_id="om_vp_top_followup",
                    sender_open_id="ou_vp_zhang",
                    chat_type="group",
                    content={"text": "@_user_1 细化一下高层拜访资源建议"},
                    mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                )
            )
            inbounds_2 = harness.drain_inbound_messages()
            assert len(inbounds_2) == 1
            msg_followup = inbounds_2[0]
            assert msg_followup.topic_id is None
            assert await lookup_thread_id(msg_followup, repo=None, store=harness.store) == "df_thread_group_001"
            assert msg_followup.user_id == "ou_vp_zhang"

            # 引用群内前序消息 @机器人 追问同样共享群组历史会话记忆 df_thread_group_001
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_group_sales",
                    msg_id="om_am_quoted_followup",
                    parent_id="om_grp_q1",
                    root_id="om_grp_q1",
                    sender_open_id="ou_am_wang",
                    chat_type="group",
                    content={"text": "@_user_1 补充核查近半年招投标风险"},
                    mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                )
            )
            inbounds_quoted = harness.drain_inbound_messages()
            assert len(inbounds_quoted) == 1
            assert inbounds_quoted[0].topic_id is None
            assert await lookup_thread_id(inbounds_quoted[0], repo=None, store=harness.store) == "df_thread_group_001"

            # ── 3. 同群未认证同事小李 @机器人 -> 仅向小李本人弹出专属认证卡，绝不借用他人凭证 ──
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_group_sales",
                    msg_id="om_li_unauth_1",
                    sender_open_id="ou_unauth_li",
                    chat_type="group",
                    content={"text": "@_user_1 再查一下该客户最新在途商机"},
                    mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                )
            )
            assert harness.drain_inbound_messages() == []
            ephemeral_sends = [r for r in harness.client.raw_requests if "/ephemeral/v1/send" in (r.get("uri") or "")]
            assert any((r.get("body") or {}).get("open_id") == "ou_unauth_li" for r in ephemeral_sends)

            # ── 4. 另一个独立群组 oc_group_other 的会话与 oc_group_sales 天然隔离 ──
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_group_other",
                    msg_id="om_other_grp_1",
                    sender_open_id="ou_vp_zhang",
                    chat_type="group",
                    content={"text": "@_user_1 分析中国移动政企集采商机"},
                    mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                )
            )
            other_in = harness.drain_inbound_messages()
            assert len(other_in) == 1
            assert await lookup_thread_id(other_in[0], repo=None, store=harness.store) is None

            # ── 5. 点击返回卡片底部的「开启新的探讨」按钮 -> 立即解绑旧历史会话并发送新会话确认卡片 ──
            before_created = len(harness.client.created_messages)
            btn_resp = await harness.deliver_card_action(
                make_feishu_card_action_event(
                    operator_open_id="ou_vp_zhang",
                    action_value=new_disc_payload,
                    open_message_id=harness.client.replied_messages[0]["message_id"],
                    open_chat_id="oc_group_sales",
                )
            )
            assert btn_resp is not None
            btn_toast = getattr(getattr(btn_resp, "toast", None), "content", "") or ""
            assert "正在" in btn_toast and "已开启" not in btn_toast

            # 旧会话绑定已被清除，群内收到「✅ 已开启新的探讨」确认卡
            assert await harness.store.get_thread_id("feishu", "oc_group_sales") is None
            assert len(harness.client.created_messages) > before_created
            confirm_raw = harness.client.created_messages[-1]["content_raw"]
            assert "已开启新的探讨" in confirm_raw

            # 再次在 oc_group_sales 群内 @机器人 提问 -> 不再命中旧 df_thread_group_001，将开启全新会话
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_group_sales",
                    msg_id="om_fresh_discussion_q1",
                    sender_open_id="ou_vp_zhang",
                    chat_type="group",
                    content={"text": "@_user_1 分析浪潮集团数字化园区商机"},
                    mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                )
            )
            fresh_in = harness.drain_inbound_messages()
            assert len(fresh_in) == 1
            assert fresh_in[0].topic_id is None
            assert await lookup_thread_id(fresh_in[0], repo=None, store=harness.store) is None

            # ── 6. 单聊（P2P）同样连续共享历史会话记忆，无需子话题 ──
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_p2p_mem",
                    msg_id="om_p2p_m1",
                    sender_open_id="ou_am_wang",
                    chat_type="p2p",
                    content={"text": "分析商机 SJ2026111"},
                )
            )
            p2p_1 = harness.drain_inbound_messages()
            assert len(p2p_1) == 1
            assert p2p_1[0].topic_id is None
            await harness.store.set_thread_id(
                "feishu",
                "oc_p2p_mem",
                "df_p2p_active_1",
                topic_id=None,
                user_id="ou_am_wang",
            )
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_p2p_mem",
                    msg_id="om_p2p_m2",
                    sender_open_id="ou_am_wang",
                    chat_type="p2p",
                    content={"text": "继续追问该商机的预算与决策链"},
                )
            )
            p2p_2 = harness.drain_inbound_messages()
            assert len(p2p_2) == 1
            assert await lookup_thread_id(p2p_2[0], repo=None, store=harness.store) == "df_p2p_active_1"


class TestCard20AuthOpenButtonPrivacyWipeAndAutoResume:
    """验证群聊仅本人可见认证卡、[🔐 点击进行海尔认证] (open_haier_auth) 按钮、阅后即焚销毁与自动续跑。"""

    @pytest.mark.parametrize(
        "target",
        [
            "http://10.0.0.8:8001/api/haier-auth/login?ticket=abc.def",
            "https://iama.internal.test/?response_type=code&state=a%2Bb%3D&redirect_uri=https%3A%2F%2Fbot.test%2Fcb%3Fx%3D1%26y%3D2#/login",
        ],
    )
    def test_login_applink_preserves_gateway_ticket_and_direct_iam_url(self, target):
        """两种卡片均需保留网关票据或直连 IAMA 的嵌套参数与路由片段。"""
        from app.channels.feishu_haier import build_haier_auth_card_v2, build_haier_exclusive_card, downgrade_card_v2_to_safe_markdown_card

        card = build_haier_auth_card_v2(pending_request_id=None, sso_authorize_url=target)
        assert _auth_url(card) == target
        assert _auth_url(json.loads(downgrade_card_v2_to_safe_markdown_card(json.dumps(card)))) == target
        exclusive = build_haier_exclusive_card()
        assert json.loads(downgrade_card_v2_to_safe_markdown_card(json.dumps(exclusive))) == exclusive
        button = build_haier_exclusive_card(login_url=target)["elements"][1]["actions"][0]
        assert "multi_url" not in button and _applink_target(button["url"]) == target

    @pytest.mark.parametrize("bad_url", ["javascript:alert(1)", "//example.test", "https://user@host.test", "http://[invalid"])
    def test_invalid_login_target_has_no_clickable_fallback(self, bad_url):
        """即使配置异常，两种卡片均不得把非法地址交给客户端打开。"""
        from app.channels.feishu_haier import build_haier_auth_card_v2, build_haier_exclusive_card

        for card in (build_haier_auth_card_v2(pending_request_id=None, sso_authorize_url=bad_url), build_haier_exclusive_card(login_url=bad_url)):
            assert not any(n.get("tag") == "button" for n in _walk_card_elements(card))
            assert bad_url not in json.dumps(card)

    @pytest.mark.asyncio
    async def test_manual_login_only_finishes_the_card_whose_ticket_succeeded(self, tmp_path, monkeypatch):
        """同一人从单聊与群聊分别发起登录。取消群内登录不会更新卡片，单聊成功只替换对应入口。"""
        from urllib.parse import parse_qs, urlsplit

        from fastapi import FastAPI

        from app.haier_crm import get_token_vault, haier_auth_router

        _configure_iam(monkeypatch)
        monkeypatch.setenv("FEISHU_DOMAIN", "https://open.larksuite.com")
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            for chat_type in ("p2p", "group"):
                await harness.deliver_message(
                    make_feishu_message_event(
                        chat_id=f"oc_{chat_type}",
                        msg_id=f"om_{chat_type}",
                        sender_open_id="ou_same",
                        chat_type=chat_type,
                        content={"text": "@_user_1 /auth" if chat_type == "group" else "/auth"},
                        mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}] if chat_type == "group" else [],
                    )
                )
            direct, group = [_auth_url(card, "applink.larksuite.com") for card in _all_sent_cards(harness.client)]
            app = FastAPI()
            app.include_router(haier_auth_router)
            state = parse_qs(urlsplit(group).query)["ticket"][0]
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://haier-bot.internal.test") as client:
                assert (await client.get(group)).status_code == 302
                denied = await client.get("/api/haier-auth/callback", params={"state": state, "error": "access_denied"})
                assert denied.status_code == 400
            await harness.drain()
            assert get_token_vault().get_secret("ou_same") is None and not harness.client.patched_messages
            await _complete_iam_login(monkeypatch, direct, make_test_jwt(), expect_resume=False)
            await harness.drain()
            (receipt,) = harness.client.patched_messages
            assert receipt["target_message_id"] == harness.client.replied_messages[0]["message_id"]
            assert not any("/ephemeral/v1/delete" in r["uri"] for r in harness.client.raw_requests)
            assert not harness.drain_inbound_messages()

    @pytest.mark.asyncio
    async def test_one_login_follows_sender_across_chats_and_discussions_until_expiry(self, tmp_path, monkeypatch):
        """私聊完成一次换票，跨群、跨话题及新探讨继续使用本人凭证，其他用户和过期请求均须认证。"""
        import time

        from app.channels.manager import ChannelManager
        from app.haier_crm import get_token_vault
        from app.haier_crm.mcp_bridge import _PerCallBearerAuth, _resolve_sender_secret

        _configure_iam(monkeypatch)
        vault = get_token_vault()
        now = time.time()
        monkeypatch.setattr(vault, "_clock", lambda: now)
        issued = make_test_jwt()
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            manager = ChannelManager(harness.bus, harness.store)

            async def send(chat_id, chat_type, text, user="ou_owner"):
                """向目标聊天发送带有独立飞书话题编号的消息，走完整的入站鉴权。"""
                await harness.deliver_message(
                    make_feishu_message_event(
                        chat_id=chat_id, chat_type=chat_type, sender_open_id=user, thread_id=f"omt_{uuid.uuid4().hex}",
                        content={"text": text if chat_type == "p2p" else f"@_user_1 {text}"},
                        mentions=[] if chat_type == "p2p" else [{"open_id": "ou_haier_bot"}],
                    )
                )

            await send("oc_dm", "p2p", "/auth")
            await _complete_iam_login(monkeypatch, _auth_url(harness.client.replied_messages[0]["content"]), issued, expect_resume=False)
            await harness.drain()
            expiry = vault.get_status("ou_owner")["expires_at"]
            assert expiry == now + 90
            now = expiry - 1
            for index, (chat, kind) in enumerate([("oc_a", "group"), ("oc_a", "group"), ("oc_b", "group"), ("oc_c", "topic"), ("oc_dm", "p2p")]):
                if index == 1:
                    await send("oc_a", "group", "/new")
                await send(chat, kind, "查询商机 SJ2121")
                (inbound,) = harness.drain_inbound_messages()
                assert (inbound.chat_id, inbound.user_id) == (chat, "ou_owner")
                _, config, context = manager._resolve_run_params(inbound, f"thread_{index}")
                assert issued not in str((config, context))
                auth = _PerCallBearerAuth(*_resolve_sender_secret(context))
                async with httpx.AsyncClient(auth=auth, transport=httpx.MockTransport(lambda _: httpx.Response(200))) as client:
                    response = await client.post("https://crm.invalid/mcp")
                    assert response.request.headers["Authorization"] == f"Bearer {issued}"
                assert vault.get_status("ou_owner")["expires_at"] == expiry
            assert not any("ephemeral/v1/send" in r["uri"] for r in harness.client.raw_requests)
            assert sum("haier_sso_oauth_btn" in str(c) for c in _all_sent_cards(harness.client)) == 1
            await send("oc_a", "group", "查询商机 SJ2121", user="ou_peer")
            assert not harness.drain_inbound_messages()
            now = expiry
            await send("oc_b", "group", "查询商机 SJ2121")
            assert not harness.drain_inbound_messages()
            prompts = [r["body"]["open_id"] for r in harness.client.raw_requests if "ephemeral/v1/send" in r["uri"]]
            assert prompts == ["ou_peer", "ou_owner"]

    @pytest.mark.asyncio
    async def test_continue_in_topic_reuses_login_from_another_chat(self, tmp_path, monkeypatch):
        """点击旧话题卡前已在私聊登录时，只恢复该卡的原问题，不再签发第二个登录入口。"""
        _configure_iam(monkeypatch)
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_topic", msg_id="om_question", chat_type="topic", sender_open_id="ou_owner",
                    content={"text": "@_user_1 查询商机 SJ2121"}, mentions=[{"open_id": "ou_haier_bot"}],
                )
            )
            (question_card,) = harness.client.replied_messages
            await harness.deliver_message(
                make_feishu_message_event(chat_id="oc_dm", chat_type="p2p", sender_open_id="ou_owner", content={"text": "/auth"})
            )
            await _complete_iam_login(monkeypatch, _auth_url(harness.client.replied_messages[-1]["content"]), make_test_jwt(), expect_resume=False)
            await harness.drain()
            assert not harness.drain_inbound_messages()

            async def click(user):
                """从飞书卡片回传原按钮，模拟不同用户点击及重复投递。"""
                return await harness.deliver_card_action(
                    make_feishu_card_action_event(
                        operator_open_id=user, open_chat_id="oc_topic", open_message_id=question_card["message_id"],
                        action_value=question_card["content"]["elements"][1]["actions"][0]["value"],
                    )
                )

            assert (await click("ou_peer")).toast.type == "warning"
            assert not harness.drain_inbound_messages()
            response = await click("ou_owner")
            (resumed,) = harness.drain_inbound_messages()
            assert (resumed.user_id, resumed.chat_id, resumed.thread_ts) == ("ou_owner", "oc_topic", "om_question")
            assert response.card.data["config"]["update_multi"] is False
            assert not any(node.get("tag") == "button" for node in _walk_card_elements(response.card.data))
            assert (await click("ou_owner")).toast.type == "warning"
            assert not harness.drain_inbound_messages()

    @pytest.mark.asyncio
    async def test_login_during_other_group_card_delivery_resumes_once(self, tmp_path, monkeypatch):
        """普通群登录卡发出但尚未返回时私聊登录成功，撤回迟到的临时卡并继续当前问题。"""
        import threading

        from app.haier_crm import get_pending_query_store

        _configure_iam(monkeypatch)
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            await harness.deliver_message(
                make_feishu_message_event(chat_id="oc_dm", chat_type="p2p", sender_open_id="ou_owner", content={"text": "/auth"})
            )
            login_url = _auth_url(harness.client.replied_messages[0]["content"])
            started, release = asyncio.Event(), threading.Event()
            loop = asyncio.get_running_loop()
            request = harness.client.request

            def delay_delivery(req):
                """阻塞飞书接口返回，让另一会话的真实认证回调先完成。"""
                result = request(req)
                if req.uri.endswith("/ephemeral/v1/send"):
                    loop.call_soon_threadsafe(started.set)
                    assert release.wait(timeout=10)
                return result

            monkeypatch.setattr(harness.client, "request", delay_delivery)
            event = make_feishu_message_event(
                chat_id="oc_group", chat_type="group", msg_id="om_waiting", sender_open_id="ou_owner",
                content={"text": "@_user_1 查询商机 SJ2121"}, mentions=[{"open_id": "ou_haier_bot"}],
            )
            delivery = asyncio.create_task(harness.deliver_message(event))
            try:
                await asyncio.wait_for(started.wait(), timeout=5)
                await _complete_iam_login(monkeypatch, login_url, make_test_jwt(), expect_resume=False)
            finally:
                release.set()
                await delivery
            assert [msg.thread_ts for msg in harness.drain_inbound_messages()] == ["om_waiting"]
            assert len(get_pending_query_store()) == 0
            deletes = [r["body"]["message_id"] for r in harness.client.raw_requests if r["uri"].endswith("/ephemeral/v1/delete")]
            assert deletes == ["om_eph_0002"]

    @pytest.mark.asyncio
    async def test_group_ephemeral_iam_login_wipes_card_and_autoresumes_pending_query(
        self,
        tmp_path: Path,
        monkeypatch,
    ):
        from app.haier_crm import get_token_vault

        _configure_iam(monkeypatch)
        async with create_feishu_harness(tmp_path, monkeypatch, bot_open_id="ou_haier_bot") as harness:
            # 1. 未认证用户在群内提问，请求进入挂起队列
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_group_auth",
                    msg_id="om_pending_q1",
                    sender_open_id="ou_fresh_user",
                    chat_type="group",
                    content={"text": "@_user_1 分析商机 SJ20268899"},
                    mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                )
            )
            assert harness.drain_inbound_messages() == []

            # 2. 校验通过 /open-apis/ephemeral/v1/send 向该用户定向推送仅本人可见的海尔认证卡片
            ephemeral_calls = [r for r in harness.client.raw_requests if "/ephemeral/v1/send" in (r.get("uri") or "")]
            assert len(ephemeral_calls) == 1
            eph_body = ephemeral_calls[0]["body"]
            assert eph_body["chat_id"] == "oc_group_auth"
            assert eph_body["open_id"] == "ou_fresh_user"

            card_obj = eph_body.get("card") or json.loads(eph_body["content"])
            if isinstance(card_obj, str):
                card_obj = json.loads(card_obj)
            assert not harness.client.created_messages and not harness.client.replied_messages
            fresh_jwt = make_test_jwt(sub="H_FRESH_8899", exp_offset_seconds=3600)
            await _complete_iam_login(monkeypatch, _auth_url(card_obj), fresh_jwt)
            await harness.drain()
            secret = get_token_vault().get_secret("ou_fresh_user")
            assert secret is not None
            assert secret.get_secret_value() == fresh_jwt

            # 调用 /open-apis/ephemeral/v1/delete 删除群内临时卡片
            delete_calls = [r for r in harness.client.raw_requests if "/ephemeral/v1/delete" in (r.get("uri") or "")]
            assert len(delete_calls) == 1
            assert delete_calls[0]["body"]["message_id"] == "om_eph_0001"

            # 自动唤醒并续跑刚才挂起的商机查询
            resumed = harness.drain_inbound_messages()
            assert len(resumed) == 1
            assert resumed[0].user_id == "ou_fresh_user"
            assert "SJ20268899" in resumed[0].text

    @pytest.mark.asyncio
    @pytest.mark.parametrize("chat_type", ["topic", "group"])
    async def test_private_update_on_original_question_only_for_originator(self, tmp_path, monkeypatch, chat_type):
        """话题群和临时卡发送失败时用原消息独享卡，群内不出现用户信息或登录链接。"""
        from app.haier_crm import get_token_vault

        _configure_iam(monkeypatch)
        async with create_feishu_harness(tmp_path, monkeypatch, fail_ephemeral_send=True) as harness:
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_topic", msg_id="om_question", sender_open_id="ou_origin", chat_type=chat_type,
                    content={"text": "@_user_1 分析商机 SJ20265588"},
                    mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                )
            )
            assert not harness.client.created_messages
            assert len(harness.client.replied_messages) == 1
            reply = harness.client.replied_messages[0]
            assert reply["target_message_id"] == "om_question"
            assert reply["content"]["config"]["update_multi"] is False
            assert not any(term in reply["content_raw"] for term in ("ticket", "open_id", "ou_origin", "SJ20265588", "http", "认证"))
            action = reply["content"]["elements"][1]["actions"][0]["value"]

            async def click(operator, chat_id="oc_topic", card_id=reply["message_id"]):
                """还原卡片操作事件，允许独立检查身份、会话及消息编号。"""
                event = make_feishu_card_action_event(
                    operator_open_id=operator,
                    action_value=action,
                    open_message_id=card_id,
                    open_chat_id=chat_id,
                )
                event.event.token = "c-test-exclusive-update"
                return await harness.deliver_card_action(event)

            for denied in (await click("ou_other"), await click("ou_origin", "oc_other"), await click("ou_origin", card_id="om_other")):
                assert getattr(denied, "card", None) is None
            accepted = await click("ou_origin")
            private = accepted.card.data
            assert private["config"]["update_multi"] is False
            login_url = _applink_target(private["elements"][1]["actions"][0]["url"])
            assert "c-test-exclusive-update" not in json.dumps(private)
            assert not harness.client.created_messages and not harness.client.patched_messages
            await _complete_iam_login(monkeypatch, login_url, make_test_jwt())
            await harness.drain()
            updates = [r["body"] for r in harness.client.raw_requests if r["uri"] == "/open-apis/interactive/v1/card/update"]
            assert len(updates) == 1 and updates[0]["token"] == "c-test-exclusive-update"
            receipt = updates[0]["card"]
            assert receipt["open_ids"] == ["ou_origin"] and receipt["config"]["update_multi"] is False
            assert not any(n.get("tag") == "button" for n in _walk_card_elements(receipt))
            assert not any(m["target_message_id"] == reply["message_id"] for m in harness.client.patched_messages)
            assert get_token_vault().get_secret("ou_other") is None
            resumed = harness.drain_inbound_messages()
            assert len(resumed) == 1 and resumed[0].user_id == "ou_origin"

    @pytest.mark.asyncio
    async def test_open_haier_auth_button_uses_ephemeral_card_in_standard_group(
        self,
        tmp_path: Path,
        monkeypatch,
    ):
        """普通群聊中点击 [🔐 点击进行海尔认证] (open_haier_auth) 按钮时，优先推送仅点击者可见的群临时卡片。"""
        async with create_feishu_harness(tmp_path, monkeypatch, bot_open_id="ou_haier_bot") as harness:
            resp = await harness.deliver_card_action(
                make_feishu_card_action_event(
                    operator_open_id="ou_std_clicker",
                    action_value={"action": "open_haier_auth", "chat_id": "oc_std_group_01"},
                    open_message_id="om_help_card_1",
                    open_chat_id="oc_std_group_01",
                )
            )
            assert resp is not None
            eph_sends = [
                r
                for r in harness.client.raw_requests
                if "/ephemeral/v1/send" in (r.get("uri") or "")
                and (r.get("body") or {}).get("open_id") == "ou_std_clicker"
            ]
            dm_sends = [
                m
                for m in harness.client.created_messages
                if m.get("receive_id_type") == "open_id" and m.get("receive_id") == "ou_std_clicker"
            ]
            assert len(eph_sends) == 1 and not dm_sends

    @pytest.mark.asyncio
    async def test_p2p_login_replies_to_question_and_rejects_legacy_form(
        self,
        tmp_path: Path,
        monkeypatch,
    ):
        from app.haier_crm import get_token_vault

        _configure_iam(monkeypatch)
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_p2p_99",
                    msg_id="om_p2p_q1",
                    sender_open_id="ou_p2p_am",
                    chat_type="p2p",
                    content={"text": "分析商机 SJ20267700"},
                )
            )
            assert harness.drain_inbound_messages() == []

            assert not harness.client.created_messages
            reply = harness.client.replied_messages[0]
            assert reply["target_message_id"] == "om_p2p_q1"
            url = _auth_url(reply["content"])
            leaked = make_test_jwt()
            response = await harness.deliver_card_action(
                make_feishu_card_action_event(
                    operator_open_id="ou_p2p_am",
                    action_value={"action": "submit_haier_token"},
                    form_value={"haier_sso_token": leaked},
                    open_message_id="om_legacy_card",
                    open_chat_id="oc_p2p_99",
                )
            )
            assert "/auth" in response.toast.content and leaked not in response.toast.content
            assert get_token_vault().get_secret("ou_p2p_am") is None
            assert not harness.drain_inbound_messages()
            await _complete_iam_login(monkeypatch, url, make_test_jwt())
            await harness.drain()
            receipts = [m for m in harness.client.patched_messages if m["target_message_id"] == reply["message_id"]]
            assert len(receipts) == 1
            assert not any(n.get("tag") == "button" for n in _walk_card_elements(receipts[0]["content"]))
            resumed = harness.drain_inbound_messages()
            assert len(resumed) == 1
            assert "SJ20267700" in resumed[0].text

    @pytest.mark.asyncio
    @pytest.mark.parametrize("cause", ["ttl", "http_401", "mcp_unauthorized"])
    async def test_expiration_prompts_in_current_group_without_waiting_for_model(self, tmp_path, monkeypatch, cause):
        """模拟长查询期间凭证失效，确保只向出错群内的提问者推送一次登录链接并恢复原请求。"""
        import time
        from types import SimpleNamespace

        from langchain_core.tools import ToolException

        from app.haier_crm import get_token_vault
        from app.haier_crm.mcp_bridge import _PerCallBearerAuth, _resolve_sender_secret, build_haier_crm_interceptor

        _configure_iam(monkeypatch)
        vault = get_token_vault()
        now = time.time()
        monkeypatch.setattr(vault, "_clock", lambda: now)
        vault.put("ou_owner", make_test_jwt(), ttl_seconds=30)
        vault.put("ou_peer", make_test_jwt())
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            for group in (["current"] if cause == "ttl" else ["current", "other"]):
                await harness.deliver_message(
                    make_feishu_message_event(
                        chat_id=f"oc_{group}", msg_id=f"om_{group}", sender_open_id="ou_owner", chat_type="group",
                        content={"text": "@_user_1 分析商机 SJ2121"},
                        mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                    )
                )
                assert len(harness.drain_inbound_messages()) == 1
            runtime = SimpleNamespace(context={"channel_user_id": "ou_owner", "channel_message_id": "om_current"})
            if cause == "ttl":
                now += 31
            elif cause == "http_401":
                auth = _PerCallBearerAuth(*_resolve_sender_secret(runtime))
                for status in (403, 401):
                    transport = httpx.MockTransport(lambda request, code=status: httpx.Response(code))
                    async with httpx.AsyncClient(transport=transport, auth=auth) as client:
                        await client.post("https://crm.invalid/mcp")
                    if status == 403:
                        assert vault.get_secret("ou_owner") is not None
                        assert not vault.pending_expirations()
            else:
                async def denied(_request):
                    """MCP 使用 HTTP 200 并返回业务层的失效代码。"""
                    return SimpleNamespace(isError=True, content=[SimpleNamespace(text="请求被拒绝")], structuredContent={"code": "TOKEN_EXPIRED"})

                request = SimpleNamespace(server_name="opportunity", runtime=runtime, headers={}, override=lambda **kw: kw)
                with pytest.raises(ToolException, match="401"):
                    await build_haier_crm_interceptor()(request, denied)

            # 不发第二条消息，也不依赖模型生成某种特定文案。
            async with asyncio.timeout(3):
                while not any("/ephemeral/v1/send" in r["uri"] for r in harness.client.raw_requests):
                    await asyncio.sleep(0.02)
            harness.channel._prompt_expired_haier_queries()
            await harness.drain()
            calls = [r["body"] for r in harness.client.raw_requests if "/ephemeral/v1/send" in r["uri"]]
            assert len(calls) == 1
            assert calls[0]["open_id"] == "ou_owner" and calls[0]["chat_id"] == "oc_current"
            assert "已失效" in json.dumps(calls[0]["card"], ensure_ascii=False)
            assert not harness.client.created_messages
            assert vault.get_secret("ou_owner") is None and vault.get_secret("ou_peer") is not None
            await _complete_iam_login(monkeypatch, _auth_url(calls[0]["card"]), make_test_jwt())
            resumed = harness.drain_inbound_messages()
            assert len(resumed) == 1 and resumed[0].thread_ts == "om_current"
        assert harness.channel._haier_expiry_task is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("chat_type", ["group", "p2p"])
    async def test_idle_expiration_sends_one_login_card_in_original_chat(self, tmp_path, monkeypatch, chat_type):
        """查询已结束时也主动提醒本人，原群内只发临时卡，单聊只回复原消息，均不重放旧问题。"""
        import time

        from app.haier_crm import get_token_vault, verify_haier_auth_ticket

        _configure_iam(monkeypatch)
        vault = get_token_vault()
        now = time.time()
        monkeypatch.setattr(vault, "_clock", lambda: now)
        vault.put("ou_idle", make_test_jwt(), ttl_seconds=30)
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_idle", msg_id="om_idle", sender_open_id="ou_idle", chat_type=chat_type,
                    content={"text": "@_user_1 分析商机 SJ921"},
                    mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                )
            )
            assert len(harness.drain_inbound_messages()) == 1
            await harness.channel.send(
                OutboundMessage(channel_name="feishu", chat_id="oc_idle", thread_id="thread_idle", thread_ts="om_idle", text="已完成")
            )
            now += 31
            async with asyncio.timeout(3):
                while not any("已失效" in json.dumps(card, ensure_ascii=False) for card in _all_sent_cards(harness.client)):
                    await asyncio.sleep(0.02)
            harness.channel._prompt_expired_haier_queries()
            await harness.drain()
            cards = [card for card in _all_sent_cards(harness.client) if "已失效" in json.dumps(card, ensure_ascii=False)]
            assert len(cards) == 1 and not harness.client.created_messages
            if chat_type == "group":
                bodies = [req["body"] for req in harness.client.raw_requests if "/ephemeral/v1/send" in req["uri"]]
                assert len(bodies) == 1 and bodies[0]["open_id"] == "ou_idle" and bodies[0]["chat_id"] == "oc_idle"
            else:
                assert harness.client.replied_messages[-1]["target_message_id"] == "om_idle"
            claims = verify_haier_auth_ticket(_auth_url(cards[0]).split("ticket=")[1])
            assert claims.open_id == "ou_idle" and not claims.pending_request_id
            await _complete_iam_login(monkeypatch, _auth_url(cards[0]), make_test_jwt(), expect_resume=False)
            await harness.drain()
            if chat_type == "group":
                assert len([r for r in harness.client.raw_requests if "/ephemeral/v1/delete" in r["uri"]]) == 1
            else:
                assert harness.client.patched_messages[-1]["target_message_id"] == harness.client.replied_messages[-1]["message_id"]
            assert not harness.drain_inbound_messages()

    @pytest.mark.asyncio
    async def test_followup_checks_expiration_before_queue_and_resumes_only_followup(self, tmp_path, monkeypatch):
        """同一会话首问已通过也必须重新校验追问。抢在定时检查前发现过期时只发一张卡。"""
        import time

        from app.haier_crm import get_token_vault

        _configure_iam(monkeypatch)
        now = time.time()
        vault = get_token_vault()
        monkeypatch.setattr(vault, "_clock", lambda: now)
        vault.put("ou_a", make_test_jwt(), ttl_seconds=30)
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            async def ask(message_id: str) -> None:
                """用同一发言人在同一群内连续提问。"""
                await harness.deliver_message(
                    make_feishu_message_event(
                        chat_id="oc_a", msg_id=message_id, sender_open_id="ou_a", chat_type="group",
                        content={"text": "@_user_1 分析商机 SJ2121"},
                        mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                    )
                )

            await ask("om_first")
            assert len(harness.drain_inbound_messages()) == 1
            now += 31
            await ask("om_followup")
            harness.channel._prompt_expired_haier_queries()
            await harness.drain()
            assert not harness.drain_inbound_messages()
            cards = [r["body"]["card"] for r in harness.client.raw_requests if "/ephemeral/v1/send" in r["uri"]]
            assert len(cards) == 1 and "已失效" in json.dumps(cards, ensure_ascii=False)
            assert not harness.client.created_messages
            await _complete_iam_login(monkeypatch, _auth_url(cards[0]), make_test_jwt())
            resumed = harness.drain_inbound_messages()
            assert len(resumed) == 1 and resumed[0].thread_ts == "om_followup"

    @pytest.mark.asyncio
    async def test_expired_clarification_resumes_after_login(self, tmp_path, monkeypatch):
        """卡片澄清同样经过登录校验，认证后恢复用户选择与原会话，期间不提交模型请求。"""
        from app.channels.feishu import HUMAN_INPUT_RESPONSE_METADATA_KEY
        from app.haier_crm import get_token_vault

        _configure_iam(monkeypatch)
        vault = get_token_vault()
        vault.put("ou_owner", make_test_jwt())
        vault.invalidate("ou_owner", vault.get_secret("ou_owner"))
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            # 与真实澄清卡一致，当前聊天和卡片必须同属一个仍然有效的探讨。
            await harness.store.set_thread_id("feishu", "oc_origin", "thread1")
            await harness.store.set_thread_id("feishu", "oc_origin", "thread1", topic_id="feishu-card:thread1")
            entry = {
                "card_message_id": "om_clarify", "chat_id": "oc_origin", "chat_type": "group",
                "originator_open_id": "ou_owner", "topic_id": "feishu-card:thread1", "thread_id": "thread1",
                "request_id": "req1", "source": "ask_clarification",
            }
            await harness.channel._resolve_card_click(entry, option_id="choice", option_value="客户甲", operator_open_id="ou_owner")
            assert not harness.drain_inbound_messages()
            assert not harness.client.patched_messages
            url = _auth_url(_all_sent_cards(harness.client)[0])
            await _complete_iam_login(monkeypatch, url, make_test_jwt())
            await harness.drain()
            resumed = harness.drain_inbound_messages()
            assert len(resumed) == 1 and resumed[0].thread_ts == "om_clarify"
            assert resumed[0].metadata[HUMAN_INPUT_RESPONSE_METADATA_KEY]["value"] == "客户甲"

    @pytest.mark.asyncio
    async def test_expired_while_queued_never_sends_http_request(self, monkeypatch):
        """模拟握手步骤间凭证到期，确保传输层发包前拦截。"""
        import time
        from unittest.mock import Mock

        from app.haier_crm import HaierMCPAuthError, get_token_vault
        from app.haier_crm.mcp_bridge import _PerCallBearerAuth

        vault = get_token_vault()
        now = time.time()
        monkeypatch.setattr(vault, "_clock", lambda: now)
        vault.put("ou_owner", make_test_jwt(), ttl_seconds=30)
        auth = _PerCallBearerAuth("ou_owner", vault.get_secret("ou_owner"))
        now += 31
        transport = Mock()
        async with httpx.AsyncClient(transport=httpx.MockTransport(transport), auth=auth) as client:
            with pytest.raises(HaierMCPAuthError):
                await client.post("https://crm.invalid/mcp")
        transport.assert_not_called()
        assert vault.claim_expiration("ou_owner")

    @pytest.mark.asyncio
    async def test_expired_before_question_and_missing_iam_never_open_dm_or_form(self, tmp_path, monkeypatch):
        """在门禁刚好发现失效时合并通知。未配置 IAMA 也不能回退为表单或私聊。"""
        from app.haier_crm import get_token_vault

        vault = get_token_vault()
        vault.put("ou_owner", "expired_session", ttl_seconds=1)
        monkeypatch.setattr(vault, "_clock", lambda: 10**10)
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_current", msg_id="om_query", sender_open_id="ou_owner", chat_type="group",
                    content={"text": "@_user_1 分析商机 SJ2121"},
                    mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                )
            )
            assert not vault.pending_expirations()
            assert not harness.client.created_messages and not harness.drain_inbound_messages()
            cards = _all_sent_cards(harness.client)
            assert len(cards) == 1
            assert "请联系管理员" in json.dumps(cards, ensure_ascii=False)
            assert not any(n.get("tag") in {"input", "form", "button"} for n in _walk_card_elements(cards))

    def test_all_card_builders_set_update_multi_true_preventing_feishu_230099_300302(self):
        """回归验证全量飞书卡片构建器（含 Card 2.0 与交互卡片）均显式设置 update_multi=True，杜绝飞书服务端 230099/300302 编译拒绝。"""
        from app.channels.feishu_haier import (
            build_file_shield_card,
            build_haier_auth_card_v2,
            build_haier_final_card_content,
            build_help_card,
            build_logout_card,
            build_new_session_started_card,
            build_plaintext_token_warning_card,
            build_status_card,
            build_topic_per_session_guidance_card,
        )

        card_samples: list[tuple[str, dict[str, Any]]] = [
            (
                "build_haier_auth_card_v2_p2p",
                build_haier_auth_card_v2(
                    pending_request_id="req_reg_01",
                    sso_authorize_url="http://127.0.0.1:8001/api/haier-auth/login?ticket=sample.sig",
                ),
            ),
            (
                "build_haier_auth_card_v2_ephemeral",
                build_haier_auth_card_v2(
                    pending_request_id="req_reg_02",
                ),
            ),
            ("build_plaintext_token_warning_card", json.loads(build_plaintext_token_warning_card())),
            ("build_file_shield_card", json.loads(build_file_shield_card())),
            ("build_logout_card", json.loads(build_logout_card(revoked=True))),
            ("build_new_session_started_card", json.loads(build_new_session_started_card(chat_type="group"))),
            ("build_topic_per_session_guidance_card", json.loads(build_topic_per_session_guidance_card())),
            (
                "build_status_card",
                json.loads(
                    build_status_card(
                        vault_status={"authenticated": True, "remaining_seconds": 3600},
                        thread_id="df_reg_01",
                        chat_id="oc_p2p_reg",
                        chat_type="p2p",
                        topic_id="om_reg_01",
                    )
                ),
            ),
            (
                "build_help_card",
                json.loads(build_help_card(chat_id="oc_p2p_reg", chat_type="p2p", topic_id="om_reg_01")),
            ),
            (
                "build_haier_final_card_content",
                json.loads(
                    build_haier_final_card_content(
                        "### 1. 战略客户基本面画像\n> **口径说明：** 来自政企CRM-MCP。",
                        is_high_risk=False,
                        include_actions=True,
                        chat_id="oc_p2p_reg",
                        chat_type="p2p",
                        topic_id="om_reg_01",
                    )
                ),
            ),
        ]

        for builder_name, card_dict in card_samples:
            assert isinstance(card_dict, dict), f"{builder_name} 必须返回有效字典"
            cfg = card_dict.get("config")
            assert isinstance(cfg, dict), f"{builder_name} 缺少 config 配置块: {card_dict}"
            assert cfg.get("update_multi") is True, (
                f"{builder_name} 必须设置 config.update_multi=True，严禁为 False（否则飞书报错 230099/300302）: {cfg}"
            )


class TestWebTicketAuthRouterIntegration:
    """验证网关挂载的 /api/haier-auth 短期签名票据个人网页/飞书内嵌页认证与挂起查询自动续跑链路（#8 要求）。"""

    @pytest.mark.asyncio
    async def test_gateway_rejects_forms_and_direct_token_callbacks(self, monkeypatch):
        """旧网页、表单和回调参数都不能绕过 IAMA 授权码换票。"""
        from app.gateway.app import create_app
        from app.haier_crm import get_token_vault, issue_haier_auth_ticket

        _configure_iam(monkeypatch)
        transport = httpx.ASGITransport(app=create_app())
        async with httpx.AsyncClient(transport=transport, base_url="https://haier-bot.internal.test") as client:
            assert (await client.get("/api/haier-auth/login?ticket=tampered.invalid.ticket")).status_code == 400
            ticket = issue_haier_auth_ticket("ou_web")
            login = await client.get("/api/haier-auth/login", params={"ticket": ticket, "mode": "form"})
            assert login.status_code == 302 and "<form" not in login.text
            raw = make_test_jwt()
            for kind in ("json", "data"):
                response = await client.post("/api/haier-auth/callback", **{kind: {"ticket": ticket, "token": raw}})
                assert response.status_code in {403, 405} and raw not in response.text
            for fields in ({"access_token": raw}, {"token": raw}, {"code": "abc", "access_token": raw}):
                fields["state"] = issue_haier_auth_ticket("ou_web")
                response = await client.get("/api/haier-auth/callback", params=fields)
                assert response.status_code == 400 and raw not in response.text
            assert get_token_vault().get_secret("ou_web") is None


class TestHaierIAMNativeIntegration:
    """验证海尔集团统一身份认证（HAIER_IAM_HOST=https://iama.haier.net）原生接入、自动 SSO 激活、网关路由挂载与换票续跑。"""

    def test_haier_iam_env_auto_activates_sso_mounts_routes_and_builds_iama_hash_authorize_url(self, monkeypatch):
        from urllib.parse import parse_qs, urlparse

        from app.haier_crm import (
            DEFAULT_HAIER_IAM_AUTHORIZE_PATH,
            DEFAULT_HAIER_IAM_TOKEN_PATH,
            HaierTokenProvider,
            detect_deployment_host_ip,
            is_haier_auth_route_enabled,
        )

        # 1. 未配置真实 CLIENT_ID（仅占位符）时不应误激活 sso 模式
        monkeypatch.setenv("HAIER_IAM_HOST", "https://iama.haier.net")
        monkeypatch.setenv("HAIER_IAM_CLIENT_ID", "<YOUR_HAIER_IAM_CLIENT_ID>")
        monkeypatch.setenv("HAIER_IAM_CLIENT_SECRET", "<YOUR_HAIER_IAM_CLIENT_SECRET>")
        placeholder_provider = HaierTokenProvider()
        assert placeholder_provider.get_sso_authorize_url("ou_unknown") is None
        assert not is_haier_auth_route_enabled()

        # 2. 配置有效 HAIER_IAM_HOST + HAIER_IAM_CLIENT_ID 时，无需显式设置 HAIER_AUTH_MODE 即自动激活 sso 模式并启用网关路由
        synthetic_cid = "iam_test_client_id_889900"
        synthetic_secret = f"iam_test_secret_{uuid.uuid4().hex}"
        monkeypatch.setenv("HAIER_IAM_CLIENT_ID", synthetic_cid)
        monkeypatch.setenv("HAIER_IAM_CLIENT_SECRET", synthetic_secret)

        detected_ip = detect_deployment_host_ip()
        expected_callback = f"http://{detected_ip}:8001/api/haier-auth/callback"

        provider = HaierTokenProvider()
        assert provider.is_configured
        assert is_haier_auth_route_enabled() is True
        assert DEFAULT_HAIER_IAM_AUTHORIZE_PATH == "/#/login"
        assert DEFAULT_HAIER_IAM_TOKEN_PATH == "/api/oauth/token/code"
        assert provider.resolve_authorize_url() == "https://iama.haier.net/#/login"
        assert provider.resolve_token_url() == "https://iama.haier.net/api/oauth/token/code"
        assert provider.resolve_redirect_uri() == expected_callback

        # 3. 未设置 HAIER_AUTH_PUBLIC_BASE_URL 时，get_sso_authorize_url 直接构建使用部署服务真实 IP 的海尔 IAMA 登录地址
        direct_iam_url = provider.get_sso_authorize_url("ou_iam_direct_user", "req_direct_01")
        assert direct_iam_url is not None
        parsed = urlparse(direct_iam_url)
        assert parsed.scheme == "https"
        assert parsed.netloc == "iama.haier.net"
        assert parsed.fragment == "/login"
        qs = parse_qs(parsed.query)
        assert qs.get("response_type") == ["code"]
        assert qs.get("client_id") == [synthetic_cid]
        assert qs.get("redirect_uri") == [expected_callback]
        assert qs.get("state") and len(qs["state"][0]) > 20

        # 4. 旧版模式开关不能重新启用手动提交
        monkeypatch.setenv("HAIER_AUTH_MODE", "card")
        assert provider.is_configured and provider.get_sso_authorize_url("ou_valid")

    @pytest.mark.asyncio
    async def test_haier_iam_feishu_button_gateway_302_redirect_and_iama_nested_code_exchange_autoresume(
        self,
        tmp_path: Path,
        monkeypatch,
    ):
        """端到端验证飞书 [🔐 点击进行海尔认证] -> /api/haier-auth/login 302 跳转 IAMA -> /api/oauth/token/code 嵌套信封换票 -> 自动续跑。"""
        import contextlib
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from urllib.parse import parse_qs, urlparse

        from app.haier_crm import get_token_vault

        synthetic_cid = "iam_e2e_client_id_2026"
        synthetic_secret = f"iam_e2e_secret_{uuid.uuid4().hex}"
        issued_jwt = make_test_jwt(sub="H_IAMA_E2E_01", exp_offset_seconds=3600)
        captured_token_calls: list[dict[str, Any]] = []

        class _MockHaierIAMAHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(length).decode("utf-8")
                content_type = (self.headers.get("Content-Type") or "").lower()
                app_key = self.headers.get("Application-Key") or ""
                captured_token_calls.append(
                    {
                        "path": self.path,
                        "content_type": content_type,
                        "application_key": app_key,
                        "raw_body": raw_body,
                    }
                )
                if self.path == "/api/oauth/token/code":
                    if "application/json" not in content_type or app_key != synthetic_cid:
                        self.send_response(500)
                        self.end_headers()
                        return
                    data = json.loads(raw_body)
                    if (
                        data.get("client_id") == synthetic_cid
                        and data.get("client_secret") == synthetic_secret
                        and data.get("code") == "iama_live_code_7788"
                        and data.get("grant_type") == "authorization_code"
                    ):
                        resp_bytes = json.dumps(
                            {
                                "result": None,
                                "resultCode": "0",
                                "resultMsg": "成功",
                                "data": {"access_token": issued_jwt, "expires_in": 3600},
                            },
                            ensure_ascii=False,
                        ).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json; charset=utf-8")
                        self.send_header("Content-Length", str(len(resp_bytes)))
                        self.end_headers()
                        self.wfile.write(resp_bytes)
                        return
                self.send_response(401)
                self.end_headers()

        server = ThreadingHTTPServer(("127.0.0.1", 0), _MockHaierIAMAHandler)
        port = server.server_address[1]
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()

        try:
            mock_iam_host = f"http://127.0.0.1:{port}"
            monkeypatch.setenv("HAIER_IAM_HOST", mock_iam_host)
            monkeypatch.setenv("HAIER_IAM_CLIENT_ID", synthetic_cid)
            monkeypatch.setenv("HAIER_IAM_CLIENT_SECRET", synthetic_secret)
            monkeypatch.setenv("HAIER_AUTH_PUBLIC_BASE_URL", "https://haier-gateway.internal.test")
            monkeypatch.setenv("FEISHU_DOMAIN", "https://open.feishu.cn")

            async with create_feishu_harness(tmp_path, monkeypatch, bot_open_id="ou_haier_bot") as harness:
                # 1. 未认证用户在飞书群发起查询 -> 挂起查询并下发包含 [🔐 点击进行海尔认证] 按钮的仅本人可见卡片
                await harness.deliver_message(
                    make_feishu_message_event(
                        chat_id="oc_group_iama",
                        msg_id="om_iama_q1",
                        sender_open_id="ou_iama_am",
                        chat_type="group",
                        content={"text": "@_user_1 分析商机 SJ20265588"},
                        mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                    )
                )
                assert harness.drain_inbound_messages() == []

                ephemeral_calls = [r for r in harness.client.raw_requests if "/ephemeral/v1/send" in (r.get("uri") or "")]
                assert len(ephemeral_calls) == 1
                card_obj = ephemeral_calls[0]["body"]["card"]
                url_buttons = [
                    n
                    for n in _walk_card_elements(card_obj)
                    if n.get("tag") == "button"
                    and "点击进行海尔认证" in json.dumps(n.get("text") or {}, ensure_ascii=False)
                    and n.get("behaviors")
                ]
                assert url_buttons, f"配置 HAIER_IAM_* 后卡片必须提供 [🔐 点击进行海尔认证] 按钮: {card_obj}"
                login_url = _auth_url(card_obj)
                parsed_login = urlparse(login_url)
                assert parsed_login.path == "/api/haier-auth/login"
                ticket = parse_qs(parsed_login.query)["ticket"][0]

                import app.gateway.app as gateway_app_mod

                fastapi_app = gateway_app_mod.create_app()
                transport = httpx.ASGITransport(app=fastapi_app)
                async with httpx.AsyncClient(transport=transport, base_url="https://haier-gateway.internal.test") as client:
                    # 2. 访问 /api/haier-auth/login?ticket=... 在 sso 模式下自动 302 重定向到海尔 IAMA /#/login
                    redirect_resp = await client.get(f"{parsed_login.path}?{parsed_login.query}", follow_redirects=False)
                    assert redirect_resp.status_code == 302
                    iam_location = redirect_resp.headers["location"]
                    parsed_iam = urlparse(iam_location)
                    assert f"{parsed_iam.scheme}://{parsed_iam.netloc}" == mock_iam_host
                    assert parsed_iam.fragment == "/login"
                    iam_qs = parse_qs(parsed_iam.query)
                    assert iam_qs["client_id"] == [synthetic_cid]
                    assert iam_qs["response_type"] == ["code"]
                    assert iam_qs["state"] == [ticket]
                    assert iam_qs["redirect_uri"] == ["https://haier-gateway.internal.test/api/haier-auth/callback"]

                    # 旧版参数只能跳转海尔认证
                    form_resp = await client.get(f"{parsed_login.path}?{parsed_login.query}&mode=form", follow_redirects=False)
                    assert form_resp.status_code == 302
                    assert form_resp.headers["location"] == iam_location

                    # 3. 海尔 IAMA 登录完成后回调 GET /api/haier-auth/callback?code=...&state=<ticket>&language=zhCN
                    cb_resp = await client.get(
                        "/api/haier-auth/callback",
                        params={"code": "iama_live_code_7788", "state": ticket, "language": "zhCN"},
                        headers={"Accept": "application/json"},
                    )
                    assert cb_resp.status_code == 200, f"IAMA 授权码回调换票应成功: {cb_resp.status_code} {cb_resp.text}"
                    cb_json = cb_resp.json()
                    assert cb_json["ok"] is True
                    assert cb_json["authenticated"] is True
                    assert cb_json["resumed_pending_query"] is True
                    # 授权码返回的短时限优先于本地默认的 20 小时。
                    assert 3500 <= cb_json["ttl_seconds"] <= 3600
                    assert "20 小时" not in cb_json["message"]
                    assert issued_jwt not in cb_resp.text
                    assert synthetic_secret not in cb_resp.text

                    # 4. 一次性 state 票据防重放校验
                    replay_resp = await client.get(
                        "/api/haier-auth/callback",
                        params={"code": "iama_live_code_7788", "state": ticket},
                        headers={"Accept": "application/json"},
                    )
                    assert replay_resp.status_code == 400

                # 校验后端确实以 JSON + Application-Key 调用了 /api/oauth/token/code
                assert len(captured_token_calls) == 1
                assert captured_token_calls[0]["path"] == "/api/oauth/token/code"
                assert captured_token_calls[0]["application_key"] == synthetic_cid
                assert "application/json" in captured_token_calls[0]["content_type"]

                # 校验个人凭证已注入 InMemoryTokenVault['ou_iama_am'] 且挂起商机查询已自动唤醒续跑
                await harness.drain()
                stored_secret = get_token_vault().get_secret("ou_iama_am")
                assert stored_secret is not None
                assert stored_secret.get_secret_value() == issued_jwt

                resumed_msgs = harness.drain_inbound_messages()
                assert len(resumed_msgs) == 1
                assert resumed_msgs[0].user_id == "ou_iama_am"
                assert "SJ20265588" in resumed_msgs[0].text
        finally:
            with contextlib.suppress(Exception):
                server.shutdown()
                server.server_close()

    def test_authorization_code_supports_top_level_payload_and_basic_auth_401_fallback(
        self,
        monkeypatch,
    ):
        """验证标准 OAuth2 表单换票在遇到 HTTP 401 时自动切换 HTTP Basic Auth 重试，并兼容顶层与嵌套 access_token。"""
        import base64
        import contextlib
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from urllib.parse import parse_qs

        from app.haier_crm import HaierTokenProvider, get_token_vault

        synthetic_cid = "iam_basic_cid_01"
        synthetic_secret = f"iam_basic_secret_{uuid.uuid4().hex}"
        expected_basic = "Basic " + base64.b64encode(f"{synthetic_cid}:{synthetic_secret}".encode()).decode("ascii")
        code_jwt = make_test_jwt(sub="H_BASIC_CODE_01", exp_offset_seconds=3600)
        attempts: list[tuple[str, str | None, dict[str, list[str]]]] = []

        class _BasicOnlyOAuthHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(length).decode("utf-8")
                form_data = parse_qs(raw_body)
                auth_hdr = self.headers.get("Authorization")
                attempts.append((self.path, auth_hdr, form_data))

                # 模拟仅接受 HTTP Basic Auth 客户端认证的企业网关：表单携带 client_secret 时返回 401
                if auth_hdr != expected_basic:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="HaierIAM"')
                    self.end_headers()
                    return

                body_bytes = json.dumps({"access_token": code_jwt, "token_type": "Bearer"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body_bytes)))
                self.end_headers()
                self.wfile.write(body_bytes)

        server = ThreadingHTTPServer(("127.0.0.1", 0), _BasicOnlyOAuthHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()

        try:
            base = f"http://127.0.0.1:{port}"
            monkeypatch.setenv("HAIER_IAM_HOST", base)
            monkeypatch.setenv("HAIER_IAM_TOKEN_PATH", "/oauth2/token")
            monkeypatch.setenv("HAIER_IAM_CLIENT_ID", synthetic_cid)
            monkeypatch.setenv("HAIER_IAM_CLIENT_SECRET", synthetic_secret)

            provider = HaierTokenProvider()

            # 1. exchange_authorization_code：首次表单提交收到 401 -> 自动切换 HTTP Basic Auth 重试并解析顶层 access_token
            tok_code = provider.exchange_authorization_code("oauth_code_basic_1", open_id="ou_basic_user_1")
            assert tok_code is not None
            assert tok_code.get_secret_value() == code_jwt
            assert get_token_vault().get_secret("ou_basic_user_1").get_secret_value() == code_jwt

            code_attempts = [a for a in attempts if a[0] == "/oauth2/token"]
            assert len(code_attempts) == 2
            assert code_attempts[0][1] is None
            assert code_attempts[1][1] == expected_basic
            assert "client_secret" not in code_attempts[1][2]

        finally:
            with contextlib.suppress(Exception):
                server.shutdown()
                server.server_close()


class TestCommandsButtonsAndHighRiskReportCards:
    """验证 /auth、/logout、/status、/help、「开启新的探讨」按钮与 /new 开启新会话、经营看板与 >24KB 分片。"""

    @pytest.mark.asyncio
    async def test_commands_and_new_discussion_session_reset_via_command_and_button(self, tmp_path: Path, monkeypatch):
        from app.haier_crm import get_token_vault

        vault = get_token_vault()
        _configure_iam(monkeypatch)
        secret_jwt = make_test_jwt(sub="H_CMD_USER", exp_offset_seconds=3600)

        async with create_feishu_harness(tmp_path, monkeypatch, bot_open_id="ou_haier_bot") as harness:
            # 1. /auth 主动唤起卡片 2.0 海尔认证链接
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_p2p_cmd",
                    sender_open_id="ou_cmd_user",
                    chat_type="p2p",
                    content={"text": "/auth"},
                )
            )
            url = _auth_url(_all_sent_cards(harness.client)[0])

            # 2. 登录后执行 /status（严禁回显任何凭证字符，且无冗余按钮）
            await _complete_iam_login(monkeypatch, url, secret_jwt, expect_resume=False)
            await harness.drain()
            (receipt,) = harness.client.patched_messages
            assert receipt["target_message_id"] == harness.client.replied_messages[0]["message_id"]
            assert receipt["content"]["header"]["template"] == "green"
            assert not any(term in receipt["content_raw"] for term in ("button", "ticket", "http", secret_jwt))
            assert not harness.drain_inbound_messages()
            before_replies = len(harness.client.replied_messages) + len(harness.client.created_messages)
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_p2p_cmd",
                    sender_open_id="ou_cmd_user",
                    chat_type="p2p",
                    content={"text": "/status"},
                )
            )
            after_replies = len(harness.client.replied_messages) + len(harness.client.created_messages)
            assert after_replies > before_replies
            latest_raw = (
                harness.client.replied_messages[-1]["content_raw"]
                if harness.client.replied_messages
                else harness.client.created_messages[-1]["content_raw"]
            )
            assert secret_jwt not in latest_raw
            assert "eyJ" not in latest_raw
            assert any(kw in latest_raw for kw in ("已认证", "有效", "分钟", "状态"))
            assert "status_open_auth_btn" not in latest_raw
            assert "status_logout_btn" not in latest_raw

            # 3. /help 返回群组共享会话记忆与「开启新的探讨」使用说明
            harness.drain_inbound_messages()
            before_help = len(harness.client.replied_messages) + len(harness.client.created_messages)
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_p2p_cmd",
                    sender_open_id="ou_cmd_user",
                    chat_type="p2p",
                    content={"text": "/help"},
                )
            )
            after_help = len(harness.client.replied_messages) + len(harness.client.created_messages)
            assert after_help > before_help
            help_raw = harness.client.replied_messages[-1]["content_raw"]
            assert "开启新的探讨" in help_raw
            assert "历史记忆" in help_raw or "历史会话记忆" in help_raw
            assert "help_open_auth_btn" not in help_raw

            # 4. /logout 瞬时擦除个人内存凭证
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_p2p_cmd",
                    sender_open_id="ou_cmd_user",
                    chat_type="p2p",
                    content={"text": "/logout"},
                )
            )
            assert vault.get_secret("ou_cmd_user") is None

            # 5. 点击 [🔒 注销凭证] 按钮回调 (logout_haier_token)
            vault.put("ou_cmd_user", secret_jwt)
            await harness.deliver_card_action(
                make_feishu_card_action_event(
                    operator_open_id="ou_cmd_user",
                    action_value={"action": "logout_haier_token"},
                    open_chat_id="oc_p2p_cmd",
                )
            )
            assert vault.get_secret("ou_cmd_user") is None

            # 6. 群组共享会话模式下：发送 /new、/reset、新建会话、开启新的探讨 均立即重置该群组旧会话绑定并返回「已开启新的探讨」确认卡
            for new_cmd in ("/new", "/reset", "新建会话", "开启新的探讨", "\u958b\u555f新的探\u8a0e"):
                await harness.store.set_thread_id(
                    "feishu",
                    "oc_group_reset_test",
                    "df_active_group_thread_99",
                    topic_id=None,
                    user_id="ou_cmd_user",
                )
                before_cnt = len(harness.client.replied_messages)
                await harness.deliver_message(
                    make_feishu_message_event(
                        chat_id="oc_group_reset_test",
                        sender_open_id="ou_cmd_user",
                        chat_type="group",
                        content={"text": f"@_user_1 {new_cmd}"},
                        mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                    )
                )
                assert await harness.store.get_thread_id("feishu", "oc_group_reset_test") is None
                assert len(harness.client.replied_messages) > before_cnt
                last_reply = harness.client.replied_messages[-1]
                assert not last_reply["reply_in_thread"]
                assert "已开启新的探讨" in last_reply["content_raw"]

            # 7. 点击返回卡片底部的「开启新的探讨」按钮 (new_opportunity_session) 同样立即清空旧会话绑定并发送新探讨确认卡
            await harness.store.set_thread_id(
                "feishu",
                "oc_group_reset_test",
                "df_active_group_thread_100",
                topic_id=None,
                user_id="ou_cmd_user",
            )
            before_created = len(harness.client.created_messages)
            btn_resp = await harness.deliver_card_action(
                make_feishu_card_action_event(
                    operator_open_id="ou_cmd_user",
                    action_value={"action": "new_opportunity_session", "chat_id": "oc_group_reset_test", "chat_type": "group"},
                    open_chat_id="oc_group_reset_test",
                )
            )
            assert await harness.store.get_thread_id("feishu", "oc_group_reset_test") is None
            btn_toast = getattr(getattr(btn_resp, "toast", None), "content", "") or ""
            assert "正在" in btn_toast and "已开启" not in btn_toast
            assert len(harness.client.created_messages) > before_created
            assert "已开启新的探讨" in harness.client.created_messages[-1]["content_raw"]

    @pytest.mark.asyncio
    async def test_reset_retires_waiting_questions_only_in_the_selected_chat(self, tmp_path, monkeypatch):
        """两个群有待登录的问题。其他群员重置第一群后，旧登录链接仍能认证，但只允许第二群续跑。"""
        from app.haier_crm import get_pending_query_store, get_token_vault

        _configure_iam(monkeypatch)
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            for chat in ("oc_one", "oc_two"):
                await harness.deliver_message(
                    make_feishu_message_event(
                        chat_id=chat, sender_open_id="ou_asker", chat_type="group",
                        content={"text": "@_user_1 分析之前的客户"}, mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
                    )
                )
            links = [_auth_url(card) for card in _all_sent_cards(harness.client)]
            assert len(links) == 2 and len(get_pending_query_store()) == 2
            await harness.deliver_card_action(
                make_feishu_card_action_event(
                    operator_open_id="ou_colleague", open_chat_id="oc_one", action_value={"action": "new_opportunity_session"},
                )
            )
            await _complete_iam_login(monkeypatch, links[0], make_test_jwt(), expect_resume=False)
            assert not harness.drain_inbound_messages()
            assert get_token_vault().get_secret("ou_asker") is not None
            await _complete_iam_login(monkeypatch, links[1], make_test_jwt())
            assert [msg.chat_id for msg in harness.drain_inbound_messages()] == ["oc_two"]

    @pytest.mark.asyncio
    @pytest.mark.integration
    async def test_reset_rebinds_before_followup_and_rejects_late_card(self, tmp_path, monkeypatch, feishu_run_sessions):
        """经过真实 SDK 和 PostgreSQL 绑定验证切换。新问题不能抢跑，迟到的旧澄清不能恢复旧线程。"""
        from langgraph_sdk._async import LangGraphClient

        from app.channels.feishu_card_interaction import ClarificationCardRequest
        from app.channels.manager import ChannelManager
        from app.channels.message_bus import PENDING_CLARIFICATION_METADATA_KEY, InboundMessage
        from app.channels.store import SqlChannelStore
        from app.haier_crm import get_token_vault

        store = SqlChannelStore(feishu_run_sessions)
        await store.set_thread_id("feishu", "oc_one", "old")
        await store.set_thread_id("feishu", "oc_other", "other")
        await store.set_thread_id("feishu", "oc_one", "old", topic_id="feishu-card:old")
        started, release, attempted = asyncio.Event(), asyncio.Event(), asyncio.Event()
        get_token_vault().put("ou_member", make_test_jwt())
        queued = InboundMessage("feishu", "oc_one", "ou_member", "切换前排队的旧问题", thread_ts="om_queued")

        async def gateway(request: httpx.Request) -> httpx.Response:
            """只替换网关网络边界，暂停创建线程以还原刚点击按钮就追问的顺序。"""
            assert request.method == "POST" and request.url.path == "/threads"
            body = json.loads(request.content)
            assert "thread_id" not in body
            assert body["metadata"]["channel_source"]["chat_id"] == "oc_one"
            started.set()
            await release.wait()
            return httpx.Response(200, json={"thread_id": "fresh"})

        async with create_feishu_harness(tmp_path, monkeypatch, extra_config={"channel_store": store}) as harness:
            manager = ChannelManager(harness.bus, store)
            harness.channel.config["start_new_conversation"] = manager.start_new_conversation
            async with httpx.AsyncClient(transport=httpx.MockTransport(gateway), base_url="http://gateway.test") as client:
                manager._client = LangGraphClient(client)
                event = make_feishu_card_action_event(open_chat_id="oc_one", action_value={"action": "new_opportunity_session"})
                response = await asyncio.to_thread(harness.channel._on_card_action, event)
                assert response.toast.type == "info"

                async def followup() -> None:
                    """等待网关切换时提交普通问题，入队前必须等待切换完成。"""
                    attempted.set()
                    await harness.channel._prepare_inbound("om_fresh", InboundMessage("feishu", "oc_one", "ou_member", "它的合作历史呢？", thread_ts="om_fresh"))

                task = None
                try:
                    await asyncio.wait_for(started.wait(), timeout=5)
                    assert not harness.client.created_messages
                    assert await store.get_thread_id("feishu", "oc_one") == "old"
                    task = asyncio.create_task(followup())
                    await attempted.wait()
                    assert harness.bus.inbound_queue.empty()
                finally:
                    release.set()
                    if task is not None:
                        await task
                    await harness.drain()
                assert "已开启新的探讨" in harness.client.created_messages[-1]["content_raw"]
                assert await store.get_thread_id("feishu", "oc_one") == "fresh"
                assert await store.get_thread_id("feishu", "oc_other") == "other"
                # 切换前已在总线排队的问题不得作为新线程的首问执行。
                await manager._handle_chat(queued)
                assert "探讨已结束" in harness.client.replied_messages[-1]["content_raw"]
                [first] = harness.drain_inbound_messages()
                assert await manager._get_or_create_thread(manager._client, first) == ("fresh", False)
                _, config, context = manager._resolve_run_params(first, "fresh")
                assert config["configurable"]["thread_id"] == context["thread_id"] == "fresh"
                # 飞书延迟确认送达旧卡时，按钮和文字回复都不能再次关联到旧探讨。
                await harness.channel._remember_card_delivery(
                    OutboundMessage(
                        "feishu", "oc_one", "old", "请选择客户", thread_ts="om_old",
                        metadata={"user_id": "ou_member", PENDING_CLARIFICATION_METADATA_KEY: True},
                    ),
                    ClarificationCardRequest(
                        request_id="old_clarification", source="ask_clarification", question="请选择客户",
                        options=("之前的客户",), option_ids=("choice",), callback_token="late",
                    ),
                    "om_late",
                    topic_id="feishu-card:old",
                )
                assert harness.channel._card_registry.get_pending_entry("late") is None
                assert not harness.channel._pending_clarifications
                # 即使按钮点击在切换前已经通过初步校验，最终入队时仍须检查当前绑定。
                await harness.channel._resolve_card_click(
                    {"chat_id": "oc_one", "card_message_id": "om_late", "thread_id": "old", "topic_id": "feishu-card:old",
                     "request_id": "old_clarification", "source": "ask_clarification", "originator_open_id": "ou_member"},
                    option_id="choice", option_value="之前的客户", operator_open_id="ou_member",
                )
                assert not harness.drain_inbound_messages()
                assert await manager._get_or_create_thread(manager._client, InboundMessage("feishu", "oc_one", "ou_other", "展开说说")) == ("fresh", False)

    @pytest.mark.asyncio
    async def test_reset_failure_never_confirms_success(self, tmp_path, monkeypatch):
        """解绑失败时，原绑定和待登录问题均应保留，避免误报已隔离。"""
        from unittest.mock import AsyncMock

        from app.haier_crm import get_pending_query_store

        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            await harness.store.set_thread_id("feishu", "oc_one", "old")
            pending = get_pending_query_store()
            request_id = pending.put("ou_asker", {"chat_id": "oc_one", "text": "旧问题"})
            failure = AsyncMock(side_effect=TimeoutError("store unavailable"))
            monkeypatch.setattr(harness.store, "remove", failure)
            await harness.deliver_message(make_feishu_message_event(chat_id="oc_one", chat_type="p2p", content={"text": "/new"}))
            failure.assert_awaited_once()
            assert await harness.store.get_thread_id("feishu", "oc_one") == "old"
            assert pending.latest_request_id("ou_asker", "oc_one") == request_id
            reply = harness.client.replied_messages[-1]["content_raw"]
            assert "已开启" not in reply and "/new" in reply

    @pytest.mark.asyncio
    @pytest.mark.parametrize("high_risk_signal", ["竞品已锁单", "关键决策人离职", "预算取消"])
    async def test_dashboard_keeps_risk_evidence_in_body_and_new_discussion_button(
        self,
        tmp_path: Path,
        monkeypatch,
        high_risk_signal: str,
    ):
        """通过飞书发送流程检查第四章的已知风险不改变看板颜色、标题和快捷操作。"""
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            report_md = (
                "# 集团客户 · 海尔视角经营看板\n\n**确权主体** 集团客户本级\n\n**投入建议** 待核实\n\n"
                "> **核心提示** 本次核实范围限于集团本级。\n\n"
                "### 1. 战略客户基本面画像\n客户主体稳健。\n\n"
                f"### 4. 综合风险评估与决策建议\n{high_risk_signal}，需按项目复核影响范围。\n\n"
                "> **口径说明：** 以上商机数据均来自政企CRM-MCP（数据快照 2026-12-14）；外部风险来自中国招标投标公共服务平台（可信度：高）。"
            )
            await harness.channel.send(
                OutboundMessage(
                    channel_name="feishu",
                    chat_id="oc_group_risk",
                    thread_id="df_thread_risk_1",
                    text=report_md,
                    is_final=True,
                    thread_ts="om_risk_src_1",
                    metadata={"chat_type": "group", "message_id": "om_risk_src_1"},
                )
            )

            assert harness.client.replied_messages
            assert not harness.client.replied_messages[-1]["reply_in_thread"]
            card_json = harness.client.replied_messages[-1]["content"]
            assert isinstance(card_json, dict)
            header = card_json.get("header") or {}
            assert header["template"] == "blue"
            assert header["title"]["content"] == "集团客户 · 海尔视角经营看板"
            assert [tag["text"]["content"] for tag in header["text_tag_list"]] == ["待核实"]

            raw_card_str = harness.client.replied_messages[-1]["content_raw"]
            assert "🚨" not in raw_card_str and "预警" not in raw_card_str
            assert raw_card_str.index("核心提示") < raw_card_str.index("4. 综合风险") < raw_card_str.index(high_risk_signal)
            assert "口径说明：" in raw_card_str
            assert "open_haier_auth" not in raw_card_str
            assert "logout_haier_token" not in raw_card_str
            assert "new_opportunity_session" in raw_card_str
            assert "开启新的探讨" in raw_card_str

    @pytest.mark.asyncio
    async def test_normal_report_uses_non_red_header_and_oversized_report_preserves_koujing_blocks(
        self,
        tmp_path: Path,
        monkeypatch,
    ):
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            normal_md = (
                "### 1. 战略客户基本面画像\n客户经营状况良好，年度预算充足。\n\n"
                "> **口径说明：** 以上商机数据均来自政企CRM-MCP（数据快照 2026-12-14）。"
            )
            await harness.channel.send(
                OutboundMessage(
                    channel_name="feishu",
                    chat_id="oc_group_norm",
                    thread_id="df_thread_norm_1",
                    text=normal_md,
                    is_final=True,
                    thread_ts="om_norm_src_1",
                    metadata={"chat_type": "group", "message_id": "om_norm_src_1"},
                )
            )
            norm_card = harness.client.replied_messages[-1]["content"]
            norm_template = (norm_card.get("header") or {}).get("template")
            assert norm_template != "red"

            harness.client.replied_messages.clear()
            section_padding = "战略产业协同研判详情与历史商机台账交叉分析记录。" * 180
            long_report = (
                f"### 1. 战略客户基本面画像\n{section_padding}\n\n"
                "> **口径说明：** 模块一内部数据来自政企CRM-MCP（数据快照 2026-12-14）。\n\n"
                f"### 2. 与海尔的关系\n#### 2.1 历史合作情况\n{section_padding}\n\n"
                "> **口径说明：** 模块二历史合作来自政企CRM-MCP（2026-12-14，本级档案和商机明细）。\n\n"
                f"### 3. 项目机会\n{section_padding}\n\n"
                "> **口径说明：** 模块三外部标讯来自中国招标投标公共服务平台（可信度：高）。\n\n"
                "### 4. 综合风险评估与决策建议\n商机定级：战略深耕。\n\n"
                "> **口径说明：** 模块四含推断成分，基于政企CRM-MCP与公开规划综合研判。"
            )
            await harness.channel.send(
                OutboundMessage(
                    channel_name="feishu",
                    chat_id="oc_group_norm",
                    thread_id="df_thread_long_1",
                    text=long_report,
                    is_final=True,
                    thread_ts="om_long_src_1",
                    metadata={"chat_type": "group", "message_id": "om_long_src_1"},
                )
            )
            assert len(harness.client.replied_messages) >= 2
            combined_cards_raw = "\n".join(r["content_raw"] for r in harness.client.replied_messages)
            for r in harness.client.replied_messages:
                assert len(r["content_raw"].encode("utf-8")) <= 30 * 1024
            for marker in ("模块一内部数据", "模块二历史合作", "模块三外部标讯", "模块四含推断成分"):
                assert marker in combined_cards_raw
            assert "开启新的探讨" in harness.client.replied_messages[-1]["content_raw"]


class TestSimplifiedChineseComplianceAndGatewayIntegration:
    """验证全项目文档、源码注释与飞书交互文案 100% 采用简体中文（零繁体中文），且网关与技能干净加载。"""

    @pytest.mark.asyncio
    async def test_all_project_docs_code_and_feishu_ui_use_simplified_chinese_with_zero_traditional(
        self,
        tmp_path: Path,
        monkeypatch,
    ):
        required_files: list[Path] = [
            REPO_ROOT / "README.md",
            REPO_ROOT / "docs" / "architecture.md",
            REPO_ROOT / "docs" / "feishu-bot-setup-guide.md",
            REPO_ROOT / ".env.example",
            REPO_ROOT / ".gitignore",
            REPO_ROOT / "start.sh",
            DEERFLOW_ROOT / "backend" / "app" / "channels" / "feishu_haier.py",
        ]
        required_files.extend(sorted((DEERFLOW_ROOT / "backend" / "app" / "haier_crm").glob("*.py")))
        required_files.extend(sorted((DEERFLOW_ROOT / "backend" / "tests" / "haier_crm").glob("*.py")))

        for fpath in required_files:
            assert fpath.is_file(), f"缺少必需项目文件: {fpath}"
            text = fpath.read_text(encoding="utf-8")
            if fpath.name != "__init__.py" or text.strip():
                assert _HANZI_RE.search(text) is not None, f"文件 {fpath} 应当使用简体中文编写文档/注释"
            trad_matches = _STRICT_TRADITIONAL_ONLY_RE.findall(text)
            assert not trad_matches, f"文件 {fpath} 中发现繁体中文字符 {sorted(set(trad_matches))}，必须 100% 使用简体中文！"

        # 校验 README.md 与 docs/architecture.md 已同步更新为群组共享会话记忆与底部「开启新的探讨」按钮设计
        assert "开启新的探讨" in (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        assert "开启新的探讨" in (REPO_ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
        assert "feishu-bot-setup-guide.md" in (REPO_ROOT / "README.md").read_text(encoding="utf-8")

        # 同时抽样渲染飞书认证卡、帮助卡与文件屏蔽提示，校验交互文案均为简体中文且无繁体字
        async with create_feishu_harness(tmp_path, monkeypatch, bot_open_id="ou_haier_bot") as harness:
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_p2p_zh",
                    sender_open_id="ou_zh_check",
                    chat_type="p2p",
                    content={"text": "/auth"},
                )
            )
            await harness.deliver_message(
                make_feishu_message_event(
                    chat_id="oc_p2p_zh",
                    sender_open_id="ou_zh_check",
                    chat_type="p2p",
                    message_type="file",
                    content={"file_key": "file_v3_zh"},
                )
            )
            ui_payload_str = json.dumps(_all_sent_cards(harness.client), ensure_ascii=False)
            assert _HANZI_RE.search(ui_payload_str) is not None
            ui_trad = _STRICT_TRADITIONAL_ONLY_RE.findall(ui_payload_str)
            assert not ui_trad, f"飞书机器人卡片 UI 文案中发现繁体字: {sorted(set(ui_trad))}"

    def test_config_extensions_public_skill_and_gateway_import_cleanly(self, monkeypatch):
        from runpy import run_path
        from urllib.parse import urlsplit

        from app.gateway.health import resolve_checkpointer_config
        from app.haier_crm.compliance_middleware import HaierComplianceMiddleware
        from deerflow.agents.middlewares.configured_extensions import load_configured_extension_middlewares
        from deerflow.config.app_config import AppConfig
        from deerflow.config.extensions_config import ExtensionsConfig
        from deerflow.mcp.interceptors import build_mcp_tool_interceptors
        from deerflow.skills.storage import get_or_new_skill_storage

        config_file = DEERFLOW_ROOT / "config.yaml"
        ext_file = DEERFLOW_ROOT / "extensions_config.json"
        public_skill_dir = DEERFLOW_ROOT / "skills" / "public" / "strategic-opportunity-analysis"

        assert config_file.is_file(), f"缺少配置文件 {config_file}"
        assert ext_file.is_file(), f"缺少扩展配置文件 {ext_file}"
        assert (public_skill_dir / "SKILL.md").is_file()
        assert (public_skill_dir / "references" / "search-keywords.md").is_file()

        raw_yaml = config_file.read_text(encoding="utf-8")
        for env_name in set(re.findall(r"\$([A-Z][A-Z0-9_]*)", raw_yaml)):
            assert "HAIER" not in env_name or "TOKEN" not in env_name, (
                f"严禁在 config.yaml 中声明静态海尔凭证环境变量 ${env_name}!"
            )
            if env_name == "POSTGRES_SCHEMA":
                monkeypatch.setenv(env_name, "example_project_2")
            elif env_name.endswith("_URL") or "BASE" in env_name:
                monkeypatch.setenv(env_name, "https://api.example.invalid/v1")
            else:
                monkeypatch.setenv(env_name, f"dummy-{env_name.lower()}")

        monkeypatch.setenv("DEER_FLOW_CONFIG_PATH", str(config_file))
        monkeypatch.setenv("DEER_FLOW_EXTENSIONS_CONFIG_PATH", str(ext_file))

        # 按容器入口的顺序组装连接参数，再交由真实配置加载器解析。
        monkeypatch.setenv("DATABASE_HOST", "postgres.invalid")
        monkeypatch.setenv("DATABASE_PORT", "6543")
        monkeypatch.setenv("DATABASE_NAME", "existing_database")
        monkeypatch.setenv("DATABASE_USER", "app")
        monkeypatch.setenv("DATABASE_PASSWORD", "test-only")
        monkeypatch.setenv("DEER_FLOW_POSTGRES_EXTERNAL", "0")
        run_path(str(REPO_ROOT / "deploy" / "gateway.py"))["configure_database"]()
        ext_cfg = ExtensionsConfig.from_file(str(ext_file))
        app_cfg = AppConfig.from_file(str(config_file))

        # 通过网关实际使用的解析器校验会话检查点与应用数据共用 PostgreSQL。
        checkpoint = resolve_checkpointer_config(app_cfg)
        assert app_cfg.database.backend == "postgres"
        assert checkpoint is not None and checkpoint.type == "postgres"
        assert checkpoint.connection_string == app_cfg.database.postgres_url
        parsed = urlsplit(checkpoint.connection_string)
        assert (parsed.hostname, parsed.port, parsed.path) == ("postgres.invalid", 6543, "/existing_database")
        assert checkpoint.postgres_schema == app_cfg.database.postgres_schema == "example_project_2"
        assert app_cfg.run_events.backend == "db"
        assert app_cfg.agent_storage.backend == "db"
        assert app_cfg.dedupe_storage.backend == "postgres"
        assert app_cfg.stream_bridge.type == "memory"
        assert not app_cfg.task_continuity.enabled
        assert app_cfg.memory.backend_config["retrieval_adapter"] == ""

        # 校验 config.yaml 外部检索与抓取工具已彻底切换为中国大陆直连工具链（零海外 DuckDuckGo / Jina）
        assert "ddg_search" not in raw_yaml and "jina_ai" not in raw_yaml
        tool_uses = {t.name: t.use for t in app_cfg.tools}
        assert tool_uses.get("web_search") == "app.haier_crm.cn_web_tools:cn_web_search_tool"
        assert tool_uses.get("web_fetch") == "app.haier_crm.cn_web_tools:cn_web_fetch_tool"

        mws = load_configured_extension_middlewares(app_cfg, scope="lead")
        assert any(isinstance(m, HaierComplianceMiddleware) for m in mws), (
            f"extensions_config.json 中必须加载 HaierComplianceMiddleware，实际: {mws}"
        )

        interceptors = build_mcp_tool_interceptors(ext_cfg)
        assert len(interceptors) >= 1

        storage = get_or_new_skill_storage(skills_path=DEERFLOW_ROOT / "skills", app_config=app_cfg)
        skills = storage.load_skills(enabled_only=True)
        haier_skills = [s for s in skills if s.name == "strategic-opportunity-analysis"]
        assert len(haier_skills) == 1
        cat = haier_skills[0].category.value if hasattr(haier_skills[0].category, "value") else str(haier_skills[0].category)
        assert cat == "public"

        import app.gateway.app as gateway_app_mod

        assert hasattr(gateway_app_mod, "app")

    def test_gateway_reads_schema_from_project_config(self, monkeypatch, tmp_path):
        """使用独立的连接字段解析凭证和 Schema，验证端口、主机和缺失字段在联网前被检查。"""
        import os
        from runpy import run_path
        from urllib.parse import unquote, urlsplit

        gateway = run_path(str(REPO_ROOT / "deploy" / "gateway.py"))
        configure = gateway["configure_database"]
        monkeypatch.setattr(os, "environ", os.environ.copy())
        monkeypatch.setenv("DEER_FLOW_CONFIG_PATH", str(DEERFLOW_ROOT / "config.yaml"))
        monkeypatch.setenv("DEER_FLOW_POSTGRES_EXTERNAL", "0")
        monkeypatch.setenv("DEER_FLOW_POSTGRES_DSN", "unused")
        monkeypatch.delenv("DATABASE_URL", raising=False)
        settings = {
            "DATABASE_HOST": "postgres.invalid",
            "DATABASE_PORT": "6543",
            "DATABASE_NAME": "existing_database",
            "DATABASE_USER": "user+name@domain",
            "DATABASE_PASSWORD": "test:@/#%+? ${LITERAL} 字",
            "POSTGRES_SCHEMA": "example_project_2",
        }
        # 使用临时配置文件覆盖真实入口的 dotenv 读取路径，不加载本机的账号或密码。
        env_file = tmp_path / ".env"
        env_file.write_text("".join(f"{key}='{value}'\n" for key, value in settings.items()), encoding="utf-8")
        monkeypatch.setenv("DEER_FLOW_ENV_FILE", str(env_file))
        for key in settings:
            monkeypatch.delenv(key, raising=False)
        gateway["load_gateway_env"]()
        configure()
        assert os.environ["DEER_FLOW_POSTGRES_EXTERNAL"] == "1"
        parsed = urlsplit(os.environ["DEER_FLOW_POSTGRES_DSN"])
        assert (parsed.hostname, parsed.port, parsed.path) == ("postgres.invalid", 6543, "/existing_database")
        assert unquote(parsed.username) == settings["DATABASE_USER"]
        assert unquote(parsed.password) == settings["DATABASE_PASSWORD"]
        monkeypatch.setenv("DATABASE_HOST", "2001:db8::1")
        configure()
        assert urlsplit(os.environ["DEER_FLOW_POSTGRES_DSN"]).hostname == "2001:db8::1"
        monkeypatch.setenv("DATABASE_HOST", settings["DATABASE_HOST"])

        for key, invalid_values in {
            "DATABASE_HOST": ["", "postgresql://host", "host:5432", "other@host", "host/path"],
            "DATABASE_PORT": ["", "invalid", "0", "-1", "65536"],
            "DATABASE_NAME": ["", "database?other", "host/database"],
            "DATABASE_USER": [""],
            "DATABASE_PASSWORD": [""],
            "POSTGRES_SCHEMA": ["", "public", "pg_catalog", "information_schema", "demo,public", "Demo"],
        }.items():
            for value in invalid_values:
                monkeypatch.setenv(key, value)
                with pytest.raises(SystemExit, match=key) as error:
                    configure()
                assert settings["DATABASE_PASSWORD"] not in str(error.value)
            monkeypatch.setenv(key, settings[key])

    def test_podman_deployment_uses_external_postgres(self):
        """验证普通和开发部署都只启动网关，部署模板不预选任何主机的数据库或专用网络。"""
        import yaml
        from dotenv import dotenv_values

        template = dotenv_values(REPO_ROOT / ".env.example", interpolate=False)
        assert "DATABASE_URL" not in template and "DEER_FLOW_POSTGRES_DSN" not in template
        assert template["DATABASE_PORT"] == "5432"
        for key in ("DATABASE_HOST", "DATABASE_NAME", "DATABASE_USER", "DATABASE_PASSWORD", "PODMAN_NETWORK"):
            assert template[key] == ""
        deployment = yaml.safe_load((REPO_ROOT / "compose.yaml").read_text(encoding="utf-8"))
        dev = yaml.safe_load((REPO_ROOT / "compose.dev.yaml").read_text(encoding="utf-8"))
        published = yaml.safe_load((REPO_ROOT / "compose.override.yaml").read_text(encoding="utf-8"))
        # 只检查模板声明和解析后的变量引用，忽略注释，允许各环境在自己的 .env 中选择实际服务。
        config = yaml.safe_load((DEERFLOW_ROOT / "config.yaml").read_text(encoding="utf-8"))
        names = set(template)
        names.update(re.findall(r"\$\{?([A-Za-z_]\w*)", json.dumps([config, deployment, dev])))
        for manifest in (deployment, dev, published):
            assert set(manifest["services"]) == {"gateway"}
            assert not manifest["services"]["gateway"].get("depends_on")
            names.update(manifest["services"]["gateway"].get("environment", {}))
        assert not {name for name in names if "mock" in name.casefold().split("_")}
        assert "networks" not in deployment
        assert deployment["services"]["gateway"]["network_mode"] == "${PODMAN_NETWORK:-bridge}"
        assert set(deployment["volumes"]) == {"runtime"}
        gateway = deployment["services"]["gateway"]
        assert "ports" not in gateway and "ports" not in dev["services"]["gateway"]
        assert published["services"]["gateway"]["ports"] == ["${GATEWAY_HOST:-127.0.0.1}:${GATEWAY_PORT:-8001}:${GATEWAY_PORT:-8001}"]
        assert gateway["environment"]["PODMAN_NETWORK"] == gateway["network_mode"]
        assert [m for m in gateway["volumes"] if "/run/secrets/" in str(m)] == ["./.env:/run/secrets/feishu_env:ro"]
        assert not {"DATABASE_URL", "DATABASE_PASSWORD", "DEER_FLOW_POSTGRES_DSN"}.intersection(gateway["environment"])
        assert "runtime:/app/.deer-flow" in gateway["volumes"]
        assert not any("deer-flow/.deer-flow" in mount for mount in gateway["volumes"])

    def test_gateway_bind_and_probe_share_the_effective_address(self, monkeypatch):
        """在容器网络内通过回环地址自检，host 模式则按实际绑定的网卡选择自检地址。"""
        from runpy import run_path

        endpoint = run_path(str(REPO_ROOT / "deploy" / "gateway.py"))["gateway_endpoint"]
        monkeypatch.setenv("GATEWAY_PORT", "8358")
        monkeypatch.setenv("GATEWAY_HOST", "192.0.2.1")
        for network in ("bridge", "shared-network"):
            monkeypatch.setenv("PODMAN_NETWORK", network)
            assert endpoint() == ("0.0.0.0", 8358, "http://127.0.0.1:8358")
        monkeypatch.setenv("PODMAN_NETWORK", "host")
        assert endpoint() == ("192.0.2.1", 8358, "http://192.0.2.1:8358")
        monkeypatch.delenv("GATEWAY_HOST")
        assert endpoint() == ("127.0.0.1", 8358, "http://127.0.0.1:8358")
        monkeypatch.setenv("GATEWAY_HOST", "::")
        assert endpoint() == ("::", 8358, "http://[::1]:8358")
        monkeypatch.setenv("GATEWAY_HOST", "not-an-ip")
        with pytest.raises(SystemExit, match="GATEWAY_HOST"):
            endpoint()
        for invalid_port in ("", "0", "65536", "not-a-port"):
            monkeypatch.setenv("GATEWAY_PORT", invalid_port)
            with pytest.raises(SystemExit, match="GATEWAY_PORT"):
                endpoint()

    def test_start_script_selects_socket_network_and_cached_images(self, tmp_path):
        """用真实 Bash 和隔离的命令替身检查启停参数。只绑定本地套接字文件，不启动容器或服务。"""
        import os
        import shutil
        import socket
        import subprocess
        import tempfile

        if os.name != "posix" or not shutil.which("bash"):
            pytest.skip("部署脚本依赖 POSIX Bash")
        for name in ("start.sh", "Containerfile", "compose.yaml", "compose.dev.yaml", "compose.override.yaml"):
            shutil.copyfile(REPO_ROOT / name, tmp_path / name)
        (tmp_path / ".env").write_text("# empty\n", encoding="utf-8")
        commands = tmp_path / ".local" / "bin"
        commands.mkdir(parents=True)
        # 所有启动命令均由脚本记录，防止测试接触宿主机上的 Podman、用户配置和真实网络。
        scripts = {
            "uname": 'echo "$TEST_OS"',
            "id": "echo 1002",
            "mount": 'echo "disk on /Volumes/SBHui (apfs)"',
            "route": "exit 1",
            "ifconfig": "exit 0",
            "ip": "exit 0",
            "podman": """
echo "${DOCKER_HOST:-unset}|$*" >> calls
case "$*" in
  "machine inspect"*) echo running ;;
  "image exists "*)
    if [[ "$2" == exists && "$3" == "${MISSING_IMAGE:-}" ]]; then exit 1; fi ;;
  "compose "*" config") echo "    network_mode: ${PODMAN_NETWORK:-bridge}" ;;
esac
""",
        }
        for name, body in scripts.items():
            stub = commands / name
            stub.write_text(f"#!/bin/bash\n{body}\n", encoding="utf-8")
            stub.chmod(0o700)

        with tempfile.TemporaryDirectory(dir="/tmp") as runtime, socket.socket(socket.AF_UNIX) as sock:
            socket_file = Path(runtime) / "podman" / "podman.sock"
            socket_file.parent.mkdir()
            sock.bind(str(socket_file))

            def run(*args, expected=0, **env):
                """每次从干净环境启动脚本，核对退出码并返回本次记录的命令行。"""
                log = tmp_path / "calls"
                log.write_text("", encoding="utf-8")
                result = subprocess.run(
                    ["bash", "start.sh", *args],
                    cwd=tmp_path,
                    env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin", "TEST_OS": "Linux", "XDG_RUNTIME_DIR": runtime, **env},
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                assert result.returncode == expected, result.stderr
                return log.read_text(encoding="utf-8")

            calls = run("--offline", PODMAN_NETWORK="host")
            assert f"unix://{socket_file}|compose " in calls
            assert "compose.override.yaml" not in calls
            assert "build --pull=never --layers --network=none " in calls
            assert "up -d --no-deps --no-build --pull never --wait --wait-timeout 180 gateway" in calls
            calls = run("--dev", DOCKER_HOST="unix:///custom.sock", FEISHU_INSTANCE="second")
            assert "unix:///custom.sock|compose -p feishurobot-second" in calls
            assert "-f compose.dev.yaml -f compose.override.yaml" in calls
            assert "localhost/feishurobot-second-gateway:local" in calls
            calls = run("--check", TEST_OS="Darwin")
            assert "unset|machine inspect" in calls and "unset|compose " in calls
            assert "build " not in calls and " up " not in calls
            missing = "docker.io/library/python:3.12-slim"
            calls = run("--offline", MISSING_IMAGE=missing, expected=1)
            assert "build " not in calls and " up " not in calls
            assert "build --pull=missing " in run(MISSING_IMAGE=missing)
            calls = run("--no-build")
            assert "|build " not in calls and "--pull never" in calls
            assert " up " not in run("--no-build", MISSING_IMAGE="localhost/feishurobot-gateway:local", expected=1)

    def test_feishu_bot_setup_guide_batch_import_json_and_scope_consistency(self):
        """验证飞书机器人配置说明书中的一键批量导入权限 JSON 语法合法且与源码审计最小权限集、README 100% 一致。"""
        guide_path = REPO_ROOT / "docs" / "feishu-bot-setup-guide.md"
        readme_path = REPO_ROOT / "README.md"
        assert guide_path.is_file(), f"缺少飞书机器人创建与权限申请说明书: {guide_path}"

        guide_text = guide_path.read_text(encoding="utf-8")
        readme_text = readme_path.read_text(encoding="utf-8")

        expected_tenant_scopes = [
            "im:message",
            "im:message:send_as_bot",
            "im:message:update",
            "im:message.p2p_msg:readonly",
            "im:message.group_at_msg:readonly",
            "im:message.reactions:write_only",
        ]

        json_blocks = re.findall(r"```json\s*\n(.*?)\n```", guide_text, flags=re.DOTALL)
        assert json_blocks, "feishu-bot-setup-guide.md 必须包含飞书后台一键批量导入权限的 ```json 代码块"

        parsed_scopes_payload = None
        for block in json_blocks:
            obj = json.loads(block)
            if isinstance(obj, dict) and "scopes" in obj:
                parsed_scopes_payload = obj
                break

        assert parsed_scopes_payload is not None, "未找到包含 scopes 顶层键的批量导入 JSON"
        scopes_obj = parsed_scopes_payload["scopes"]
        assert scopes_obj.get("user") == [], "本系统严禁申请任何 User Scopes 用户身份权限"
        assert scopes_obj.get("tenant") == expected_tenant_scopes
        # 严格校验未混入高敏感全量群聊监听权限与文件资源下载权限
        assert "im:message.group_msg" not in scopes_obj["tenant"]
        assert "im:resource" not in scopes_obj["tenant"]

        for required_marker in (
            "flowchart TD",
            "./start.sh",
            "im.message.receive_v1",
            "card.action.trigger",
            "https://open.feishu.cn/app",
        ):
            assert required_marker in guide_text, f"说明书缺少关键配置要素: {required_marker}"

        for scope_code in expected_tenant_scopes:
            assert scope_code in readme_text, f"README.md 权限清单需与说明书一致包含: {scope_code}"


class TestHaierAIModelGatewayEnvAwareLLM:
    """验证海尔 AI 大模型网关（modelapi.haier.net · DeepSeek-V4-Flash）参数优先级、占位符过滤与多轮工具调用消息规范化。"""

    def test_ai_env_priority_fallback_chain_and_placeholder_filtering(self, monkeypatch):
        from app.haier_crm import (
            DEFAULT_HAIER_AI_MODEL,
            OFFLINE_API_KEY_PLACEHOLDER,
            EnvAwareChatOpenAI,
        )

        def _unwrap_key(llm: EnvAwareChatOpenAI) -> str:
            val = llm.openai_api_key
            return val.get_secret_value() if hasattr(val, "get_secret_value") else str(val)

        # 1. 零环境变量离线默认回退：模型默认 DeepSeek-V4-Flash，密钥回退离线无害占位符
        assert DEFAULT_HAIER_AI_MODEL == "DeepSeek-V4-Flash"
        offline_llm = EnvAwareChatOpenAI()
        assert offline_llm.model_name == "DeepSeek-V4-Flash"
        assert _unwrap_key(offline_llm) == OFFLINE_API_KEY_PLACEHOLDER

        # 2. 尖括号模板占位符（<YOUR_AI_API_KEY> 等）必须被自动忽略
        monkeypatch.setenv("AI_BASE_URL", "<YOUR_AI_BASE_URL>")
        monkeypatch.setenv("AI_API_KEY", "<YOUR_AI_API_KEY>")
        monkeypatch.setenv("AI_BUSINESS_MODEL", "<YOUR_AI_MODEL>")
        tpl_llm = EnvAwareChatOpenAI(model="DeepSeek-V4-Flash")
        assert tpl_llm.model_name == "DeepSeek-V4-Flash"
        assert _unwrap_key(tpl_llm) == OFFLINE_API_KEY_PLACEHOLDER
        assert tpl_llm.openai_api_base is None

        # 3. 仅设置 OPENAI_* 时向后兼容生效
        oai_key = f"sk-oai-unit-{uuid.uuid4().hex}"
        monkeypatch.setenv("OPENAI_BASE_URL", "https://openai-fallback.internal/v1")
        monkeypatch.setenv("OPENAI_API_KEY", oai_key)
        monkeypatch.setenv("OPENAI_MODEL", "gpt-4o-mini")
        oai_llm = EnvAwareChatOpenAI(model="DeepSeek-V4-Flash")
        assert oai_llm.model_name == "gpt-4o-mini"
        assert oai_llm.openai_api_base == "https://openai-fallback.internal/v1"
        assert _unwrap_key(oai_llm) == oai_key

        # 4. 同时设置 LLM_* 与 OPENAI_* 时，LLM_* 优先级高于 OPENAI_*
        llm_key = f"sk-llm-unit-{uuid.uuid4().hex}"
        monkeypatch.setenv("LLM_BASE_URL", "https://llm-fallback.internal/v1")
        monkeypatch.setenv("LLM_API_KEY", llm_key)
        monkeypatch.setenv("LLM_MODEL", "deepseek-chat")
        mid_llm = EnvAwareChatOpenAI(model="DeepSeek-V4-Flash")
        assert mid_llm.model_name == "deepseek-chat"
        assert mid_llm.openai_api_base == "https://llm-fallback.internal/v1"
        assert _unwrap_key(mid_llm) == llm_key

        # 5. 同时设置 AI_*、LLM_* 与 OPENAI_* 时，海尔 AI_* 变量拥有最高优先级
        haier_ai_key = f"sk-haier-ai-priority-{uuid.uuid4().hex}"
        monkeypatch.setenv("AI_BASE_URL", "https://modelapi.haier.net/model/v1")
        monkeypatch.setenv("AI_API_KEY", haier_ai_key)
        monkeypatch.setenv("AI_BUSINESS_MODEL", "DeepSeek-V4-Flash")
        top_llm = EnvAwareChatOpenAI(model="legacy-config-model")
        assert top_llm.model_name == "DeepSeek-V4-Flash"
        assert top_llm.openai_api_base == "https://modelapi.haier.net/model/v1"
        assert _unwrap_key(top_llm) == haier_ai_key

    def test_deepseek_multi_turn_tool_call_null_content_normalization_and_config_yaml_default(self):
        from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

        from app.haier_crm import EnvAwareChatOpenAI
        from deerflow.config.app_config import AppConfig

        config_file = DEERFLOW_ROOT / "config.yaml"
        app_cfg = AppConfig.from_file(str(config_file))
        assert app_cfg.models, "config.yaml 必须声明至少一个默认模型"
        assert app_cfg.models[0].model == "DeepSeek-V4-Flash"

        raw_yaml = config_file.read_text(encoding="utf-8")
        assert "thinking_enabled: false" in raw_yaml

        llm = EnvAwareChatOpenAI()
        messages = [
            HumanMessage(content="分析商机 SJ20260001"),
            AIMessage(
                content="",
                tool_calls=[
                    {
                        "id": "call_opp_001",
                        "name": "opportunity_mcp_query",
                        "args": {"opportunity_id": "SJ20260001"},
                        "type": "tool_call",
                    }
                ],
                additional_kwargs={"reasoning_content": "先调用海尔政企 CRM MCP 查询商机台账。"},
            ),
            ToolMessage(
                content='{"ok": true, "opportunity_id": "SJ20260001"}',
                tool_call_id="call_opp_001",
            ),
        ]
        payload = llm._get_request_payload(messages)
        assistant_msgs = [m for m in payload["messages"] if m.get("role") == "assistant"]
        assert len(assistant_msgs) == 1
        # LangChain 默认会将无文本 tool_calls 助手消息序列化为 content=None；EnvAwareChatOpenAI 必须规范化为 ""
        assert assistant_msgs[0]["content"] == ""
        assert assistant_msgs[0].get("reasoning_content") == "先调用海尔政企 CRM MCP 查询商机台账。"


class TestDeploymentHostIPResolutionAndDynamicRedirectPinning:
    """回归验证部署服务器 IP 自动检测、旧版 .env 回环地址 127.0.0.1 自愈升级与浏览器请求 Host 动态固定 redirect_uri。"""

    def test_detect_deployment_host_ip_filters_loopback_utun_fake_ip_and_virtual_bridges(self):
        from app.haier_crm.provider import (
            _parse_ifconfig_output,
            _parse_linux_ip_addr_output,
            _select_best_deployment_ip,
            detect_deployment_host_ip,
            is_usable_deployment_ipv4,
        )

        # 1. 严格剔除回环、全零、链路本地、198.18.0.0/15 透明代理 Fake-IP 网段及 .0/.255 网桥占位地址
        for bad_ip in (
            "",
            "127.0.0.1",
            "127.0.1.1",
            "0.0.0.0",
            "169.254.12.34",
            "198.18.0.1",
            "198.18.0.208",
            "198.19.255.10",
            "172.17.0.0",
            "192.168.1.255",
        ):
            assert is_usable_deployment_ipv4(bad_ip) is False, f"应当拒绝不可达或虚拟地址: {bad_ip}"

        for good_ip in ("192.168.110.190", "10.138.20.55", "172.20.15.8"):
            assert is_usable_deployment_ipv4(good_ip) is True, f"应当接受合法部署服务器地址: {good_ip}"

        # 2. macOS / BSD 多网卡（含 lo0、utun 代理虚拟网卡、docker 网桥、未激活 en0 与激活 en1）筛选校验
        sample_ifconfig = """
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xffff0000
bridge100: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.64.1 netmask 0xffffff00 broadcast 192.168.64.255
\tstatus: active
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.1.99 netmask 0xffffff00 broadcast 192.168.1.255
\tstatus: inactive
en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.110.190 netmask 0xffffff00 broadcast 192.168.110.255
\tstatus: active
"""
        parsed_mac = _parse_ifconfig_output(sample_ifconfig)
        assert _select_best_deployment_ip(parsed_mac, default_route_iface="en1") == "192.168.110.190"

        # 3. Linux 服务器 ip -4 -o addr 输出（含 lo、tun0、docker0 与 ens192 物理内网口）筛选校验
        sample_linux_ip = """
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
3: tun0    inet 198.18.0.2/16 scope global tun0\\       valid_lft forever preferred_lft forever
4: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\\       valid_lft forever preferred_lft forever
2: ens192    inet 10.138.20.55/24 brd 10.138.20.255 scope global ens192\\       valid_lft forever preferred_lft forever
"""
        parsed_linux = _parse_linux_ip_addr_output(sample_linux_ip)
        assert _select_best_deployment_ip(parsed_linux, default_route_iface="ens192") == "10.138.20.55"

        # 4. 当前宿主机实测自动识别结果绝不为 127.0.0.1 或 198.18.x.x
        live_host_ip = detect_deployment_host_ip()
        assert live_host_ip != "127.0.0.1"
        assert not live_host_ip.startswith("198.18.")
        assert not live_host_ip.startswith("198.19.")
        assert is_usable_deployment_ipv4(live_host_ip) is True

    def test_legacy_dotenv_loopback_auto_upgrades_to_deployment_ip_and_honors_overrides(self, monkeypatch):
        """验证服务器残留旧版 HAIER_AUTH_PUBLIC_BASE_URL=http://127.0.0.1:8001 时自动升级为部署服务 IP，杜绝跳转 127.0.0.1。"""
        from urllib.parse import urlparse

        from app.haier_crm import HaierTokenProvider, detect_deployment_host_ip, resolve_public_base_url

        live_ip = detect_deployment_host_ip()
        monkeypatch.setenv("HAIER_IAM_HOST", "https://iama.haier.net")
        monkeypatch.setenv("HAIER_IAM_CLIENT_ID", "iam_deploy_cid_01")
        monkeypatch.setenv("HAIER_IAM_CLIENT_SECRET", f"iam_deploy_sec_{uuid.uuid4().hex}")

        # 1. 模拟部署服务器旧版 .env 仍残留 http://127.0.0.1:8001 / localhost / 0.0.0.0 / auto
        for legacy_val, expected_port in (
            ("http://127.0.0.1:8001", 8001),
            ("http://localhost:8001", 8001),
            ("http://0.0.0.0:9001", 9001),
            ("auto", 8001),
        ):
            monkeypatch.setenv("HAIER_AUTH_PUBLIC_BASE_URL", legacy_val)
            resolved_base = resolve_public_base_url()
            assert resolved_base == f"http://{live_ip}:{expected_port}"
            provider = HaierTokenProvider()
            btn_url = provider.get_sso_authorize_url("ou_deploy_am", "req_dep_01")
            assert btn_url is not None
            parsed_btn = urlparse(btn_url)
            assert parsed_btn.hostname == live_ip, f"旧配置 {legacy_val} 绝不能生成 127.0.0.1 跳转链接: {btn_url}"
            assert parsed_btn.port == expected_port
            assert parsed_btn.path == "/api/haier-auth/login"

        # 2. 显式配置 HAIER_SERVER_IP + GATEWAY_PORT 时按指定部署 IP 生成认证链接
        monkeypatch.delenv("HAIER_AUTH_PUBLIC_BASE_URL", raising=False)
        monkeypatch.setenv("HAIER_SERVER_IP", "10.138.20.55")
        monkeypatch.setenv("GATEWAY_PORT", "8088")
        provider_ip = HaierTokenProvider()
        ip_btn_url = provider_ip.get_sso_authorize_url("ou_deploy_am", "req_dep_02")
        assert ip_btn_url is not None
        assert ip_btn_url.startswith("http://10.138.20.55:8088/api/haier-auth/login?ticket=")

        # 3. 显式配置非回环企业域名 HAIER_AUTH_PUBLIC_BASE_URL 时原样保留
        monkeypatch.delenv("HAIER_SERVER_IP", raising=False)
        monkeypatch.setenv("HAIER_AUTH_PUBLIC_BASE_URL", "https://crm-bot.haier.net")
        domain_btn_url = HaierTokenProvider().get_sso_authorize_url("ou_deploy_am", "req_dep_03")
        assert domain_btn_url is not None
        assert domain_btn_url.startswith("https://crm-bot.haier.net/api/haier-auth/login?ticket=")

        # 4. 显式开启 HAIER_ALLOW_LOOPBACK_PUBLIC_URL=1 开关时允许本机回环调试
        monkeypatch.setenv("HAIER_ALLOW_LOOPBACK_PUBLIC_URL", "1")
        monkeypatch.setenv("HAIER_AUTH_PUBLIC_BASE_URL", "http://127.0.0.1:8001")
        loopback_btn_url = HaierTokenProvider().get_sso_authorize_url("ou_deploy_am", "req_dep_04")
        assert loopback_btn_url is not None
        assert loopback_btn_url.startswith("http://127.0.0.1:8001/api/haier-auth/login?ticket=")

    @pytest.mark.asyncio
    async def test_request_host_and_x_forwarded_headers_pin_exact_redirect_uri_across_login_and_code_exchange(
        self,
        monkeypatch,
    ):
        """验证浏览器访问 /api/haier-auth/login 时按 Host 或 X-Forwarded-Host 动态生成并锁定 redirect_uri，回调换票完全一致。"""
        import contextlib
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from urllib.parse import parse_qs, urlparse

        from app.haier_crm import get_token_vault, issue_haier_auth_ticket

        synthetic_cid = "iam_pin_cid_2026"
        synthetic_secret = f"iam_pin_secret_{uuid.uuid4().hex}"
        jwt_host_a = make_test_jwt(sub="H_HOST_IP_A", exp_offset_seconds=3600)
        jwt_host_b = make_test_jwt(sub="H_FWD_DOMAIN_B", exp_offset_seconds=3600)
        exchanged_payloads: list[dict[str, Any]] = []

        class _PinVerifyIAMAHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                exchanged_payloads.append(data)
                tok = jwt_host_a if data.get("code") == "code_direct_ip" else jwt_host_b
                resp_bytes = json.dumps(
                    {"resultCode": "0", "data": {"access_token": tok}},
                    ensure_ascii=False,
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                self.wfile.write(resp_bytes)

        server = ThreadingHTTPServer(("127.0.0.1", 0), _PinVerifyIAMAHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()

        try:
            monkeypatch.setenv("HAIER_IAM_HOST", f"http://127.0.0.1:{port}")
            monkeypatch.setenv("HAIER_IAM_CLIENT_ID", synthetic_cid)
            monkeypatch.setenv("HAIER_IAM_CLIENT_SECRET", synthetic_secret)
            monkeypatch.setenv("HAIER_AUTH_PUBLIC_BASE_URL", "auto")

            import app.gateway.app as gateway_app_mod

            fastapi_app = gateway_app_mod.create_app()
            transport = httpx.ASGITransport(app=fastapi_app)

            # 场景 A：员工浏览器通过部署服务器真实内网 IP Host: 10.138.20.55:8001 访问 /api/haier-auth/login
            ticket_a = issue_haier_auth_ticket("ou_host_ip_user", "req_host_a")
            async with httpx.AsyncClient(transport=transport, base_url="http://10.138.20.55:8001") as client_a:
                r_login_a = await client_a.get(f"/api/haier-auth/login?ticket={ticket_a}", follow_redirects=False)
                assert r_login_a.status_code == 302
                loc_a = urlparse(r_login_a.headers["location"])
                assert loc_a.fragment == "/login"
                qs_a = parse_qs(loc_a.query)
                assert qs_a["redirect_uri"] == ["http://10.138.20.55:8001/api/haier-auth/callback"]

                r_cb_a = await client_a.get(
                    "/api/haier-auth/callback",
                    params={"code": "code_direct_ip", "state": ticket_a},
                    headers={"Accept": "application/json"},
                )
                assert r_cb_a.status_code == 200
                assert get_token_vault().get_secret("ou_host_ip_user").get_secret_value() == jwt_host_a

            # 场景 B：经反向代理（X-Forwarded-Proto: https + X-Forwarded-Host: crm-agent.haier.net）访问
            ticket_b = issue_haier_auth_ticket("ou_fwd_domain_user", "req_host_b")
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8001") as client_b:
                r_login_b = await client_b.get(
                    f"/api/haier-auth/login?ticket={ticket_b}",
                    headers={
                        "X-Forwarded-Proto": "https",
                        "X-Forwarded-Host": "crm-agent.haier.net",
                    },
                    follow_redirects=False,
                )
                assert r_login_b.status_code == 302
                loc_b = urlparse(r_login_b.headers["location"])
                qs_b = parse_qs(loc_b.query)
                assert qs_b["redirect_uri"] == ["https://crm-agent.haier.net/api/haier-auth/callback"]

                # 即使回调请求经内部回环转发未携带 X-Forwarded-Host，票据锁定的 pinned_redirect_uri 仍确保换票参数精确一致
                r_cb_b = await client_b.get(
                    "/api/haier-auth/callback",
                    params={"code": "code_forwarded_https", "state": ticket_b},
                    headers={"Accept": "application/json"},
                )
                assert r_cb_b.status_code == 200
                assert get_token_vault().get_secret("ou_fwd_domain_user").get_secret_value() == jwt_host_b

            assert len(exchanged_payloads) == 2
            assert exchanged_payloads[0]["redirect_uri"] == "http://10.138.20.55:8001/api/haier-auth/callback"
            assert exchanged_payloads[1]["redirect_uri"] == "https://crm-agent.haier.net/api/haier-auth/callback"
        finally:
            with contextlib.suppress(Exception):
                server.shutdown()
                server.server_close()

    @pytest.mark.asyncio
    async def test_explicit_public_base_url_is_authoritative_and_never_polluted_by_request_host_headers(
        self,
        monkeypatch,
    ):
        """回归验证 a60168a：配置了显式非回环公共基地址时，任意 Host（含内网 IP 或伪造代理头）均不得污染 redirect_uri。"""
        import contextlib
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from urllib.parse import parse_qs, urlparse

        from app.haier_crm import get_token_vault, issue_haier_auth_ticket

        exchanged_payloads: list[dict[str, Any]] = []
        jwt_fixed = make_test_jwt(sub="H_AUTHORITATIVE_BASE", exp_offset_seconds=3600)

        class _AuthoritativeIAMAHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                exchanged_payloads.append(json.loads(self.rfile.read(length).decode("utf-8")))
                resp_bytes = json.dumps(
                    {"resultCode": "0", "data": {"access_token": jwt_fixed}},
                    ensure_ascii=False,
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                self.wfile.write(resp_bytes)

        server = ThreadingHTTPServer(("127.0.0.1", 0), _AuthoritativeIAMAHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()

        try:
            monkeypatch.setenv("HAIER_IAM_HOST", f"http://127.0.0.1:{port}")
            monkeypatch.setenv("HAIER_IAM_CLIENT_ID", "iam_auth_fixed_cid")
            monkeypatch.setenv("HAIER_IAM_CLIENT_SECRET", f"iam_auth_fixed_sec_{uuid.uuid4().hex}")
            monkeypatch.setenv("HAIER_AUTH_PUBLIC_BASE_URL", "https://crm-gateway.haier.net")

            import app.gateway.app as gateway_app_mod

            fastapi_app = gateway_app_mod.create_app()
            transport = httpx.ASGITransport(app=fastapi_app)

            ticket = issue_haier_auth_ticket("ou_fixed_base_user", "req_fixed_base")
            async with httpx.AsyncClient(transport=transport, base_url="http://192.168.110.190:8001") as client:
                r_login = await client.get(
                    f"/api/haier-auth/login?ticket={ticket}",
                    headers={
                        "X-Forwarded-Proto": "http",
                        "X-Forwarded-Host": "untrusted-bookmark.example.com:8358",
                    },
                    follow_redirects=False,
                )
                assert r_login.status_code == 302
                loc = urlparse(r_login.headers["location"])
                qs = parse_qs(loc.query)
                assert qs["redirect_uri"] == ["https://crm-gateway.haier.net/api/haier-auth/callback"]

                r_cb = await client.get(
                    "/api/haier-auth/callback",
                    params={"code": "code_authoritative", "state": ticket},
                    headers={
                        "Accept": "application/json",
                        "X-Forwarded-Host": "untrusted-bookmark.example.com:8358",
                    },
                )
                assert r_cb.status_code == 200
                assert get_token_vault().get_secret("ou_fixed_base_user").get_secret_value() == jwt_fixed

            assert len(exchanged_payloads) == 1
            assert exchanged_payloads[0]["redirect_uri"] == "https://crm-gateway.haier.net/api/haier-auth/callback"
        finally:
            with contextlib.suppress(Exception):
                server.shutdown()
                server.server_close()


class TestHaierFeishuCardV2ClarificationWithOptionsAndCustomInput:
    """验证飞书 Card Schema 2.0 主动澄清卡片（同时提供候选选项按钮 + 自定义输入框 + 会话文字回复自动收起旧卡）。"""

    @pytest.mark.asyncio
    async def test_card_v2_renders_options_and_custom_input_across_choice_freetext_and_form_modes(self, tmp_path):
        from unittest.mock import AsyncMock

        from app.channels.feishu import FeishuChannel
        from app.channels.message_bus import (
            HUMAN_INPUT_REQUEST_METADATA_KEY,
            PENDING_CLARIFICATION_METADATA_KEY,
            MessageBus,
            OutboundMessage,
        )
        from app.channels.store import JsonChannelStore

        store = JsonChannelStore(path=tmp_path / "clarify_routes.json")
        channel = FeishuChannel(
            MessageBus(),
            {
                "app_id": "cli_haier_prod_app",
                "app_secret": "sec_prod",
                "card_interaction_enabled": True,
                "channel_store": store,
            },
        )
        assert channel._haier_crm_enabled is True
        channel._reply_card = AsyncMock(return_value="om_clarify_card_01")
        channel._update_card = AsyncMock()
        channel._add_reaction = AsyncMock()

        # 1. choice_with_other 模式（支持超过 4 个候选项，如 6 个候选客户/方向 + 自定义输入表单）
        six_options = [
            {"id": f"option-{i}", "label": label, "value": label}
            for i, label in enumerate(
                [
                    "按客户名称开展完整四大模块商机研判",
                    "按商机ID精准核查在途台账与风险定级",
                    "聚焦核查近期招投标标讯与中标公示",
                    "聚焦核查核心高管与关键决策链变动",
                    "聚焦核查十四五/十五五政策与专项预算",
                    "聚焦核查竞品合作态势与海尔协同切入点",
                ],
                start=1,
            )
        ]
        outbound_choice = OutboundMessage(
            channel_name="feishu",
            chat_id="oc_group_clarify",
            thread_id="thread_clarify_01",
            text="请确认分析方向或输入目标客户",
            is_final=True,
            thread_ts="om_user_src_01",
            metadata={
                PENDING_CLARIFICATION_METADATA_KEY: True,
                "user_id": "ou_asker_01",
                "chat_type": "group",
                "message_id": "om_user_src_01",
                HUMAN_INPUT_REQUEST_METADATA_KEY: {
                    "version": 1,
                    "kind": "human_input_request",
                    "source": "ask_clarification",
                    "request_id": "clarification:req_choice_6",
                    "clarification_type": "missing_info",
                    "context": "当前新会话尚未指定目标客户名称或商机ID。",
                    "question": "请选择研判方向，或直接在下方输入目标客户全称 / 商机ID：",
                    "input_mode": "choice_with_other",
                    "options": six_options,
                },
            },
        )
        await channel._send_card_message(outbound_choice)
        raw_card_str = channel._reply_card.call_args.args[1]
        card_v2 = json.loads(raw_card_str)
        assert card_v2["schema"] == "2.0"
        body_els = card_v2["body"]["elements"]
        opt_btns = [el for el in body_els if el.get("tag") == "button"]
        assert len(opt_btns) == 6
        forms = [el for el in body_els if el.get("tag") == "form"]
        assert len(forms) == 1
        form_tags = [sub.get("tag") for sub in forms[0]["elements"]]
        assert "input" in form_tags and "button" in form_tags

        # 2. free_text 模式（无预置选项时同样渲染带自定义输入框的 Card 2.0 澄清卡）
        outbound_free = OutboundMessage(
            channel_name="feishu",
            chat_id="oc_group_clarify",
            thread_id="thread_clarify_02",
            text="请输入目标客户全称",
            is_final=True,
            thread_ts="om_user_src_02",
            metadata={
                PENDING_CLARIFICATION_METADATA_KEY: True,
                "user_id": "ou_asker_01",
                "chat_type": "p2p",
                "message_id": "om_user_src_02",
                HUMAN_INPUT_REQUEST_METADATA_KEY: {
                    "version": 1,
                    "kind": "human_input_request",
                    "source": "ask_clarification",
                    "request_id": "clarification:req_free",
                    "clarification_type": "missing_info",
                    "question": "请提供您要分析的战略客户全称或商机ID：",
                    "input_mode": "free_text",
                },
            },
        )
        await channel._send_card_message(outbound_free)
        free_card_v2 = json.loads(channel._reply_card.call_args.args[1])
        assert free_card_v2["schema"] == "2.0"
        assert any(el.get("tag") == "form" for el in free_card_v2["body"]["elements"])

    @pytest.mark.asyncio
    async def test_custom_input_submit_option_click_and_chat_reply_end_to_end(self, tmp_path):
        from types import SimpleNamespace
        from unittest.mock import AsyncMock, MagicMock

        from app.channels.feishu import FeishuChannel
        from app.channels.message_bus import (
            HUMAN_INPUT_REQUEST_METADATA_KEY,
            HUMAN_INPUT_RESPONSE_METADATA_KEY,
            PENDING_CLARIFICATION_METADATA_KEY,
            InboundMessage,
            MessageBus,
            OutboundMessage,
        )
        from app.channels.store import JsonChannelStore

        bus = MessageBus()
        store = JsonChannelStore(path=tmp_path / "clarify_e2e_routes.json")
        await store.set_thread_id("feishu", "oc_chat_e2e", "thread_active_01", topic_id=None, user_id="ou_originator")

        channel = FeishuChannel(
            bus,
            {
                "app_id": "cli_haier_prod_e2e",
                "app_secret": "sec_prod_e2e",
                "card_interaction_enabled": True,
                "channel_store": store,
            },
        )
        channel._reply_card = AsyncMock(return_value="om_clarify_card_custom")
        channel._update_card = AsyncMock()
        channel._add_reaction = AsyncMock()
        channel._ensure_running_card_started = MagicMock(return_value=None)

        class _Toast:
            pass

        class _Resp:
            pass

        channel._CallBackToast = _Toast
        channel._P2CardActionTriggerResponse = _Resp

        dispatched_coros: list[Any] = []
        channel._main_loop = MagicMock()
        channel._main_loop.is_running.return_value = True
        channel._submit_threadsafe_coroutine = MagicMock(
            side_effect=lambda coro, *args, **kwargs: (dispatched_coros.append(coro), True)[1]
        )

        # 发送澄清卡（模拟新会话未指定主体时弹出的澄清卡）
        outbound = OutboundMessage(
            channel_name="feishu",
            chat_id="oc_chat_e2e",
            thread_id="thread_active_01",
            text="请问您想分析哪家客户？",
            is_final=True,
            thread_ts="om_src_custom",
            metadata={
                PENDING_CLARIFICATION_METADATA_KEY: True,
                "user_id": "ou_originator",
                "chat_type": "group",
                "message_id": "om_src_custom",
                HUMAN_INPUT_REQUEST_METADATA_KEY: {
                    "version": 1,
                    "kind": "human_input_request",
                    "source": "ask_clarification",
                    "request_id": "clarification:req_custom_1",
                    "clarification_type": "missing_info",
                    "question": "请问您想分析哪家政企战略客户？",
                    "input_mode": "choice_with_other",
                    "options": [
                        {"id": "option-1", "label": "青岛大学附属医院", "value": "青岛大学附属医院"},
                        {"id": "option-2", "label": "国家电网有限公司", "value": "国家电网有限公司"},
                    ],
                },
            },
        )
        await channel._send_card_message(outbound)
        delivered_card = json.loads(channel._reply_card.call_args.args[1])
        form_el = next(el for el in delivered_card["body"]["elements"] if el.get("tag") == "form")
        submit_btn = next(el for el in form_el["elements"] if el.get("tag") == "button")
        cb_token = submit_btn["value"]["callback_token"]

        def _make_custom_form_event(*, text: str, operator: str = "ou_originator", event_id: str = ""):
            return SimpleNamespace(
                header=SimpleNamespace(event_id=event_id),
                event=SimpleNamespace(
                    operator=SimpleNamespace(open_id=operator),
                    context=SimpleNamespace(open_message_id="om_clarify_card_custom", open_chat_id="oc_chat_e2e"),
                    action=SimpleNamespace(
                        name="submit_clarification_btn",
                        value={"action": "submit_haier_clarification_custom", "callback_token": cb_token},
                        form_value={"clarification_custom_input": text},
                    ),
                ),
            )

        # 1) 非提问发起人点击提交 -> 拒绝且不消耗卡片
        r_other = channel._on_card_action(_make_custom_form_event(text="山东重工集团有限公司", operator="ou_bystander", event_id="ev_1"))
        assert "发起人" in r_other.toast.content
        assert len(dispatched_coros) == 0

        # 2) 空输入提交 -> 友好提示且不消耗卡片
        r_empty = channel._on_card_action(_make_custom_form_event(text="   ", operator="ou_originator", event_id="ev_2"))
        assert "请先输入" in r_empty.toast.content
        assert len(dispatched_coros) == 0

        # 3) 误粘贴明文 JWT 凭证到澄清框 -> PlaintextTokenGuard 拦截且不消耗卡片、不送入大模型
        accidental_jwt = make_test_jwt(sub="u_leak", exp_offset_seconds=3600)
        r_jwt = channel._on_card_action(_make_custom_form_event(text=f"Bearer {accidental_jwt}", operator="ou_originator", event_id="ev_3"))
        assert "明文凭证" in r_jwt.toast.content
        assert len(dispatched_coros) == 0

        from app.haier_crm import get_token_vault

        get_token_vault().put("ou_originator", make_test_jwt())
        # 4) 发起人正常输入自定义客户全称“山东重工集团有限公司”并提交 -> 单次消耗、更新原卡并发布 text 类型 human_input_response
        r_ok = channel._on_card_action(_make_custom_form_event(text="山东重工集团有限公司", operator="ou_originator", event_id="ev_4"))
        assert r_ok.toast.type == "success"
        assert "山东重工集团有限公司" in r_ok.toast.content
        assert len(dispatched_coros) == 1

        published_inbounds: list[InboundMessage] = []

        async def _capture_inbound(msg: InboundMessage) -> bool:
            published_inbounds.append(msg)
            return True

        channel._publish_inbound_or_drop = _capture_inbound
        await dispatched_coros.pop(0)

        assert len(published_inbounds) == 1
        resumed_msg = published_inbounds[0]
        assert resumed_msg.topic_id == "feishu-card:thread_active_01"
        assert await store.get_thread_id("feishu", "oc_chat_e2e", topic_id=resumed_msg.topic_id) == "thread_active_01"
        human_resp = resumed_msg.metadata[HUMAN_INPUT_RESPONSE_METADATA_KEY]
        assert human_resp == {
            "version": 1,
            "kind": "human_input_response",
            "source": "ask_clarification",
            "request_id": "clarification:req_custom_1",
            "response_kind": "text",
            "value": "山东重工集团有限公司",
        }
        # 验证已同步预启动实时核验进度卡，并将原澄清卡片原地更新为无按钮/无输入框的已完成 Card 2.0
        channel._ensure_running_card_started.assert_called_once()
        patched_card = json.loads(channel._update_card.await_args.args[1])
        assert patched_card["schema"] == "2.0"
        assert "山东重工集团有限公司" in patched_card["body"]["elements"][0]["content"]
        assert not any(el.get("tag") in {"button", "form"} for el in patched_card["body"]["elements"])

        # 5) 重复提交同一卡片 -> 已单次销毁，返回失效提示
        r_replay = channel._on_card_action(_make_custom_form_event(text="二次提交", operator="ou_originator", event_id="ev_5"))
        assert "失效" in r_replay.toast.content

        # 6) 验证用户不点卡片、直接在群内 @机器人 文字回复澄清时，自动注销并后台收起旧澄清卡 UI
        channel._reply_card = AsyncMock(return_value="om_clarify_card_chat_reply")
        channel._update_card.reset_mock()
        outbound_2 = OutboundMessage(
            channel_name="feishu",
            chat_id="oc_chat_e2e",
            thread_id="thread_active_01",
            text="请补充客户名称",
            is_final=True,
            thread_ts="om_src_chat_2",
            metadata={
                PENDING_CLARIFICATION_METADATA_KEY: True,
                "user_id": "ou_originator",
                "chat_type": "group",
                "message_id": "om_src_chat_2",
                HUMAN_INPUT_REQUEST_METADATA_KEY: {
                    "version": 1,
                    "kind": "human_input_request",
                    "source": "ask_clarification",
                    "request_id": "clarification:req_chat_reply_2",
                    "question": "请补充目标客户名称：",
                    "input_mode": "free_text",
                },
            },
        )
        await channel._send_card_message(outbound_2)
        assert len(channel._card_registry) == 1

        from app.haier_crm import get_token_vault

        get_token_vault().put("ou_originator", make_test_jwt(sub="ou_originator", exp_offset_seconds=3600))
        chat_reply_inbound = InboundMessage(
            channel_name="feishu",
            chat_id="oc_chat_e2e",
            user_id="ou_originator",
            text="青岛港国际股份有限公司",
            msg_type=InboundMessageType.CHAT,
            thread_ts="om_user_text_reply_2",
            topic_id=None,
            metadata={"chat_type": "group", "user_id": "ou_originator"},
        )
        await channel._prepare_inbound("om_user_text_reply_2", chat_reply_inbound)
        await asyncio.sleep(0)
        assert len(channel._card_registry) == 0
        assert channel._update_card.await_count == 1
        retired_card = json.loads(channel._update_card.await_args.args[1])
        assert "青岛港国际股份有限公司" in retired_card["body"]["elements"][0]["content"]
