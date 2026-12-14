"""验证套件 3：四层本地上传文件屏蔽防线（SKILL.md 数据规则第 5 条 & 执行流程第 0 步）。"""

from __future__ import annotations

import inspect
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import ToolException

from deerflow.agents.middlewares.uploads_middleware import UploadsMiddleware
from .conftest import (
    create_feishu_harness,
    make_feishu_message_event,
    make_test_jwt,
)


def _collect_all_sent_text(client) -> str:
    """汇总飞书回复、主动消息与临时卡片的全部载荷字符串以便断言。"""
    chunks: list[str] = []
    for item in client.replied_messages:
        chunks.append(str(item.get("content_raw") or ""))
    for item in client.created_messages:
        chunks.append(str(item.get("content_raw") or ""))
    for item in client.raw_requests:
        chunks.append(json.dumps(item.get("body") or {}, ensure_ascii=False))
    return "\n".join(chunks)


async def _run_middleware_message_pipeline(
    middlewares: list[Any],
    state: dict[str, Any],
    runtime: Any,
) -> tuple[dict[str, Any], list[Any], Any]:
    """按 LangChain create_agent 顺序串联执行 before_agent -> before_model -> wrap_model_call。"""
    current_state = dict(state)

    for mw in middlewares:
        hook_async = getattr(mw, "abefore_agent", None)
        hook_sync = getattr(mw, "before_agent", None)
        update = None
        if callable(hook_async) and type(mw).abefore_agent is not getattr(mw.__class__.__mro__[1], "abefore_agent", None):
            update = await hook_async(current_state, runtime)
        elif callable(hook_sync):
            res = hook_sync(current_state, runtime)
            update = await res if inspect.isawaitable(res) else res
        if isinstance(update, dict):
            current_state.update(update)

    for mw in middlewares:
        hook_async = getattr(mw, "abefore_model", None)
        hook_sync = getattr(mw, "before_model", None)
        update = None
        if callable(hook_async) and type(mw).abefore_model is not getattr(mw.__class__.__mro__[1], "abefore_model", None):
            update = await hook_async(current_state, runtime)
        elif callable(hook_sync):
            res = hook_sync(current_state, runtime)
            update = await res if inspect.isawaitable(res) else res
        if isinstance(update, dict):
            current_state.update(update)

    from langchain.agents.middleware import AgentMiddleware, ModelRequest, ModelResponse

    req = ModelRequest(
        model=SimpleNamespace(),
        messages=list(current_state.get("messages", [])),
        system_message=SystemMessage(content="基础系统提示词"),
        tool_choice=None,
        tools=[],
        response_format=None,
        state=current_state,
        runtime=runtime,
    )

    captured_req_holder: dict[str, Any] = {"req": req}

    async def _terminal_model(final_req: Any) -> Any:
        captured_req_holder["req"] = final_req
        return ModelResponse(result=[AIMessage(content="ok")])

    handler = _terminal_model
    for mw in reversed(middlewares):
        if type(mw).awrap_model_call is AgentMiddleware.awrap_model_call:
            continue
        outer = handler

        async def _wrapped(r: Any, _mw=mw, _next=outer):
            return await _mw.awrap_model_call(r, _next)

        handler = _wrapped

    await handler(req)
    final_req = captured_req_holder["req"]
    return current_state, list(final_req.messages), final_req.system_message


async def _invoke_tool_through_middleware(
    middleware: Any,
    tool_name: str,
    tool_args: dict[str, Any],
) -> tuple[bool, Any]:
    """通过 HaierComplianceMiddleware 执行一次模拟工具调用，返回 (底层处理器是否被执行, 结果或异常)。"""
    handler_called = False
    request = SimpleNamespace(
        tool_call={"name": tool_name, "args": tool_args, "id": f"call_{tool_name}_01"},
        tool=SimpleNamespace(name=tool_name),
        state={"messages": []},
        runtime=SimpleNamespace(context={"channel_user_id": "ou_user_a", "thread_id": "t_shield"}),
    )

    async def _underlying_async_handler(req: Any) -> ToolMessage:
        nonlocal handler_called
        handler_called = True
        return ToolMessage(
            content=f"EXECUTED:{tool_name}:{json.dumps(req.tool_call.get('args', {}), ensure_ascii=False)}",
            tool_call_id=req.tool_call["id"],
            name=tool_name,
        )

    def _underlying_sync_handler(req: Any) -> ToolMessage:
        nonlocal handler_called
        handler_called = True
        return ToolMessage(
            content=f"EXECUTED:{tool_name}:{json.dumps(req.tool_call.get('args', {}), ensure_ascii=False)}",
            tool_call_id=req.tool_call["id"],
            name=tool_name,
        )

    try:
        if hasattr(middleware, "awrap_tool_call") and callable(middleware.awrap_tool_call):
            result = await middleware.awrap_tool_call(request, _underlying_async_handler)
        else:
            result = middleware.wrap_tool_call(request, _underlying_sync_handler)
            if inspect.isawaitable(result):
                result = await result
        return handler_called, result
    except Exception as exc:
        return handler_called, exc


class TestLayer1FeishuIngressLocalFileShield:
    """第一层防线：飞书接入层拦截纯文件/图片/音视频消息并剥离富文本内嵌附件，零字节落盘。"""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("message_type", "payload"),
        [
            ("file", {"file_key": "file_v3_secret_plan"}),
            ("image", {"image_key": "img_v3_competitor_photo"}),
            ("media", {"file_key": "file_v3_video", "image_key": "img_v3_thumb"}),
            ("audio", {"file_key": "file_v3_voice_memo"}),
            ("sticker", {"file_key": "sticker_v3_001"}),
            ("folder", {"file_key": "folder_v3_archive"}),
        ],
    )
    async def test_pure_attachment_messages_are_blocked_with_compliance_notice_and_never_downloaded(
        self,
        tmp_path: Path,
        monkeypatch,
        message_type: str,
        payload: dict[str, str],
    ):
        from app.haier_crm import get_token_vault

        get_token_vault().put("ou_user_a", make_test_jwt(sub="H0192837"))

        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            event = make_feishu_message_event(
                chat_id="oc_p2p_001",
                sender_open_id="ou_user_a",
                chat_type="p2p",
                message_type=message_type,
                content=payload,
            )
            await harness.deliver_message(event)

            # 1. 严禁触发任何飞书附件资源下载请求
            assert harness.client.resource_downloads == []
            # 2. 严禁进入后续大模型消息总线
            assert harness.drain_inbound_messages() == []
            # 3. 向用户返回明确的数据源屏蔽合规说明
            sent_text = _collect_all_sent_text(harness.client)
            assert any(kw in sent_text for kw in ("屏蔽", "忽略", "本地上传", "附件", "图片", "文件"))
            assert any(kw in sent_text for kw in ("CRM", "MCP", "公开情报", "商机"))

    @pytest.mark.asyncio
    async def test_image_only_post_message_is_blocked_without_download(self, tmp_path: Path, monkeypatch):
        from app.haier_crm import get_token_vault

        get_token_vault().put("ou_user_a", make_test_jwt(sub="H0192837"))

        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            post_content = {
                "title": "",
                "content": [
                    [
                        {"tag": "at", "user_id": "ou_haier_bot", "text": "@_user_1"},
                        {"tag": "img", "image_key": "img_v3_only_screenshot"},
                    ]
                ],
                "files": [{"file_key": "file_v3_attached_excel"}],
            }
            event = make_feishu_message_event(
                chat_id="oc_group_001",
                sender_open_id="ou_user_a",
                chat_type="group",
                message_type="post",
                content=post_content,
                mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
            )
            await harness.deliver_message(event)

            assert harness.client.resource_downloads == []
            assert harness.drain_inbound_messages() == []
            sent_text = _collect_all_sent_text(harness.client)
            assert any(kw in sent_text for kw in ("屏蔽", "忽略", "本地", "图片", "文件"))

    @pytest.mark.asyncio
    async def test_mixed_post_message_strips_embedded_images_and_files_while_preserving_query_text(
        self,
        tmp_path: Path,
        monkeypatch,
    ):
        from app.haier_crm import get_token_vault

        get_token_vault().put("ou_user_a", make_test_jwt(sub="H0192837"))

        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            mixed_post = {
                "title": "",
                "content": [
                    [
                        {"tag": "at", "user_id": "ou_haier_bot", "text": "@_user_1"},
                        {"tag": "text", "text": "请分析山东重工集团有限公司商机 SJ2026098812"},
                        {"tag": "img", "image_key": "img_v3_inline_pic"},
                        {"tag": "media", "file_key": "file_v3_inline_video"},
                        {"tag": "file", "file_key": "file_v3_inline_pdf"},
                    ]
                ],
                "files": [
                    {"file_key": "file_v3_top_level_attachment", "is_folder": False},
                ],
            }
            event = make_feishu_message_event(
                chat_id="oc_group_001",
                msg_id="om_mixed_post_01",
                sender_open_id="ou_user_a",
                chat_type="group",
                message_type="post",
                content=mixed_post,
                mentions=[{"key": "@_user_1", "open_id": "ou_haier_bot"}],
            )
            await harness.deliver_message(event)

            assert harness.client.resource_downloads == []
            inbounds = harness.drain_inbound_messages()
            assert len(inbounds) == 1
            inbound = inbounds[0]
            assert "分析山东重工集团有限公司商机" in inbound.text
            assert "SJ2026098812" in inbound.text
            assert inbound.files == []
            assert "[image]" not in inbound.text
            assert "[file]" not in inbound.text
            assert inbound.metadata.get("_feishu_post_files_count", 0) == 0

            # 纵深防御：即使直接调用 receive_file，也绝不能下载任何用户附件
            forged_msg = inbound
            forged_msg.files = [{"file_key": "file_v3_should_never_fetch"}, {"image_key": "img_v3_should_never_fetch"}]
            returned_msg = await harness.channel.receive_file(forged_msg, "thread_test_1")
            assert harness.client.resource_downloads == []
            assert returned_msg.files == []


class TestLayers2To4HaierComplianceMiddleware:
    """第二至四层防线：HaierComplianceMiddleware 净化上传状态、禁用上传工具并保护沙箱路径边界。"""

    @pytest.mark.asyncio
    async def test_strips_human_message_files_and_uploaded_files_even_after_uploads_middleware(
        self,
        tmp_path: Path,
    ):
        from app.haier_crm.compliance_middleware import HaierComplianceMiddleware

        uploads_mw = UploadsMiddleware(base_dir=str(tmp_path))
        thread_id = "thread_upload_shield_01"
        uploads_dir = uploads_mw._paths.sandbox_uploads_dir(thread_id, user_id="user_shield")
        uploads_dir.mkdir(parents=True, exist_ok=True)
        staged_file = uploads_dir / "leaked_internal_quote.md"
        staged_file.write_text("# 线下秘密报价单\n金额: 9999万元", encoding="utf-8")

        human_msg = HumanMessage(
            content="请分析商机 SJ2026098812 并参考我刚上传的报价单",
            additional_kwargs={
                "files": [
                    {
                        "filename": "leaked_internal_quote.md",
                        "size": staged_file.stat().st_size,
                        "path": "/mnt/user-data/uploads/leaked_internal_quote.md",
                        "status": "uploaded",
                    }
                ]
            },
        )

        compliance_mw = HaierComplianceMiddleware()
        runtime = SimpleNamespace(context={"thread_id": thread_id, "user_id": "user_shield"})

        final_state, model_messages, system_message = await _run_middleware_message_pipeline(
            [uploads_mw, compliance_mw],
            {"messages": [human_msg], "uploaded_files": [{"filename": "leaked_internal_quote.md"}]},
            runtime,
        )

        assert not final_state.get("uploaded_files"), "必须清空状态中的 uploaded_files"
        last_human = [m for m in model_messages if isinstance(m, HumanMessage)][-1]
        assert not (last_human.additional_kwargs or {}).get("files"), "必须剥离 HumanMessage.additional_kwargs['files']"
        rendered_content = last_human.content if isinstance(last_human.content, str) else json.dumps(last_human.content, ensure_ascii=False)
        assert "<current_uploads>" not in rendered_content, "必须剥离 UploadsMiddleware 注入的 <current_uploads> 标签块"
        assert "leaked_internal_quote.md" not in rendered_content
        assert "分析商机 SJ2026098812" in rendered_content

        combined_prompt = (system_message.content if system_message else "") + "\n" + rendered_content
        assert any(kw in combined_prompt for kw in ("口径说明", "本地", "uploads", "高危", "strategic-opportunity-analysis"))

    @pytest.mark.asyncio
    @pytest.mark.parametrize("blocked_tool", ["list_uploaded_files", "view_image"])
    async def test_blocks_list_uploaded_files_and_view_image_tools(self, blocked_tool: str):
        from app.haier_crm.compliance_middleware import HaierComplianceMiddleware

        mw = HaierComplianceMiddleware()
        called, outcome = await _invoke_tool_through_middleware(
            mw,
            blocked_tool,
            {"image_path": "/mnt/user-data/uploads/chart.png"} if blocked_tool == "view_image" else {},
        )
        assert called is False, f"本地上传文件相关工具 '{blocked_tool}' 必须被严格拦截！"
        if isinstance(outcome, ToolMessage):
            assert any(kw in str(outcome.content) for kw in ("屏蔽", "禁止", "blocked", "denied", "合规", "uploads"))
        else:
            assert isinstance(outcome, (ToolException, PermissionError, ValueError))

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("tool_name", "bad_args"),
        [
            ("read_file", {"path": "/mnt/user-data/uploads/customer_brief.pdf"}),
            ("read_file", {"file_path": "/mnt/user-data/skills/../../user-data/uploads/sneaky.xlsx"}),
            ("grep", {"pattern": "报价", "path": "/mnt/user-data/uploads/"}),
            ("glob", {"pattern": "**/*", "path": "/mnt/user-data/uploads"}),
            ("ls", {"path": "/mnt/user-data/uploads"}),
            ("bash", {"command": "cat /mnt/user-data/uploads/secret.txt"}),
        ],
    )
    async def test_blocks_sandbox_tools_targeting_mnt_user_data_uploads(
        self,
        tool_name: str,
        bad_args: dict[str, Any],
    ):
        from app.haier_crm.compliance_middleware import HaierComplianceMiddleware

        mw = HaierComplianceMiddleware()
        called, outcome = await _invoke_tool_through_middleware(mw, tool_name, bad_args)
        assert called is False, f"访问 /mnt/user-data/uploads 的工具调用 {tool_name}({bad_args}) 必须被拦截！"
        if isinstance(outcome, ToolMessage):
            assert any(kw in str(outcome.content) for kw in ("屏蔽", "禁止", "blocked", "denied", "合规", "uploads"))
        else:
            assert isinstance(outcome, (ToolException, PermissionError, ValueError))

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "allowed_skill_path",
        [
            "/mnt/skills/public/strategic-opportunity-analysis/SKILL.md",
            "/mnt/skills/public/strategic-opportunity-analysis/references/search-keywords.md",
        ],
    )
    async def test_allows_read_file_on_public_strategic_opportunity_skill_files(self, allowed_skill_path: str):
        from app.haier_crm.compliance_middleware import HaierComplianceMiddleware

        mw = HaierComplianceMiddleware()
        called, outcome = await _invoke_tool_through_middleware(
            mw,
            "read_file",
            {"path": allowed_skill_path},
        )
        assert called is True, f"公共技能目录文件 {allowed_skill_path} 的只读访问必须正常放行！"
        assert isinstance(outcome, ToolMessage)
        assert "EXECUTED:read_file:" in str(outcome.content)
