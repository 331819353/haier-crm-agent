"""验证套件 2：真实协议层 Streamable-HTTP MCP 传输、零启动期静态凭证与多用户并发严格隔离。"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import time
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import yaml
from langchain_core.tools import BaseTool, ToolException

from deerflow.mcp.interceptors import compose_tool_interceptors
from deerflow.reflection import resolve_variable

from .conftest import (
    HAIER_CRM_REQUIRED_10_FIELDS,
    FakeLarkResponse,
    MockHaierMCPServer,
    create_feishu_harness,
    make_feishu_message_event,
    make_test_jwt,
)

DEERFLOW_ROOT = Path(__file__).resolve().parents[3]


def _discover_haier_mcp_tools() -> list[BaseTool]:
    """从 config.yaml 与 app.haier_crm.mcp_bridge 解析海尔政企 CRM 动态 MCP 工具实例。"""
    from app.haier_crm import mcp_bridge

    discovered: list[BaseTool] = []
    seen_names: set[str] = set()

    config_path = DEERFLOW_ROOT / "config.yaml"
    if config_path.exists():
        raw_cfg = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        for tool_cfg in raw_cfg.get("tools") or []:
            use_path = tool_cfg.get("use", "") if isinstance(tool_cfg, dict) else ""
            if isinstance(use_path, str) and "haier_crm" in use_path:
                resolved = resolve_variable(use_path)
                candidates = resolved() if callable(resolved) and not isinstance(resolved, BaseTool) else resolved
                if isinstance(candidates, BaseTool):
                    candidates = [candidates]
                if isinstance(candidates, (list, tuple)):
                    for item in candidates:
                        if isinstance(item, BaseTool) and item.name not in seen_names:
                            discovered.append(item)
                            seen_names.add(item.name)

    for attr_name in dir(mcp_bridge):
        if attr_name.startswith("_"):
            continue
        attr_val = getattr(mcp_bridge, attr_name)
        if isinstance(attr_val, BaseTool) and attr_val.name not in seen_names:
            discovered.append(attr_val)
            seen_names.add(attr_val.name)

    if not discovered and hasattr(mcp_bridge, "get_haier_crm_tools"):
        for item in mcp_bridge.get_haier_crm_tools():
            if isinstance(item, BaseTool) and item.name not in seen_names:
                discovered.append(item)
                seen_names.add(item.name)

    assert discovered, "必须在 config.yaml 与 app.haier_crm.mcp_bridge 中暴露海尔政企 CRM BaseTool 工具"
    return discovered


def _select_query_tool(tools: list[BaseTool]) -> BaseTool:
    """选择主商机查询/调用工具（优先匹配业务查询工具而非纯列表探测工具）。"""
    for tool in tools:
        lowered = tool.name.lower()
        if any(k in lowered for k in ("query", "opportunity", "call", "crm")) and "list_tools" not in lowered:
            return tool
    return tools[0]


def _build_query_payload(
    tool: BaseTool,
    *,
    opportunity_id: str = "SJ2026098812",
    customer_name: str = "山东重工集团有限公司",
    credit_code: str = "91370000863000102A",
    remote_tool_name: str = "query_opportunity",
) -> dict[str, Any]:
    """根据 BaseTool 声明的 Pydantic 参数模型自适应生成标准查询入参。"""
    schema = getattr(tool, "args_schema", None)
    fields: dict[str, Any] = getattr(schema, "model_fields", {}) if schema is not None else {}
    if not fields:
        return {"opportunity_id": opportunity_id, "customer_name": customer_name, "credit_code": credit_code}

    payload: dict[str, Any] = {}
    nested_args = {
        "opportunity_id": opportunity_id,
        "customer_name": customer_name,
        "credit_code": credit_code,
    }

    for fname in fields:
        if fname == "action":
            payload[fname] = "call"
        elif fname in ("tool_name", "remote_tool", "method", "mcp_tool"):
            payload[fname] = remote_tool_name
        elif fname in ("arguments", "tool_args", "params", "payload"):
            payload[fname] = nested_args
        elif fname in ("opportunity_id", "opp_id", "id"):
            payload[fname] = opportunity_id
        elif fname in ("customer_name", "username", "customer"):
            payload[fname] = customer_name
        elif fname == "credit_code":
            payload[fname] = credit_code
        elif fname == "query":
            payload[fname] = opportunity_id

    return payload


@contextlib.contextmanager
def _bind_user_context(open_id: str | None, *, thread_id: str = "shared_group_thread_001", use_contextvar: bool = True):
    """为当前测试协程绑定 current_feishu_open_id 上下文变量。"""
    from app.haier_crm import mcp_bridge

    ctx_var = getattr(mcp_bridge, "current_feishu_open_id", None)
    if ctx_var is None:
        from app import haier_crm as hc_root

        ctx_var = getattr(hc_root, "current_feishu_open_id", None)

    token = None
    if use_contextvar and ctx_var is not None:
        token = ctx_var.set(open_id)
    try:
        yield SimpleNamespace(context={"channel_user_id": open_id, "thread_id": thread_id} if open_id else {"thread_id": thread_id})
    finally:
        if token is not None and ctx_var is not None:
            ctx_var.reset(token)


async def _invoke_tool_for_user(
    tool: BaseTool,
    payload: dict[str, Any],
    *,
    open_id: str | None,
    thread_id: str = "shared_group_thread_001",
    use_contextvar: bool = True,
    patch_langgraph_runtime: bool = False,
    monkeypatch: Any = None,
) -> str:
    """在指定飞书用户的运行态上下文中异步调用海尔 CRM MCP 工具。"""
    from app.haier_crm import mcp_bridge

    fake_runtime = SimpleNamespace(
        context={"channel_user_id": open_id, "thread_id": thread_id} if open_id else {"thread_id": thread_id}
    )

    if patch_langgraph_runtime and monkeypatch is not None:
        import langgraph.runtime

        monkeypatch.setattr(langgraph.runtime, "get_runtime", lambda: fake_runtime)
        if hasattr(mcp_bridge, "get_runtime"):
            monkeypatch.setattr(mcp_bridge, "get_runtime", lambda: fake_runtime)

    call_input = dict(payload)
    schema = getattr(tool, "args_schema", None)
    fields = getattr(schema, "model_fields", {}) if schema is not None else {}
    if "runtime" in fields:
        call_input["runtime"] = fake_runtime

    with _bind_user_context(open_id, thread_id=thread_id, use_contextvar=use_contextvar):
        result = await tool.ainvoke(call_input)
    return result if isinstance(result, str) else json.dumps(result, ensure_ascii=False)


@dataclass
class FakeMCPToolCallRequest:
    """模拟 langchain-mcp-adapters 的 MCPToolCallRequest 对象用于拦截器验证。"""

    server_name: str
    name: str = "query_opportunity"
    args: dict[str, Any] | None = None
    headers: dict[str, str] | None = None
    runtime: Any = None

    def override(self, **kwargs: Any) -> FakeMCPToolCallRequest:
        return replace(self, **kwargs)


class TestWireLevelStreamableHTTPMCPAndIsolation:
    """基于本地真实 TCP Streamable-HTTP MCP 服务端验证零静态凭证启动、10 字段返回与多用户隔离。"""

    @pytest.mark.asyncio
    async def test_customer_and_opportunity_filters_reach_the_correct_remote_tool(self, monkeypatch):
        """仅替换 HTTP 传输，验证两个只读工具的参数、空页以及不支持的筛选不会变成无条件查询。"""
        from app.haier_crm import get_token_vault, mcp_bridge

        customer = "query_strategic_customer_details"
        opportunity = "query_opportunity_details"
        schemas = {
            customer: ("CUS_NAME", "CUS_UNIFORM_CREDIT", "CUS_TYPE", "LATEST_SIGNING_DATEStart", "FOLLOW_OPP_CODEMin", "OPP_COUNTMax"),
            opportunity: ("USER_NAME", "STAGE_NAME", "publishDateStart"),
        }
        calls = []

        def respond(request: httpx.Request) -> httpx.Response:
            """在 SDK 下方应答无状态 JSON-RPC 握手，记录真正发送的工具名和原始参数类型。"""
            rpc = json.loads(request.content)
            if rpc["method"] == "notifications/initialized":
                return httpx.Response(202)
            if rpc["method"] == "initialize":
                result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "crm", "version": "1"}}
            elif rpc["method"] == "tools/list":
                result = {"tools": []}
                for name, fields in schemas.items():
                    properties = dict.fromkeys((*fields, "page", "pageSize"), {})
                    schema = {"type": "object", "properties": properties, "additionalProperties": False}
                    result["tools"].append({"name": name, "inputSchema": schema})
            else:
                assert rpc["method"] == "tools/call"
                calls.append(rpc["params"])
                result = {"content": [], "structuredContent": {"totalRows": 0, "items": [], "hasMore": False}}
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": rpc["id"], "result": result})

        async def query(**inputs: Any) -> str:
            """从模型实际调用的入口发送请求，保留当前飞书发言人上下文。"""
            return await _invoke_tool_for_user(mcp_bridge.opportunity_mcp_query_tool, inputs, open_id="ou_filters")

        monkeypatch.setenv("HAIER_CRM_MCP_URL", "https://crm.invalid/mcp")
        get_token_vault().put("ou_filters", make_test_jwt())
        mcp_bridge.set_haier_mcp_shared_pool_transport(httpx.MockTransport(respond))
        try:
            filters = {"CUS_TYPE": "子公司", "LATEST_SIGNING_DATEStart": "2026-10-01", "FOLLOW_OPP_CODEMin": 5, "page": 1, "pageSize": 20}
            output = await query(tool_name=customer, customer_name="甲公司", arguments=filters)
            assert json.loads(output.split("\n", 1)[1]) == {"totalRows": 0, "items": [], "hasMore": False}
            await query(credit_code="91370000729248862X", arguments={"opp_countmax": 0})
            await query(tool_name=opportunity, customer_name="甲公司", arguments={"STAGE_NAME": "赢单"})
            await query(customer_name="乙公司")
            assert [(call["name"], call["arguments"]) for call in calls] == [
                (customer, {**filters, "CUS_NAME": "甲公司"}),
                (customer, {"CUS_UNIFORM_CREDIT": "91370000729248862X", "OPP_COUNTMax": 0}),
                (opportunity, {"USER_NAME": "甲公司", "STAGE_NAME": "赢单"}),
                (opportunity, {"USER_NAME": "乙公司"}),
            ]

            # 字段拼错、跨工具混传或仅提供不支持的商机 ID 时，不得丢弃条件继续拉取全表。
            sent = len(calls)
            for invalid in (
                {"tool_name": customer, "arguments": {"OPP_COUTMin": 1}},
                {"tool_name": customer, "arguments": {"STAGE_NAME": "赢单"}},
                {"tool_name": opportunity, "opportunity_id": "SJ20260088"},
            ):
                error = await query(**invalid)
                assert "参数错误" in error and len(calls) == sent
        finally:
            mcp_bridge.set_haier_mcp_shared_pool_transport(None)

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_works_without_static_startup_token_and_returns_all_10_haier_fields(
        self,
        mock_haier_mcp_server: MockHaierMCPServer,
    ):
        from app.haier_crm import get_token_vault

        # 1. 确认模拟 MCP 服务对未携带认证头的 tools/list 请求严格返回 HTTP 401（无启动静态凭证）
        async with httpx.AsyncClient(trust_env=False) as client:
            unauth_resp = await client.post(
                mock_haier_mcp_server.url,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
        assert unauth_resp.status_code == 401

        # 2. 用户 A 在运行期向内存保险箱写入个人单点登录 Token
        jwt_a = make_test_jwt(sub="H0192837", exp_offset_seconds=3600)
        get_token_vault().put("ou_user_a", jwt_a)
        mock_haier_mcp_server.register_user_token("ou_user_a", jwt_a)

        tools = _discover_haier_mcp_tools()
        query_tool = _select_query_tool(tools)
        payload = _build_query_payload(query_tool, opportunity_id="SJ2026098812")

        raw_output = await _invoke_tool_for_user(
            query_tool,
            payload,
            open_id="ou_user_a",
            thread_id="thread_opp_sj2026098812",
        )

        # 3. 旧版 query_opportunity 的 10 个字段仍须完整透传
        for required_field in HAIER_CRM_REQUIRED_10_FIELDS:
            assert required_field in raw_output, f"缺少海尔政企 CRM 必填字段 '{required_field}': {raw_output}"

        assert "SJ2026098812" in raw_output
        assert "91370000863000102A" in raw_output
        assert jwt_a not in raw_output, "工具返回值严禁向大模型上下文泄露用户 Bearer JWT！"

        # 4. 校验真实协议层收到的 HTTP Authorization 头
        authed_wire_calls = [r for r in mock_haier_mcp_server.recorded_requests if r.status_code == 200]
        assert authed_wire_calls, "应当在协议层捕获到真实 HTTP MCP 请求"
        assert all(r.auth_header == f"Bearer {jwt_a}" for r in authed_wire_calls)

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_langgraph_runtime_channel_user_id_resolution_without_contextvar(
        self,
        mock_haier_mcp_server: MockHaierMCPServer,
        monkeypatch,
    ):
        """验证仅依赖 LangGraph runtime.context['channel_user_id']（无 ContextVar 回退）亦可精准取票。"""
        from app.haier_crm import get_token_vault

        jwt_runtime = make_test_jwt(sub="H_RUNTIME_ONLY", exp_offset_seconds=3600)
        get_token_vault().put("ou_runtime_user", jwt_runtime)
        mock_haier_mcp_server.register_user_token("ou_runtime_user", jwt_runtime)

        query_tool = _select_query_tool(_discover_haier_mcp_tools())
        payload = _build_query_payload(query_tool, opportunity_id="SJ-RUNTIME-777")

        output = await _invoke_tool_for_user(
            query_tool,
            payload,
            open_id="ou_runtime_user",
            thread_id="thread_runtime_check",
            use_contextvar=False,
            patch_langgraph_runtime=True,
            monkeypatch=monkeypatch,
        )
        assert "SJ-RUNTIME-777" in output
        matching = [
            r
            for r in mock_haier_mcp_server.recorded_requests
            if r.jsonrpc_method == "tools/call" and r.tool_arguments and r.tool_arguments.get("opportunity_id") == "SJ-RUNTIME-777"
        ]
        assert matching
        assert all(r.auth_header == f"Bearer {jwt_runtime}" for r in matching)

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_concurrent_same_group_thread_calls_strictly_isolate_per_user_tokens(
        self,
        mock_haier_mcp_server: MockHaierMCPServer,
    ):
        """验证共享同一飞书群话题 thread_id 的用户 A 与用户 B 高并发调用时严格使用各自 Bearer 凭证，零串票。"""
        from app.haier_crm import get_token_vault

        jwt_a = make_test_jwt(sub="H_USER_A", canary="USER_A_WIRE_TOKEN", exp_offset_seconds=3600)
        jwt_b = make_test_jwt(sub="H_USER_B", canary="USER_B_WIRE_TOKEN", exp_offset_seconds=3600)

        vault = get_token_vault()
        vault.put("ou_user_a", jwt_a)
        vault.put("ou_user_b", jwt_b)
        mock_haier_mcp_server.register_user_token("ou_user_a", jwt_a)
        mock_haier_mcp_server.register_user_token("ou_user_b", jwt_b)

        shared_group_thread_id = "group_oc_haier_root_om_shared_001"
        query_tool = _select_query_tool(_discover_haier_mcp_tools())

        async def _worker(open_id: str, opp_id: str) -> tuple[str, str, str]:
            payload = _build_query_payload(query_tool, opportunity_id=opp_id)
            out = await _invoke_tool_for_user(
                query_tool,
                payload,
                open_id=open_id,
                thread_id=shared_group_thread_id,
            )
            return open_id, opp_id, out

        tasks = []
        for idx in range(6):
            tasks.append(asyncio.create_task(_worker("ou_user_a", f"SJ-A-{idx:02d}")))
            tasks.append(asyncio.create_task(_worker("ou_user_b", f"SJ-B-{idx:02d}")))

        results = await asyncio.gather(*tasks)
        assert len(results) == 12

        for open_id, opp_id, out in results:
            assert opp_id in out
            assert f'"_authorized_viewer": "{open_id}"' in out or f'"authorized_viewer": "{open_id}"' in out
            assert jwt_a not in out
            assert jwt_b not in out

        # 在 HTTP 协议层核对每一笔 tools/call 请求携带的 Authorization 头
        tool_calls = [r for r in mock_haier_mcp_server.recorded_requests if r.jsonrpc_method == "tools/call"]
        assert len(tool_calls) == 12

        for call in tool_calls:
            opp_id = (call.tool_arguments or {}).get("opportunity_id", "")
            if opp_id.startswith("SJ-A-"):
                assert call.auth_header == f"Bearer {jwt_a}", f"发生跨用户凭证串用: {opp_id}!"
                assert call.resolved_user == "ou_user_a"
            elif opp_id.startswith("SJ-B-"):
                assert call.auth_header == f"Bearer {jwt_b}", f"发生跨用户凭证串用: {opp_id}!"
                assert call.resolved_user == "ou_user_b"
            else:
                pytest.fail(f"协议层出现未预期的商机号: {opp_id}")

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_unauthenticated_peer_in_same_thread_cannot_borrow_other_users_tokens(
        self,
        mock_haier_mcp_server: MockHaierMCPServer,
    ):
        from app.haier_crm import get_token_vault

        jwt_a = make_test_jwt(sub="H_USER_A", exp_offset_seconds=3600)
        get_token_vault().put("ou_user_a", jwt_a)
        mock_haier_mcp_server.register_user_token("ou_user_a", jwt_a)

        before_count = len(mock_haier_mcp_server.recorded_requests)
        query_tool = _select_query_tool(_discover_haier_mcp_tools())
        payload = _build_query_payload(query_tool, opportunity_id="SJ-UNAUTH-PEER")

        try:
            out = await _invoke_tool_for_user(
                query_tool,
                payload,
                open_id="ou_unauthenticated_leader",
                thread_id="group_oc_haier_root_om_shared_001",
            )
        except ToolException as exc:
            out = str(exc)

        assert jwt_a not in out
        assert any(kw in out for kw in ("认证", "登录", "授权", "/auth", "未绑定", "凭证", "token", "Token"))
        new_requests = mock_haier_mcp_server.recorded_requests[before_count:]
        assert all(r.auth_header != f"Bearer {jwt_a}" for r in new_requests)

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_http_401_auto_revokes_vault_token_and_prompts_reauth(
        self,
        mock_haier_mcp_server: MockHaierMCPServer,
    ):
        from app.haier_crm import get_token_vault

        vault = get_token_vault()
        jwt_401 = make_test_jwt(sub="H_REVOKED_ON_SERVER", exp_offset_seconds=3600)
        vault.put("ou_401_user", jwt_401)
        mock_haier_mcp_server.register_401_token(jwt_401)

        assert vault.get_secret("ou_401_user") is not None

        query_tool = _select_query_tool(_discover_haier_mcp_tools())
        payload = _build_query_payload(query_tool, opportunity_id="SJ-TRIGGER-401")

        try:
            out = await _invoke_tool_for_user(query_tool, payload, open_id="ou_401_user")
        except ToolException as exc:
            out = str(exc)

        # 1. 协议层确认为 HTTP 401
        assert any(r.status_code == 401 and r.auth_header == f"Bearer {jwt_401}" for r in mock_haier_mcp_server.recorded_requests)
        # 2. 自动擦除内存保险箱中失效的 Token
        assert vault.get_secret("ou_401_user") is None
        assert vault.get_status("ou_401_user")["authenticated"] is False
        # 3. 返回清晰的重新认证引导且零秘密泄露
        assert jwt_401 not in out
        assert any(kw in out for kw in ("401", "过期", "失效", "重新认证", "/auth", "授权", "认证"))

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_http_403_preserves_vault_token_and_forbids_data_fabrication(
        self,
        mock_haier_mcp_server: MockHaierMCPServer,
    ):
        from app.haier_crm import get_token_vault

        vault = get_token_vault()
        jwt_403 = make_test_jwt(sub="H_NO_ROW_PERM", exp_offset_seconds=3600)
        vault.put("ou_403_user", jwt_403)
        mock_haier_mcp_server.register_user_token("ou_403_user", jwt_403)

        query_tool = _select_query_tool(_discover_haier_mcp_tools())
        payload = _build_query_payload(query_tool, opportunity_id="SJ-FORBIDDEN-403")

        try:
            out = await _invoke_tool_for_user(query_tool, payload, open_id="ou_403_user")
        except ToolException as exc:
            out = str(exc)

        assert any(r.status_code == 403 and r.auth_header == f"Bearer {jwt_403}" for r in mock_haier_mcp_server.recorded_requests)
        # 行级权限不足（403）不应清空用户本身有效的单点登录态
        assert vault.get_secret("ou_403_user") is not None
        assert jwt_403 not in out
        assert any(kw in out for kw in ("403", "权限", "无权", "Forbidden"))
        assert any(kw in out for kw in ("编造", "核实", "fabricat"))


class TestHaierCRMMCPInterceptor:
    """验证 build_haier_crm_interceptor 与 deerflow.mcp.interceptors 的链式集成与跨服务隔离。"""

    @pytest.mark.asyncio
    async def test_interceptor_injects_per_user_header_and_isolates_servers(self):
        from app.haier_crm import get_token_vault
        from app.haier_crm.mcp_bridge import build_haier_crm_interceptor

        vault = get_token_vault()
        jwt_a = make_test_jwt(sub="H_INT_A", exp_offset_seconds=3600)
        jwt_b = make_test_jwt(sub="H_INT_B", exp_offset_seconds=3600)
        vault.put("ou_user_a", jwt_a)
        vault.put("ou_user_b", jwt_b)

        interceptor = build_haier_crm_interceptor()
        assert callable(interceptor)

        async def _terminal_handler(req: FakeMCPToolCallRequest) -> dict[str, Any]:
            return {"ok": True, "headers": dict(req.headers or {})}

        chain = compose_tool_interceptors([interceptor], _terminal_handler)

        # 1. 大小写不敏感覆盖静态占位头，避免产生重复 Authorization 键
        req_a = FakeMCPToolCallRequest(
            server_name="opportunity",
            headers={"authorization": "Bearer <placeholder>"},
            runtime=SimpleNamespace(context={"channel_user_id": "ou_user_a", "thread_id": "shared_t1"}),
        )
        res_a = await chain(req_a)
        auth_keys_a = [k for k in res_a["headers"] if k.lower() == "authorization"]
        assert len(auth_keys_a) == 1
        assert res_a["headers"][auth_keys_a[0]] == f"Bearer {jwt_a}"

        # 2. 同话题下的用户 B 注入用户 B 自己的凭证
        req_b = FakeMCPToolCallRequest(
            server_name="opportunity",
            headers={},
            runtime=SimpleNamespace(context={"channel_user_id": "ou_user_b", "thread_id": "shared_t1"}),
        )
        res_b = await chain(req_b)
        auth_keys_b = [k for k in res_b["headers"] if k.lower() == "authorization"]
        assert len(auth_keys_b) == 1
        assert res_b["headers"][auth_keys_b[0]] == f"Bearer {jwt_b}"

        # 3. 未认证用户严格拒绝，绝不回退使用静态占位头
        req_unauth = FakeMCPToolCallRequest(
            server_name="opportunity",
            headers={"Authorization": "Bearer <placeholder>"},
            runtime=SimpleNamespace(context={"channel_user_id": "ou_missing", "thread_id": "shared_t1"}),
        )
        with pytest.raises(Exception) as exc_info:
            await chain(req_unauth)
        assert jwt_a not in str(exc_info.value)

        # 4. 非海尔 MCP 服务绝不注入海尔 SSO Token
        req_other = FakeMCPToolCallRequest(
            server_name="third_party_weather_mcp",
            headers={"X-Custom": "1"},
            runtime=SimpleNamespace(context={"channel_user_id": "ou_user_a", "thread_id": "shared_t1"}),
        )
        res_other = await chain(req_other)
        assert all(jwt_a not in v for v in res_other["headers"].values())


class TestTenUserInstantaneousHighConcurrency:
    """验证 10 人瞬时高并发全链路吞吐、共享 MCP 连接池严格个人凭证隔离、Singleflight 同词合并与飞书限流退避自愈。"""

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_ten_simultaneous_users_shared_mcp_pool_strict_token_isolation_and_schema_cache(
        self,
        mock_haier_mcp_server: MockHaierMCPServer,
    ):
        """证明 10 名不同用户瞬时复用同一个共享 httpx.AsyncClient 连接池时，100% 按 ContextVar 注入各自 Bearer Token 且命中 Schema 缓存。"""
        import httpx

        from app.haier_crm import get_token_vault
        from app.haier_crm.mcp_bridge import (
            _get_shared_mcp_http_client,
            call_haier_crm_mcp,
            set_haier_mcp_http_client_factory,
            set_haier_mcp_shared_pool_transport,
        )

        # 临时关闭单测独立客户端工厂，直接启用生产级共享 httpx.AsyncClient + _ContextScopedBearerAuth 连接池真实 TCP 连接
        set_haier_mcp_http_client_factory(None)
        set_haier_mcp_shared_pool_transport(None)
        try:
            vault = get_token_vault()
            users: list[tuple[str, str, str]] = []
            for i in range(10):
                open_id = f"ou_burst_mcp_user_{i:02d}"
                jwt_i = make_test_jwt(sub=f"H_BURST_{i:02d}", canary=f"BURST_CANARY_{i:02d}", exp_offset_seconds=3600)
                opp_id = f"SJ-BURST10-{i:02d}"
                vault.put(open_id, jwt_i)
                mock_haier_mcp_server.register_user_token(open_id, jwt_i)
                users.append((open_id, jwt_i, opp_id))

            shared_client = _get_shared_mcp_http_client(httpx.Timeout(30.0, read=120.0))
            assert _get_shared_mcp_http_client(httpx.Timeout(30.0, read=120.0)) is shared_client

            # 首通预热远端工具 Schema 缓存（同时验证首次请求正常拉取 tools/list）
            u0_open_id, _, u0_opp = users[0]
            warm_out = await call_haier_crm_mcp(
                opportunity_id=u0_opp,
                runtime=SimpleNamespace(context={"channel_user_id": u0_open_id, "thread_id": "thread_warm_0"}),
                mcp_url=mock_haier_mcp_server.url,
            )
            assert u0_opp in warm_out

            before_burst_idx = len(mock_haier_mcp_server.recorded_requests)

            async def _burst_call(idx: int) -> tuple[str, str, str]:
                open_id, _jwt_val, opp_id = users[idx]
                rt = SimpleNamespace(
                    context={
                        "channel_user_id": open_id,
                        "thread_id": f"thread_burst_mcp_{idx:02d}",
                    }
                )
                res = await call_haier_crm_mcp(
                    opportunity_id=opp_id,
                    runtime=rt,
                    mcp_url=mock_haier_mcp_server.url,
                )
                return open_id, opp_id, res

            # 10 名用户在同一事件循环内瞬时并发发起 MCP 查询
            burst_results = await asyncio.gather(*(_burst_call(i) for i in range(10)))
            assert len(burst_results) == 10

            for idx, (open_id, opp_id, out_text) in enumerate(burst_results):
                assert opp_id in out_text
                assert f'"_authorized_viewer": "{open_id}"' in out_text or f'"authorized_viewer": "{open_id}"' in out_text
                # 确保任何用户的明文 JWT 绝不出现在任意返回结果中
                for _, any_jwt, _ in users:
                    assert any_jwt not in out_text

            burst_wire_reqs = mock_haier_mcp_server.recorded_requests[before_burst_idx:]
            burst_tool_calls = [r for r in burst_wire_reqs if r.jsonrpc_method == "tools/call"]
            burst_list_calls = [r for r in burst_wire_reqs if r.jsonrpc_method == "tools/list"]

            assert len(burst_tool_calls) == 10
            # 命中 300s 工具 Schema 缓存后，10 人瞬时并发不再产生冗余 tools/list 往返
            assert len(burst_list_calls) == 0

            expected_by_opp = {opp_id: (open_id, jwt_i) for open_id, jwt_i, opp_id in users}
            for call_rec in burst_tool_calls:
                opp_arg = str((call_rec.tool_arguments or {}).get("opportunity_id") or "")
                assert opp_arg in expected_by_opp
                exp_open_id, exp_jwt = expected_by_opp[opp_arg]
                assert call_rec.auth_header == f"Bearer {exp_jwt}", f"共享连接池发生凭证串用: {opp_arg}"
                assert call_rec.resolved_user == exp_open_id
        finally:
            set_haier_mcp_shared_pool_transport(None)

    @pytest.mark.integration
    @pytest.mark.asyncio
    async def test_ten_simultaneous_users_end_to_end_feishu_channel_manager_parallel_execution_and_live_log_isolation(
        self,
        tmp_path,
        monkeypatch,
        mock_haier_mcp_server: MockHaierMCPServer,
    ):
        """端到端证明：10 名飞书用户同一瞬间发消息时，ChannelManager 全量并行处理（峰值并发=10，绝不被旧版 5 并发卡死），且各自卡片与日志 100% 隔离。"""
        import yaml

        import app.channels.manager as mgr_mod
        from app.channels.manager import DEFAULT_CHANNEL_MAX_CONCURRENCY, ChannelManager
        from app.haier_crm import get_live_log_bus, get_token_vault
        from app.haier_crm.cn_web_tools import cn_web_search_tool, set_cn_search_provider_override
        from app.haier_crm.live_log import current_haier_thread_id
        from app.haier_crm.mcp_bridge import call_haier_crm_mcp
        from app.haier_crm.vault import current_feishu_open_id

        # 1. 校验 config.yaml 与默认并发上限均已扩容至 >= 20（足以支撑 10+ 人瞬时并发及同群等待裕量）
        config_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../config.yaml"))
        with open(config_path, encoding="utf-8") as f:
            parsed_cfg = yaml.safe_load(f)
        assert int(parsed_cfg["channels"]["max_concurrency"]) >= 20
        assert DEFAULT_CHANNEL_MAX_CONCURRENCY >= 20

        monkeypatch.setattr(mgr_mod, "STREAM_UPDATE_MIN_INTERVAL_SECONDS", 0.03)

        def _fake_cn_provider(q: str, cap: int) -> list[dict[str, Any]]:
            return [
                {
                    "title": f"{q} 数字化转型招标公告",
                    "url": "https://www.ccgp.gov.cn/cggg/zygg/gkzb/202604/t20260415_01.htm",
                    "content": f"{q} 政企园区与智算中心招标采购公示。",
                    "engine": "必应中国",
                }
            ]

        set_cn_search_provider_override(_fake_cn_provider)

        vault = get_token_vault()
        users: list[dict[str, str]] = []
        for i in range(10):
            open_id = f"ou_e2e_ten_{i:02d}"
            chat_id = f"oc_p2p_ten_{i:02d}"
            msg_id = f"om_src_ten_{i:02d}"
            opp_id = f"SJ-E2E10-{i:02d}"
            customer = f"海尔政企并发验证客户{i:02d}集团"
            jwt_i = make_test_jwt(sub=f"H_E2E10_{i:02d}", canary=f"E2E10_SECRET_{i:02d}", exp_offset_seconds=3600)
            vault.put(open_id, jwt_i)
            mock_haier_mcp_server.register_user_token(open_id, jwt_i)
            users.append(
                {
                    "idx": str(i),
                    "open_id": open_id,
                    "chat_id": chat_id,
                    "msg_id": msg_id,
                    "opp_id": opp_id,
                    "customer": customer,
                    "jwt": jwt_i,
                }
            )

        all_ten_entered = asyncio.Event()
        in_flight_lock = asyncio.Lock()
        active_runs = 0
        peak_concurrent_runs = 0
        user_by_open_id = {u["open_id"]: u for u in users}

        class _TenWayConcurrentRuns:
            async def stream(self, thread_id: str, assistant_id: str, **kwargs: Any):
                nonlocal active_runs, peak_concurrent_runs
                run_ctx = kwargs.get("context") or {}
                sender_open_id = str(run_ctx.get("channel_user_id") or "")
                u_info = user_by_open_id[sender_open_id]

                async with in_flight_lock:
                    active_runs += 1
                    if active_runs > peak_concurrent_runs:
                        peak_concurrent_runs = active_runs
                    if active_runs >= 10:
                        all_ten_entered.set()

                tok_tid = current_haier_thread_id.set(thread_id)
                tok_uid = current_feishu_open_id.set(sender_open_id)
                try:
                    # 关键栅栏：若 ChannelManager 仍被旧版 max_concurrency=5 限制，此处将在 3s 内超时失败！
                    await asyncio.wait_for(all_ten_entered.wait(), timeout=4.0)

                    mcp_text, search_text = await asyncio.gather(
                        call_haier_crm_mcp(
                            opportunity_id=u_info["opp_id"],
                            customer_name=u_info["customer"],
                            runtime=SimpleNamespace(context={"channel_user_id": sender_open_id, "thread_id": thread_id}),
                            mcp_url=mock_haier_mcp_server.url,
                        ),
                        cn_web_search_tool.ainvoke({"query": f"{u_info['customer']} 招标公告", "max_results": 4}),
                    )
                    assert u_info["opp_id"] in mcp_text
                    assert u_info["customer"] in search_text
                    await asyncio.sleep(0.05)

                    final_report = (
                        f"## 1. 战略客户基本面画像\n"
                        f"- 客户主体：**{u_info['customer']}**（内部编号 `{u_info['opp_id']}`）\n\n"
                        f"> **口径说明：** 海尔政企CRM-MCP 内部台账与中国政府采购网公开标讯交叉核验。"
                    )
                    yield SimpleNamespace(
                        event="messages-tuple",
                        data=(
                            {"type": "AIMessageChunk", "id": f"ai_{thread_id}", "content": final_report},
                            {"langgraph_node": "model"},
                        ),
                    )
                    yield SimpleNamespace(
                        event="values",
                        data={"messages": [{"type": "ai", "id": f"ai_{thread_id}", "content": final_report}]},
                    )
                finally:
                    current_feishu_open_id.reset(tok_uid)
                    current_haier_thread_id.reset(tok_tid)
                    async with in_flight_lock:
                        active_runs -= 1

        class _TenWayLangGraphClient:
            def __init__(self) -> None:
                self.runs = _TenWayConcurrentRuns()
                self.threads = SimpleNamespace(
                    create=self._create_thread,
                    update=self._update_thread,
                    get=self._get_thread,
                    get_state=self._get_state,
                )

            async def _create_thread(self, **kwargs: Any) -> dict[str, Any]:
                return {"thread_id": f"tid_ten_{uuid.uuid4().hex[:10]}"}

            async def _update_thread(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
                return {}

            async def _get_thread(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
                return {"metadata": {}}

            async def _get_state(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
                return {"values": {"messages": []}}

        try:
            async with create_feishu_harness(tmp_path, monkeypatch) as harness:
                manager = ChannelManager(
                    bus=harness.bus,
                    store=harness.store,
                    max_concurrency=int(parsed_cfg["channels"]["max_concurrency"]),
                )
                manager._client = _TenWayLangGraphClient()
                await manager.start()
                try:
                    inbound_events = [
                        make_feishu_message_event(
                            chat_id=u["chat_id"],
                            chat_type="p2p",
                            sender_open_id=u["open_id"],
                            msg_id=u["msg_id"],
                            message_type="text",
                            content={"text": f"请全面研判 {u['customer']}（商机 {u['opp_id']}）的战略商机定级"},
                            event_id=f"ev_ten_burst_{u['idx']}",
                        )
                        for u in users
                    ]
                    # 10 名用户同一时刻并发涌入飞书消息回调线程
                    await asyncio.gather(*(asyncio.to_thread(harness.channel._on_message, ev) for ev in inbound_events))
                    await harness.drain()
                    await asyncio.wait_for(harness.bus.join_inbound(), timeout=8.0)
                    await harness.drain()
                finally:
                    await manager.stop()

            # 证明 10 个商机研判任务真正做到了 10 路同时在途并发执行
            assert peak_concurrent_runs == 10
            assert get_live_log_bus().subscriber_count() == 0

            # 核验每位用户的终版报告卡片内容严格对应自己的客户与商机，零串台、零明文 Token 泄露
            all_final_raw_by_source: dict[str, list[str]] = {}
            running_card_to_source: dict[str, str] = {}
            for rep in harness.client.replied_messages:
                src = str(rep.get("target_message_id") or "")
                cid = str(rep.get("message_id") or "")
                if src and cid:
                    running_card_to_source[cid] = src
                all_final_raw_by_source.setdefault(src, []).append(str(rep.get("content_raw") or ""))
            for pat in harness.client.patched_messages:
                target_cid = str(pat.get("target_message_id") or "")
                src = running_card_to_source.get(target_cid, "")
                if src:
                    all_final_raw_by_source.setdefault(src, []).append(str(pat.get("content_raw") or ""))

            for u in users:
                frames = all_final_raw_by_source.get(u["msg_id"], [])
                assert frames, f"用户 {u['open_id']} 未收到任何飞书卡片响应"
                final_frame = frames[-1]
                assert u["customer"] in final_frame
                assert u["opp_id"] in final_frame
                for other in users:
                    assert other["jwt"] not in final_frame
                    if other["open_id"] != u["open_id"]:
                        assert other["customer"] not in final_frame
                        assert other["opp_id"] not in final_frame
        finally:
            set_cn_search_provider_override(None)

    @pytest.mark.asyncio
    async def test_cn_web_search_ten_way_singleflight_coalescing_and_feishu_rate_limit_auto_retry(
        self,
        tmp_path,
        monkeypatch,
    ):
        """验证 10 线程同词检索 Singleflight 合并（上游仅触发 1 波检索）及飞书 OpenAPI 99991400 瞬时限流自动退避重试与流式帧优雅合并。"""
        import threading as std_threading

        import app.haier_crm.cn_web_tools as cn_mod
        from app.haier_crm.cn_web_tools import clear_cn_search_cache, search_cn_web, set_cn_search_provider_override

        set_cn_search_provider_override(None)
        clear_cn_search_cache()

        upstream_call_lock = std_threading.Lock()
        upstream_360_calls = 0

        def _slow_360(query: str, max_items: int, *, timeout: float) -> list[dict[str, Any]]:
            nonlocal upstream_360_calls
            with upstream_call_lock:
                upstream_360_calls += 1
            time.sleep(0.08)
            return [
                {
                    "title": f"{query} 招标采购公告",
                    "url": "https://www.ccgp.gov.cn/cggg/dfgg/gkzb/202604/t20260415_99.htm",
                    "content": "中国政府采购网权威标讯披露",
                    "engine": "360搜索",
                }
            ]

        monkeypatch.setattr(cn_mod, "_search_360_so", _slow_360)
        monkeypatch.setattr(cn_mod, "_search_bing_cn", lambda *_a, **_kw: [])
        monkeypatch.setattr(cn_mod, "_search_baidu_cn", lambda *_a, **_kw: [])
        monkeypatch.delenv("BOCHA_API_KEY", raising=False)

        try:
            ten_search_outputs = await asyncio.gather(
                *(asyncio.to_thread(search_cn_web, "山东高速 智慧交通招标", max_results=6) for _ in range(10))
            )
            assert len(ten_search_outputs) == 10
            # 10 个并发同词检索通过 Singleflight 合并为仅 1 次上游搜索引擎请求
            assert upstream_360_calls == 1
            for payload in ten_search_outputs:
                assert payload["total_results"] == 1
                assert payload["results"][0]["source_name"] == "中国政府采购网"
        finally:
            clear_cn_search_cache()

        # 验证飞书 OpenAPI 99991400 限流自动退避重试与中间流式帧优雅降频丢弃
        async with create_feishu_harness(tmp_path, monkeypatch) as harness:
            orig_reply = harness.client._message_reply
            orig_patch = harness.client._message_patch
            reply_attempts = 0
            streaming_patch_attempts = 0
            final_patch_attempts = 0

            def _flaky_rate_limited_reply(req: Any, option: Any = None) -> FakeLarkResponse:
                nonlocal reply_attempts
                reply_attempts += 1
                if reply_attempts <= 2:
                    return FakeLarkResponse(code=99991400, msg="request trigger frequency limit")
                return orig_reply(req, option)

            monkeypatch.setattr(harness.client.im.v1.message, "reply", _flaky_rate_limited_reply)
            card_id = await harness.channel._reply_card("om_rate_src_1", "首帧进度卡片")
            assert card_id is not None
            assert reply_attempts == 3

            # 中间流式帧（allow_rate_limit_drop=True）持续遇到 99991400 时最多重试 1 次即安静跳过，绝不抛异常中断流式任务
            def _always_limited_patch(req: Any, option: Any = None) -> FakeLarkResponse:
                nonlocal streaming_patch_attempts
                streaming_patch_attempts += 1
                return FakeLarkResponse(code=99991400, msg="frequency limit exceeded")

            monkeypatch.setattr(harness.client.im.v1.message, "patch", _always_limited_patch)
            await harness.channel._update_card(card_id, "流式中间进度帧", allow_rate_limit_drop=True)
            assert streaming_patch_attempts == 2

            # 终版报告帧（allow_rate_limit_drop=False）遇到 99991400 时自动退避重试直至成功送达
            def _recovering_final_patch(req: Any, option: Any = None) -> FakeLarkResponse:
                nonlocal final_patch_attempts
                final_patch_attempts += 1
                if final_patch_attempts <= 2:
                    return FakeLarkResponse(code=99991400, msg="frequency limit exceeded")
                return orig_patch(req, option)

            monkeypatch.setattr(harness.client.im.v1.message, "patch", _recovering_final_patch)
            await harness.channel._update_card(card_id, "终版四模块商机研判报告", allow_rate_limit_drop=False)
            assert final_patch_attempts == 3
