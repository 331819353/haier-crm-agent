"""验证套件 2：真实协议层 Streamable-HTTP MCP 传输、零启动期静态凭证与多用户并发严格隔离。"""

from __future__ import annotations

import asyncio
import contextlib
import json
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
    MockHaierMCPServer,
    make_test_jwt,
)

DEERFLOW_ROOT = Path("/Users/susan/Documents/FeiShuRobot/deer-flow")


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

        # 3. 校验 SKILL.md 要求的全部 10 个海尔 CRM 标准字段完整返回
        for required_field in HAIER_CRM_REQUIRED_10_FIELDS:
            assert required_field in raw_output, f"缺少海尔政企 CRM 必填字段 '{required_field}': {raw_output}"

        assert "SJ2026098812" in raw_output
        assert "91370000863000102A" in raw_output
        assert jwt_a not in raw_output, "工具返回值严禁向大模型上下文泄露用户 Bearer JWT！"

        # 4. 校验真实协议层收到的 HTTP Authorization 头
        authed_wire_calls = [r for r in mock_haier_mcp_server.recorded_requests if r.status_code == 200]
        assert authed_wire_calls, "应当在协议层捕获到真实 HTTP MCP 请求"
        assert all(r.auth_header == f"Bearer {jwt_a}" for r in authed_wire_calls)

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
