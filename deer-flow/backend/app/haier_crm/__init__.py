"""海尔政企 CRM 零持久化内存凭证保险箱、海尔 IAMA 单点登录票据路由、模型网关封装、按发言人 MCP 桥接与合规中间件共享包。"""

from app.haier_crm.auth_router import (
    AuthTicketClaims,
    HaierAuthTicketStore,
    build_haier_auth_login_url,
    get_auth_ticket_store,
    is_haier_auth_route_enabled,
    issue_haier_auth_ticket,
    register_haier_auth_resume_handler,
    verify_haier_auth_ticket,
)
from app.haier_crm.auth_router import (
    router as haier_auth_router,
)
from app.haier_crm.compliance_middleware import (
    BLOCKED_UPLOAD_TOOLS,
    HAIER_COMPLIANCE_SYSTEM_REMINDER,
    HaierComplianceMiddleware,
)
from app.haier_crm.llm import (
    DEFAULT_HAIER_AI_MODEL,
    OFFLINE_API_KEY_PLACEHOLDER,
    EnvAwareChatOpenAI,
)
from app.haier_crm.mcp_bridge import (
    DEFAULT_HAIER_CRM_MCP_URL,
    HAIER_CRM_EXPECTED_FIELDS,
    HaierMCPAuthError,
    build_haier_crm_interceptor,
    call_haier_crm_mcp,
    get_haier_crm_mcp_url,
    list_haier_crm_mcp_tools,
    opportunity_mcp_list_tools_tool,
    opportunity_mcp_query_tool,
    set_haier_mcp_http_client_factory,
)
from app.haier_crm.provider import (
    DEFAULT_HAIER_IAM_AUTHORIZE_PATH,
    DEFAULT_HAIER_IAM_TOKEN_PATH,
    HaierTokenProvider,
    get_token_provider,
)
from app.haier_crm.secret import (
    REDACTED_TOKEN_PLACEHOLDER,
    SecretToken,
    SensitiveTokenRedactionFilter,
    contains_plaintext_token,
    install_log_redaction,
    redact_sensitive_text,
)
from app.haier_crm.vault import (
    InMemoryTokenVault,
    PendingQueryStore,
    TokenMetadata,
    bind_feishu_open_id,
    current_feishu_open_id,
    get_pending_query_store,
    get_token_vault,
    normalize_bearer_token,
    resolve_active_feishu_open_id,
)

__all__ = [
    "AuthTicketClaims",
    "BLOCKED_UPLOAD_TOOLS",
    "DEFAULT_HAIER_AI_MODEL",
    "DEFAULT_HAIER_CRM_MCP_URL",
    "DEFAULT_HAIER_IAM_AUTHORIZE_PATH",
    "DEFAULT_HAIER_IAM_TOKEN_PATH",
    "EnvAwareChatOpenAI",
    "HAIER_COMPLIANCE_SYSTEM_REMINDER",
    "HAIER_CRM_EXPECTED_FIELDS",
    "HaierAuthTicketStore",
    "HaierComplianceMiddleware",
    "HaierMCPAuthError",
    "HaierTokenProvider",
    "InMemoryTokenVault",
    "OFFLINE_API_KEY_PLACEHOLDER",
    "PendingQueryStore",
    "REDACTED_TOKEN_PLACEHOLDER",
    "SecretToken",
    "SensitiveTokenRedactionFilter",
    "TokenMetadata",
    "bind_feishu_open_id",
    "build_haier_auth_login_url",
    "build_haier_crm_interceptor",
    "call_haier_crm_mcp",
    "contains_plaintext_token",
    "current_feishu_open_id",
    "get_auth_ticket_store",
    "get_haier_crm_mcp_url",
    "get_pending_query_store",
    "get_token_provider",
    "get_token_vault",
    "haier_auth_router",
    "install_log_redaction",
    "is_haier_auth_route_enabled",
    "issue_haier_auth_ticket",
    "list_haier_crm_mcp_tools",
    "normalize_bearer_token",
    "opportunity_mcp_list_tools_tool",
    "opportunity_mcp_query_tool",
    "redact_sensitive_text",
    "register_haier_auth_resume_handler",
    "resolve_active_feishu_open_id",
    "set_haier_mcp_http_client_factory",
    "verify_haier_auth_ticket",
]
