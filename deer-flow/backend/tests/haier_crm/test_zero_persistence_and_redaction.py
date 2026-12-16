"""验证套件 1：海尔单点登录凭证零持久化、SecretToken 反序列化保护、全局日志脱敏与内存保险箱校验。"""

from __future__ import annotations

import io
import json
import logging
import os
import pickle
import re
import time
import uuid
from pathlib import Path

import pytest

from .conftest import make_test_jwt

REPO_ROOT = Path(__file__).resolve().parents[4]
REAL_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")


class TestSecretTokenNonSerializable:
    """验证 SecretToken 在任何字符串化场景下自动掩码，并拒绝 pickle 与 JSON 序列化。"""

    def test_secret_token_redacts_str_repr_and_format(self):
        from app.haier_crm import SecretToken

        canary = f"CANARY_STR_{uuid.uuid4().hex}"
        raw_jwt = make_test_jwt(sub="H0192837", canary=canary)
        token = SecretToken(raw_jwt)

        assert token.get_secret_value() == raw_jwt
        for rendered in (str(token), repr(token), f"{token}", f"{token!r}"):
            assert raw_jwt not in rendered
            assert canary not in rendered
            assert "eyJ" not in rendered
            assert "REDACTED" in rendered.upper() or "***" in rendered

    @pytest.mark.parametrize("protocol", list(range(pickle.HIGHEST_PROTOCOL + 1)))
    def test_secret_token_refuses_pickle_serialization(self, protocol: int):
        from app.haier_crm import SecretToken

        raw_jwt = make_test_jwt(sub="H0192837")
        token = SecretToken(raw_jwt)

        with pytest.raises(TypeError):
            pickle.dumps(token, protocol=protocol)

        with pytest.raises(TypeError):
            pickle.dumps({"user_token": token}, protocol=protocol)

    def test_secret_token_refuses_json_serialization(self):
        from app.haier_crm import SecretToken

        raw_jwt = make_test_jwt(sub="H0192837")
        token = SecretToken(raw_jwt)

        with pytest.raises(TypeError):
            json.dumps(token)

        with pytest.raises(TypeError):
            json.dumps({"authorization": token})


class TestSensitiveTokenRedactionFilter:
    """验证 SensitiveTokenRedactionFilter 全链路擦除日志与异常堆栈中的 Bearer 与三段式 JWT。"""

    def test_redacts_msg_tuple_args_dict_args_and_tracebacks(self):
        from app.haier_crm import install_log_redaction

        install_log_redaction()

        canary_a = f"LOG_CANARY_A_{uuid.uuid4().hex}"
        canary_b = f"LOG_CANARY_B_{uuid.uuid4().hex}"
        jwt_a = make_test_jwt(sub="H001", canary=canary_a)
        jwt_b = make_test_jwt(sub="H002", canary=canary_b)
        opaque_secret = f"haier_opaque_sso_{uuid.uuid4().hex}"

        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        root_logger = logging.getLogger()
        root_logger.addHandler(handler)
        test_logger = logging.getLogger("haier_crm.redaction_verification")
        test_logger.setLevel(logging.DEBUG)

        try:
            # 1. 直接拼接消息文本中的 Bearer + JWT
            test_logger.warning(f"Outbound Authorization: Bearer {jwt_a} failed")
            # 2. 元组格式化参数脱敏
            test_logger.error("Header dump: %s and raw jwt=%s", f"Bearer {opaque_secret}", jwt_b)
            # 3. 字典格式化参数脱敏
            test_logger.warning("Context=%(auth)s", {"auth": f"Bearer {jwt_a}"})
            # 4. 异常堆栈中的敏感凭证脱敏
            try:
                raise RuntimeError(f"Upstream 502 with Authorization: Bearer {opaque_secret} / token={jwt_b}")
            except RuntimeError:
                test_logger.exception("Unhandled MCP transport error")
        finally:
            root_logger.removeHandler(handler)

        output = stream.getvalue()
        assert output, "应当捕获到测试日志输出"
        assert jwt_a not in output
        assert jwt_b not in output
        assert canary_a not in output
        assert canary_b not in output
        assert opaque_secret not in output
        assert REAL_JWT_RE.search(output) is None
        assert "REDACTED" in output.upper()

    def test_install_log_redaction_clamps_httpx_and_httpcore_loggers(self):
        from app.haier_crm import install_log_redaction

        logging.getLogger("httpx").setLevel(logging.DEBUG)
        logging.getLogger("httpcore").setLevel(logging.DEBUG)

        install_log_redaction()

        assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING
        assert logging.getLogger("httpcore").getEffectiveLevel() >= logging.WARNING

    def test_redacts_runtime_haier_iam_and_sso_client_secrets(self, monkeypatch):
        """验证全局日志脱敏器自动抹除运行期 HAIER_IAM_CLIENT_SECRET 与 HAIER_SSO_CLIENT_SECRET。"""
        from app.haier_crm import install_log_redaction
        from app.haier_crm.secret import redact_sensitive_text

        install_log_redaction()

        synthetic_iam_secret = f"iam_unit_secret_{uuid.uuid4().hex}"
        synthetic_sso_secret = f"sso_unit_secret_{uuid.uuid4().hex}"
        monkeypatch.setenv("HAIER_IAM_CLIENT_SECRET", synthetic_iam_secret)
        monkeypatch.setenv("HAIER_SSO_CLIENT_SECRET", synthetic_sso_secret)

        # 直接文本脱敏校验
        direct_scrubbed = redact_sensitive_text(
            f"client_secret={synthetic_iam_secret} fallback={synthetic_sso_secret} tpl=<YOUR_HAIER_IAM_CLIENT_SECRET>"
        )
        assert synthetic_iam_secret not in direct_scrubbed
        assert synthetic_sso_secret not in direct_scrubbed
        assert "<YOUR_HAIER_IAM_CLIENT_SECRET>" in direct_scrubbed
        assert "[REDACTED_HAIER_TOKEN]" in direct_scrubbed

        # 日志正文、元组参数、字典参数及异常堆栈全链路校验
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        root_logger = logging.getLogger()
        root_logger.addHandler(handler)
        iam_logger = logging.getLogger("haier_crm.iam_secret_redaction_check")
        iam_logger.setLevel(logging.DEBUG)

        try:
            iam_logger.warning(f"POST /api/oauth/token/code payload secret={synthetic_iam_secret}")
            iam_logger.error("Tuple args: iam=%s sso=%s", synthetic_iam_secret, synthetic_sso_secret)
            iam_logger.info("Dict args: %(payload)s", {"payload": {"client_secret": synthetic_iam_secret}})
            try:
                raise ValueError(f"IAMA exchange error with secret {synthetic_iam_secret} / {synthetic_sso_secret}")
            except ValueError:
                iam_logger.exception("海尔 IAMA 换票异常捕获")
        finally:
            root_logger.removeHandler(handler)

        logged_text = stream.getvalue()
        assert logged_text
        assert synthetic_iam_secret not in logged_text
        assert synthetic_sso_secret not in logged_text
        assert "[REDACTED_HAIER_TOKEN]" in logged_text

    def test_redacts_runtime_ai_and_llm_api_keys(self, monkeypatch):
        """验证全局日志脱敏器自动抹除运行期 AI_API_KEY、LLM_API_KEY 与 OPENAI_API_KEY，同时放行模板与离线占位符。"""
        from app.haier_crm import OFFLINE_API_KEY_PLACEHOLDER, install_log_redaction
        from app.haier_crm.secret import redact_sensitive_text

        install_log_redaction()

        synthetic_ai_key = f"sk-haier-ai-unit-{uuid.uuid4().hex}"
        synthetic_llm_key = f"sk-haier-llm-unit-{uuid.uuid4().hex}"
        synthetic_openai_key = f"sk-haier-oai-unit-{uuid.uuid4().hex}"
        monkeypatch.setenv("AI_API_KEY", synthetic_ai_key)
        monkeypatch.setenv("LLM_API_KEY", synthetic_llm_key)
        monkeypatch.setenv("OPENAI_API_KEY", synthetic_openai_key)

        scrubbed = redact_sensitive_text(
            f"ai={synthetic_ai_key} llm={synthetic_llm_key} oai={synthetic_openai_key} "
            f"tpl=<YOUR_AI_API_KEY> offline={OFFLINE_API_KEY_PLACEHOLDER}"
        )
        assert synthetic_ai_key not in scrubbed
        assert synthetic_llm_key not in scrubbed
        assert synthetic_openai_key not in scrubbed
        assert "<YOUR_AI_API_KEY>" in scrubbed
        assert OFFLINE_API_KEY_PLACEHOLDER in scrubbed
        assert "[REDACTED_HAIER_TOKEN]" in scrubbed

        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        root_logger = logging.getLogger()
        root_logger.addHandler(handler)
        ai_logger = logging.getLogger("haier_crm.ai_api_key_redaction_check")
        ai_logger.setLevel(logging.DEBUG)

        try:
            ai_logger.warning(f"POST https://modelapi.haier.net/model/v1/chat/completions key={synthetic_ai_key}")
            ai_logger.error("Model keys tuple: %s / %s", synthetic_llm_key, synthetic_openai_key)
            ai_logger.info("Model headers dict: %(hdr)s", {"hdr": {"api_key": synthetic_ai_key}})
            try:
                raise RuntimeError(f"Model gateway timeout with api_key={synthetic_ai_key}")
            except RuntimeError:
                ai_logger.exception("海尔模型网关调用异常捕获")
        finally:
            root_logger.removeHandler(handler)

        logged_text = stream.getvalue()
        assert logged_text
        assert synthetic_ai_key not in logged_text
        assert synthetic_llm_key not in logged_text
        assert synthetic_openai_key not in logged_text
        assert "[REDACTED_HAIER_TOKEN]" in logged_text

    def test_redacts_runtime_feishu_app_secret_and_ignores_x_placeholder(self, monkeypatch):
        """验证全局日志脱敏器自动抹除运行期 FEISHU_APP_SECRET，同时忽略 xxxxx... 与尖括号模板占位符。"""
        from app.haier_crm import install_log_redaction
        from app.haier_crm.secret import redact_sensitive_text

        install_log_redaction()

        # 1. 纯 x 占位符与尖括号占位符不应误触发全局替换
        monkeypatch.setenv("FEISHU_APP_SECRET", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        assert "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" in redact_sensitive_text("tpl=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        monkeypatch.setenv("FEISHU_APP_SECRET", "<YOUR_FEISHU_APP_SECRET>")
        assert "<YOUR_FEISHU_APP_SECRET>" in redact_sensitive_text("tpl=<YOUR_FEISHU_APP_SECRET>")

        # 2. 真实运行期 FEISHU_APP_SECRET 在日志正文、格式化参数与异常堆栈中必须全量脱敏
        synthetic_feishu_secret = f"feishu_unit_sec_{uuid.uuid4().hex}"
        monkeypatch.setenv("FEISHU_APP_SECRET", synthetic_feishu_secret)

        assert synthetic_feishu_secret not in redact_sensitive_text(f"app_secret={synthetic_feishu_secret}")

        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        root_logger = logging.getLogger()
        root_logger.addHandler(handler)
        fs_logger = logging.getLogger("haier_crm.feishu_secret_redaction_check")
        fs_logger.setLevel(logging.DEBUG)

        try:
            fs_logger.warning(f"POST /open-apis/auth/v3/tenant_access_token/internal app_secret={synthetic_feishu_secret}")
            fs_logger.error("Feishu tuple arg: %s", synthetic_feishu_secret)
            fs_logger.info("Feishu dict arg: %(body)s", {"body": {"app_secret": synthetic_feishu_secret}})
            try:
                raise RuntimeError(f"Feishu handshake failed with secret={synthetic_feishu_secret}")
            except RuntimeError:
                fs_logger.exception("飞书长连接握手异常脱敏校验")
        finally:
            root_logger.removeHandler(handler)

        logged_text = stream.getvalue()
        assert logged_text
        assert synthetic_feishu_secret not in logged_text
        assert "[REDACTED_HAIER_TOKEN]" in logged_text


class TestInMemoryTokenVaultAndPendingStore:
    """验证 InMemoryTokenVault 的归一化、HTTP 头安全校验、JWT 过期淘汰与 /logout 瞬时销毁。"""

    def test_put_normalizes_bearer_prefix_and_returns_metadata(self):
        from app.haier_crm import TokenMetadata, get_token_vault

        vault = get_token_vault()
        jwt_token = make_test_jwt(sub="H0192837", exp_offset_seconds=3600)

        meta = vault.put("ou_user_a", f"   Bearer   {jwt_token}  ")
        assert isinstance(meta, TokenMetadata)
        assert meta.ttl_seconds > 0
        assert meta.expires_at > time.time()

        secret = vault.get_secret("ou_user_a")
        assert secret is not None
        assert secret.get_secret_value() == jwt_token

        status = vault.get_status("ou_user_a")
        assert status["authenticated"] is True
        assert isinstance(status["remaining_seconds"], int)
        assert status["remaining_seconds"] > 0
        assert status["expires_at"] == pytest.approx(meta.expires_at, abs=2.0)
        # 状态摘要中严禁包含任何原始凭证字符
        serialized_status = json.dumps(status)
        assert jwt_token not in serialized_status
        assert "eyJ" not in serialized_status

    @pytest.mark.parametrize(
        "bad_input",
        [
            "",
            "    ",
            "Bearer",
            "Bearer    ",
            "tok\nen_with_lf",
            "tok\ren_with_cr",
            "tok\x00en_with_nul",
            "海尔非ASCII非法头字符Token",
        ],
    )
    def test_put_rejects_empty_and_illegal_http_header_values_without_echoing_secret(self, bad_input: str):
        from app.haier_crm import get_token_vault

        vault = get_token_vault()
        secret_marker = "SUPER_SECRET_TAIL_991122"
        candidate = (
            f"{bad_input}{secret_marker}"
            if ("\n" in bad_input or "\r" in bad_input or "\x00" in bad_input)
            else bad_input
        )

        with pytest.raises(ValueError) as exc_info:
            vault.put("ou_bad_header_user", candidate)

        # 防御 h11 头异常回显漏洞：报错文本绝不能复述原始秘密字符串
        if secret_marker in candidate:
            assert secret_marker not in str(exc_info.value)
        assert vault.get_secret("ou_bad_header_user") is None

    def test_put_rejects_expired_jwt(self):
        from app.haier_crm import get_token_vault

        vault = get_token_vault()
        expired_jwt = make_test_jwt(sub="H0192837", exp_offset_seconds=-120)

        with pytest.raises(ValueError):
            vault.put("ou_expired_user", expired_jwt)

        assert vault.get_secret("ou_expired_user") is None
        assert vault.get_status("ou_expired_user")["authenticated"] is False

    def test_vault_enforces_ttl_and_jwt_exp_expiration(self, monkeypatch):
        from app.haier_crm import get_token_vault

        vault = get_token_vault()
        base_now = time.time()
        jwt_token = make_test_jwt(sub="H0192837", exp_offset_seconds=300)
        meta = vault.put("ou_ttl_user", jwt_token)
        assert meta.expires_at <= base_now + 305
        assert vault.get_secret("ou_ttl_user") is not None

        # 模拟时钟推进至过期时间之后（兼容实例级注入的 _clock 与模块级 time.time）
        future_time = meta.expires_at + 10.0
        monkeypatch.setattr(time, "time", lambda: future_time)
        if hasattr(vault, "_clock"):
            monkeypatch.setattr(vault, "_clock", lambda: future_time)

        assert vault.get_secret("ou_ttl_user") is None
        status = vault.get_status("ou_ttl_user")
        assert status["authenticated"] is False
        assert status["remaining_seconds"] == 0

    def test_revoke_wipes_target_user_instantly_without_affecting_peers(self):
        from app.haier_crm import get_token_vault

        vault = get_token_vault()
        jwt_a = make_test_jwt(sub="H_USER_A", exp_offset_seconds=3600)
        jwt_b = make_test_jwt(sub="H_USER_B", exp_offset_seconds=3600)

        vault.put("ou_user_a", jwt_a)
        vault.put("ou_user_b", jwt_b)

        assert vault.revoke("ou_user_a") is True
        assert vault.get_secret("ou_user_a") is None
        assert vault.get_status("ou_user_a")["authenticated"] is False
        assert vault.revoke("ou_user_a") is False

        # 其他用户的内存凭证不受影响
        secret_b = vault.get_secret("ou_user_b")
        assert secret_b is not None
        assert secret_b.get_secret_value() == jwt_b

    def test_pending_query_store_enforces_expected_open_id_and_ttl(self, monkeypatch):
        from app.haier_crm import get_pending_query_store

        store = get_pending_query_store()
        payload = {"chat_id": "oc_group_1", "text": "分析商机 SJ2026098812", "root_id": "om_root_1"}
        req_id = store.put("ou_owner", payload)
        assert isinstance(req_id, str) and req_id

        # 群内其他用户无法盗取或消费不属于自己的挂起查询
        assert store.pop(req_id, expected_open_id="ou_impersonator") is None

        # 合法发起人一次性取出
        recovered = store.pop(req_id, expected_open_id="ou_owner")
        assert recovered is not None
        assert recovered["text"] == "分析商机 SJ2026098812"
        assert store.pop(req_id, expected_open_id="ou_owner") is None

        # 超过 600 秒存活期自动失效
        req_id_2 = store.put("ou_owner", payload)
        now = time.time()
        monkeypatch.setattr(time, "time", lambda: now + 605.0)
        if hasattr(store, "_clock"):
            monkeypatch.setattr(store, "_clock", lambda: now + 605.0)
        assert store.pop(req_id_2, expected_open_id="ou_owner") is None

    def test_login_only_accepts_iam_and_limits_expiration(self, monkeypatch):
        """旧配置无法启用静默换票。服务端时限、JWT 声明和部署时限均只能缩短登录。"""
        from app.haier_crm import InMemoryTokenVault, get_token_provider

        monkeypatch.setenv("HAIER_AUTH_MODE", "card")
        monkeypatch.setenv("HAIER_SSO_TOKEN_EXCHANGE_URL", "https://unused.invalid")
        monkeypatch.setenv("HAIER_AUTH_PUBLIC_BASE_URL", "https://bot.invalid")
        provider = get_token_provider()
        assert not hasattr(provider, "try_silent_exchange")
        assert provider.get_sso_authorize_url("ou_card_user", "req_123") is None
        vault = InMemoryTokenVault(default_ttl_seconds=300, max_ttl_seconds=400)
        assert vault.put("ou_a", make_test_jwt(exp_offset_seconds=60), ttl_seconds=120).ttl_seconds <= 60
        assert vault.put("ou_a", make_test_jwt(), ttl_seconds=90).ttl_seconds == 90
        assert vault.put("ou_a", make_test_jwt(), ttl_seconds=350).ttl_seconds == 300

    def test_expiration_is_once_per_session_and_logout_is_silent(self):
        """并发 401、主动注销和重新认证不得让旧会话打扰新登录。"""
        from app.haier_crm import get_token_vault

        vault = get_token_vault()
        vault.put("ou_a", "session_a")
        previous = vault.get_secret("ou_a")
        assert vault.invalidate("ou_a", previous)
        assert not vault.invalidate("ou_a", previous)
        marker = vault.pending_expirations()["ou_a"]
        vault.put("ou_a", "session_a")
        assert not vault.claim_expiration("ou_a", marker)
        assert not vault.invalidate("ou_a", previous)
        assert vault.get_secret("ou_a") is not None
        assert vault.revoke("ou_a")
        assert not vault.pending_expirations()


class TestZeroDiskPersistenceAudit:
    """全工作区与 .deer-flow 目录零落盘审计：确保没有任何真实 JWT 或金丝雀凭证写入磁盘。"""

    def test_zero_token_residue_across_workspace_and_deerflow_home(self):
        from app.haier_crm import get_token_vault, install_log_redaction

        install_log_redaction()
        vault = get_token_vault()

        # 运行期动态拼接金丝雀标识，确保测试源码本身也不包含该字面量
        runtime_canary = "_".join(["HAIER", "DISK", "CANARY", uuid.uuid4().hex])
        jwt_canary = make_test_jwt(sub="H999999", canary=runtime_canary, exp_offset_seconds=1800)

        vault.put("ou_disk_audit", jwt_canary)
        logging.getLogger("haier_crm.disk_audit").info("模拟请求头日志: Authorization: Bearer %s", jwt_canary)
        assert vault.revoke("ou_disk_audit") is True

        skip_dirs = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache"}
        scanned_files = 0

        for root, dirs, files in os.walk(REPO_ROOT):
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            root_path = Path(root)
            for fname in files:
                fpath = root_path / fname
                try:
                    if fpath.is_symlink() or not fpath.is_file() or fpath.stat().st_size > 5 * 1024 * 1024:
                        continue
                    raw_bytes = fpath.read_bytes()
                except OSError:
                    continue
                scanned_files += 1
                assert runtime_canary.encode("utf-8") not in raw_bytes, f"发现金丝雀凭证落盘残留: {fpath}"
                assert jwt_canary.encode("utf-8") not in raw_bytes, f"发现原始 JWT 落盘残留: {fpath}"

        assert scanned_files > 10, "全盘扫描应当覆盖项目文件"

        # 校验核心配置文件与技能资产包中绝无硬编码真实 JWT
        critical_config_paths = [
            REPO_ROOT / "skills" / "strategic-opportunity-analysis" / "assets" / "mcp-config.json",
            REPO_ROOT / "deer-flow" / "skills" / "public" / "strategic-opportunity-analysis" / "assets" / "mcp-config.json",
            REPO_ROOT / "deer-flow" / "config.yaml",
            REPO_ROOT / "deer-flow" / "extensions_config.json",
        ]
        for cfg_path in critical_config_paths:
            if cfg_path.exists():
                text = cfg_path.read_text(encoding="utf-8")
                assert REAL_JWT_RE.search(text) is None, f"在配置文件中发现硬编码 JWT: {cfg_path}"

    def test_dotenv_permissions_gitignore_and_client_secret_zero_leakage(self):
        """验证 .env 权限为 0600、已被 .gitignore 忽略，且真实 HAIER_IAM_CLIENT_SECRET 仅存在于 .env 中（全仓与 .deer-flow 零泄漏）。"""
        dotenv_path = REPO_ROOT / ".env"
        gitignore_path = REPO_ROOT / ".gitignore"
        dotenv_example_path = REPO_ROOT / ".env.example"
        readme_path = REPO_ROOT / "README.md"

        assert gitignore_path.is_file(), f"缺少 .gitignore 文件: {gitignore_path}"
        gitignore_lines = {
            line.strip()
            for line in gitignore_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        assert ".env" in gitignore_lines, ".gitignore 必须包含 .env 忽略规则"
        assert ".env.*" in gitignore_lines, ".gitignore 必须包含 .env.* 忽略规则"
        assert "!.env.example" in gitignore_lines, ".gitignore 必须放行 !.env.example 模板"

        # .env.example、README.md 与飞书说明书必须仅保留脱敏占位符
        example_text = dotenv_example_path.read_text(encoding="utf-8")
        readme_text = readme_path.read_text(encoding="utf-8")
        guide_path = REPO_ROOT / "docs" / "feishu-bot-setup-guide.md"
        guide_text = guide_path.read_text(encoding="utf-8") if guide_path.is_file() else ""
        assert "HAIER_IAM_HOST=https://iama.haier.net" in example_text
        assert "<YOUR_HAIER_IAM_CLIENT_ID>" in example_text
        assert "<YOUR_HAIER_IAM_CLIENT_SECRET>" in example_text
        assert "AI_BASE_URL=https://modelapi.haier.net/model/v1" in example_text
        assert "AI_BUSINESS_MODEL=DeepSeek-V4-Flash" in example_text
        assert "<YOUR_AI_API_KEY>" in example_text

        if not dotenv_path.is_file():
            # 在尚未创建本地 .env 的全新克隆或 CI 环境中，完成模板与忽略规则校验即可通过
            return

        file_mode = dotenv_path.stat().st_mode & 0o777
        if os.name == "posix":
            assert (file_mode & 0o077) == 0, f".env 文件不得对组或其他用户开放权限（建议 0600），实际为 {oct(file_mode)}"

        # 动态解析 .env 配置项（测试源码中绝不硬编码任何真实密钥）
        env_entries: dict[str, str] = {}
        for raw_line in dotenv_path.read_text(encoding="utf-8").splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, val = stripped.split("=", 1)
            env_entries[key.strip()] = val.strip().strip('"').strip("'")

        assert env_entries.get("HAIER_IAM_HOST") == "https://iama.haier.net"
        configured_cid = env_entries.get("HAIER_IAM_CLIENT_ID", "")
        configured_csecret = env_entries.get("HAIER_IAM_CLIENT_SECRET", "")
        assert len(configured_cid) >= 16 and not configured_cid.startswith("<")
        assert len(configured_csecret) >= 16 and not configured_csecret.startswith("<")
        assert "HAIER_AUTH_MODE=" not in example_text and "HAIER_SSO_TOKEN_EXCHANGE_URL=" not in example_text
        pub_base = env_entries.get("HAIER_AUTH_PUBLIC_BASE_URL", "auto")
        assert pub_base == "auto" or (
            pub_base.startswith(("http://", "https://")) and "127.0.0.1" not in pub_base and "localhost" not in pub_base
        ), f"HAIER_AUTH_PUBLIC_BASE_URL 不应硬编码 127.0.0.1 回环地址，实际为: {pub_base}"
        assert env_entries.get("GATEWAY_HOST", "0.0.0.0") == "0.0.0.0", (
            "GATEWAY_HOST 必须监听 0.0.0.0（或交由 start.sh 默认 0.0.0.0）以接受部署服务回调访问"
        )

        assert env_entries.get("AI_BASE_URL") == "https://modelapi.haier.net/model/v1"
        assert env_entries.get("AI_BUSINESS_MODEL") == "DeepSeek-V4-Flash"
        configured_ai_api_key = env_entries.get("AI_API_KEY", "")
        assert len(configured_ai_api_key) >= 20 and configured_ai_api_key.startswith("sk-")
        assert "LLM_API_KEY" not in env_entries, ".env 中不应残留冲突的旧 LLM_API_KEY 占位配置"

        configured_feishu_app_id = env_entries.get("FEISHU_APP_ID", "")
        configured_feishu_secret = env_entries.get("FEISHU_APP_SECRET", "")
        assert configured_feishu_app_id.startswith("cli_") and set(configured_feishu_app_id[4:].lower()) != {"x"}
        assert (
            len(configured_feishu_secret) >= 16
            and not configured_feishu_secret.startswith("<")
            and set(configured_feishu_secret.lower()) != {"x"}
        )

        for doc_text in (example_text, readme_text, guide_text):
            assert configured_csecret not in doc_text
            assert configured_ai_api_key not in doc_text
            assert configured_feishu_secret not in doc_text

        # 扫描整个工作区与所有 .deer-flow 目录（含 gateway.log，排除 .env 自身），确保三类真实密钥出现次数均严格为 0
        secret_bytes = configured_csecret.encode("utf-8")
        ai_key_bytes = configured_ai_api_key.encode("utf-8")
        feishu_secret_bytes = configured_feishu_secret.encode("utf-8")
        skip_dirs = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache"}
        dotenv_resolved = dotenv_path.resolve()

        scan_roots = [REPO_ROOT]
        home_deerflow = Path.home() / ".deer-flow"
        if home_deerflow.exists():
            scan_roots.append(home_deerflow)

        checked_count = 0
        for base_root in scan_roots:
            for root, dirs, files in os.walk(base_root):
                dirs[:] = [d for d in dirs if d not in skip_dirs]
                root_path = Path(root)
                for fname in files:
                    fpath = root_path / fname
                    try:
                        if fpath.is_symlink() or not fpath.is_file():
                            continue
                        if fpath.resolve() == dotenv_resolved:
                            continue
                        if fpath.stat().st_size > 10 * 1024 * 1024:
                            continue
                        raw_bytes = fpath.read_bytes()
                    except OSError:
                        continue
                    checked_count += 1
                    assert secret_bytes not in raw_bytes, f"严重违规：在 .env 以外的文件中发现真实 HAIER_IAM_CLIENT_SECRET: {fpath}"
                    assert ai_key_bytes not in raw_bytes, f"严重违规：在 .env 以外的文件中发现真实 AI_API_KEY: {fpath}"
                    assert feishu_secret_bytes not in raw_bytes, f"严重违规：在 .env 以外的文件中发现真实 FEISHU_APP_SECRET: {fpath}"

        assert checked_count > 15, "全仓密钥隔离扫描应覆盖全部项目文件与运行日志"
