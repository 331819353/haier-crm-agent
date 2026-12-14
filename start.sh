#!/usr/bin/env bash
# =============================================================================
# 海尔政企 CRM 战略商机智能分析飞书机器人 — 一键启动脚本
# 启动 DeerFlow v2.3 网关服务（默认监听 0.0.0.0 支持远程单点登录回调）+ 内嵌飞书长连接机器人通道
# =============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEERFLOW_DIR="${ROOT_DIR}/deer-flow"
BACKEND_DIR="${DEERFLOW_DIR}/backend"

export PATH="/opt/homebrew/bin:/usr/local/bin:${HOME}/.local/bin:${PATH}"

if ! command -v uv >/dev/null 2>&1; then
  echo "❌ 未检测到 uv 工具，请先执行: brew install uv" >&2
  exit 1
fi

# 加载项目根目录 .env 配置文件（若存在）
if [[ -f "${ROOT_DIR}/.env" ]]; then
  set -a
  source "${ROOT_DIR}/.env"
  set +a
  export DEER_FLOW_ENV_FILE="${ROOT_DIR}/.env"
else
  echo "⚠️  未找到 ${ROOT_DIR}/.env，将使用当前终端环境变量（可执行 cp .env.example .env 创建）。"
fi

if [[ -z "${FEISHU_APP_ID:-}" || -z "${FEISHU_APP_SECRET:-}" ]]; then
  echo "⚠️  提示：FEISHU_APP_ID 或 FEISHU_APP_SECRET 为空，网关接口仍可启动，飞书长连接通道将在配置凭证后连接。"
fi

export PYTHONPATH="${BACKEND_DIR}:${PYTHONPATH:-}"
export DEER_FLOW_PROJECT_ROOT="${DEERFLOW_DIR}"
export DEER_FLOW_CONFIG_PATH="${DEERFLOW_DIR}/config.yaml"
export DEER_FLOW_EXTENSIONS_CONFIG_PATH="${DEERFLOW_DIR}/extensions_config.json"
export DEER_FLOW_DATE_TIMEZONE="${DEER_FLOW_DATE_TIMEZONE:-Asia/Shanghai}"

HOST="${GATEWAY_HOST:-0.0.0.0}"
PORT="${GATEWAY_PORT:-8001}"

# 向后兼容自愈：若历史 .env 残留 GATEWAY_HOST=127.0.0.1 且未强制开启仅本机监听，自动升级为 0.0.0.0，
# 确保飞书用户点击「🔐 点击进行海尔认证」时可从外部电脑/手机访问本部署服务端口
if [[ ("${HOST}" == "127.0.0.1" || "${HOST}" == "localhost") && "${GATEWAY_BIND_LOOPBACK_ONLY:-0}" != "1" ]]; then
  echo "ℹ️  检测到旧版 GATEWAY_HOST=${HOST}，已自动升级监听地址为 0.0.0.0 以支持远程浏览器访问海尔 IAM 认证回调。"
  HOST="0.0.0.0"
fi
export GATEWAY_HOST="${HOST}"
export GATEWAY_PORT="${PORT}"

# 对齐通道服务内部连接地址：优先尊重用户显式配置的 DEER_FLOW_CHANNELS_*，未配置时自动跟随 GATEWAY_PORT
export DEER_FLOW_CHANNELS_LANGGRAPH_URL="${DEER_FLOW_CHANNELS_LANGGRAPH_URL:-http://127.0.0.1:${PORT}/api}"
export DEER_FLOW_CHANNELS_GATEWAY_URL="${DEER_FLOW_CHANNELS_GATEWAY_URL:-http://127.0.0.1:${PORT}}"

cd "${DEERFLOW_DIR}"

RESOLVED_AUTH_BASE_URL="$(
  uv run --no-sync --project backend python -c \
    "from app.haier_crm.provider import resolve_public_base_url; print(resolve_public_base_url(default_auto=True))" \
    2>/dev/null || echo "http://0.0.0.0:${PORT}"
)"
echo "🔗 海尔 IAM 认证基地址（自动识别部署服务 IP 或环境变量）: ${RESOLVED_AUTH_BASE_URL}"
echo "🔗 海尔 IAM 授权回调地址（redirect_uri）: ${RESOLVED_AUTH_BASE_URL}/api/haier-auth/callback"

# 关键约束：固定使用单进程（--workers 1）协程并发模式，确保进程内存态凭证保险箱与挂起查询暂存池一致且零落盘
if [[ "${1:-}" == "--dev" ]]; then
  echo "🚀 以开发热重载模式启动海尔政企 CRM 飞书智能研判平台 (${HOST}:${PORT}) ..."
  exec uv run --no-sync --project backend uvicorn app.gateway.app:app \
    --host "${HOST}" \
    --port "${PORT}" \
    --workers 1 \
    --reload \
    --reload-dir "${BACKEND_DIR}/app" \
    --reload-exclude ".deer-flow/*" \
    --reload-exclude "backend/.deer-flow/*"
else
  echo "🚀 启动海尔政企 CRM 飞书智能研判平台 (${HOST}:${PORT}) ..."
  exec uv run --no-sync --project backend uvicorn app.gateway.app:app \
    --host "${HOST}" \
    --port "${PORT}" \
    --workers 1
fi
