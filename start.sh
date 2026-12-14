#!/usr/bin/env bash
# =============================================================================
# 海尔政企 CRM 战略商机智能分析飞书机器人 — 一键启动脚本
# 启动 DeerFlow v2.3 网关服务（默认监听 0.0.0.0 支持远程单点登录回调）+ 内嵌飞书长连接机器人通道
# =============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEERFLOW_DIR="${ROOT_DIR}/deer-flow"
BACKEND_DIR="${DEERFLOW_DIR}/backend"
RUNTIME_DIR="${DEERFLOW_DIR}/.deer-flow"
PID_FILE="${RUNTIME_DIR}/gateway.pid"

export PATH="/opt/homebrew/bin:/usr/local/bin:${HOME}/.local/bin:${PATH}"

# 加载项目根目录 .env 配置文件（若存在）
if [[ -f "${ROOT_DIR}/.env" ]]; then
  set -a
  source "${ROOT_DIR}/.env"
  set +a
  export DEER_FLOW_ENV_FILE="${ROOT_DIR}/.env"
fi

HOST="${GATEWAY_HOST:-0.0.0.0}"
PORT="${GATEWAY_PORT:-8001}"

collect_running_pids() {
  local pids=()
  if [[ -f "${PID_FILE}" ]]; then
    local file_pid
    file_pid="$(tr -d '[:space:]' < "${PID_FILE}" || true)"
    if [[ "${file_pid}" =~ ^[0-9]+$ ]] && kill -0 "${file_pid}" 2>/dev/null; then
      pids+=("${file_pid}")
    fi
  fi
  if command -v lsof >/dev/null 2>&1; then
    while IFS= read -r p; do
      [[ "${p}" =~ ^[0-9]+$ ]] && pids+=("${p}")
    done < <(lsof -ti "tcp:${PORT}" -sTCP:LISTEN 2>/dev/null || true)
  fi
  if command -v pgrep >/dev/null 2>&1; then
    while IFS= read -r p; do
      [[ "${p}" =~ ^[0-9]+$ ]] && pids+=("${p}")
    done < <(pgrep -f "uvicorn app\\.gateway\\.app:app" 2>/dev/null || true)
  fi
  if [[ ${#pids[@]} -eq 0 ]]; then
    return 0
  fi
  printf "%s\n" "${pids[@]}" | sort -u
}

ACTION="${1:-}"
if [[ "${ACTION}" == "--help" || "${ACTION}" == "-h" ]]; then
  echo "用法: ./start.sh [--dev | --status | --stop | --help]"
  echo "  (无参数)   以单进程生产模式启动网关与飞书长连接服务"
  echo "  --dev      以开发热重载模式启动服务"
  echo "  --status   查看本机是否有正在运行的网关与飞书长连接进程"
  echo "  --stop     停止本机所有网关与飞书长连接进程（防止与远程部署环境争抢同一 FEISHU_APP_ID 事件）"
  exit 0
fi

if [[ "${ACTION}" == "--status" || "${ACTION}" == "status" ]]; then
  RUNNING_PIDS="$(collect_running_pids)"
  if [[ -z "${RUNNING_PIDS}" ]]; then
    echo "⏹️  本机当前未运行海尔政企 CRM 飞书机器人服务（端口 ${PORT} 空闲，0 个本地飞书长连接实例）。"
  else
    echo "🟢 本机检测到正在运行的服务进程（端口 ${PORT}）："
    for p in ${RUNNING_PIDS}; do
      ps -p "${p}" -o pid=,etime=,command= 2>/dev/null || echo "  PID=${p}"
    done
  fi
  exit 0
fi

if [[ "${ACTION}" == "--stop" || "${ACTION}" == "stop" ]]; then
  RUNNING_PIDS="$(collect_running_pids)"
  if [[ -z "${RUNNING_PIDS}" ]]; then
    rm -f "${PID_FILE}"
    echo "✅ 本机当前无运行中的网关或飞书长连接进程。"
    exit 0
  fi
  echo "🛑 正在停止本机网关与飞书长连接进程: $(echo "${RUNNING_PIDS}" | tr '\n' ' ')..."
  for p in ${RUNNING_PIDS}; do
    kill -TERM "${p}" 2>/dev/null || true
  done
  for _ in {1..30}; do
    STILL_ALIVE="$(collect_running_pids)"
    if [[ -z "${STILL_ALIVE}" ]]; then
      break
    fi
    sleep 0.2
  done
  STILL_ALIVE="$(collect_running_pids)"
  if [[ -n "${STILL_ALIVE}" ]]; then
    for p in ${STILL_ALIVE}; do
      kill -KILL "${p}" 2>/dev/null || true
    done
  fi
  rm -f "${PID_FILE}"
  echo "✅ 本机服务已彻底停止（飞书长连接事件将 100% 路由至远程在线部署环境）。"
  exit 0
fi

if [[ ! -f "${ROOT_DIR}/.env" ]]; then
  echo "⚠️  未找到 ${ROOT_DIR}/.env，将使用当前终端环境变量（可执行 cp .env.example .env 创建）。"
fi

if ! command -v uv >/dev/null 2>&1; then
  echo "❌ 未检测到 uv 工具，请先执行: brew install uv" >&2
  exit 1
fi

if [[ -z "${FEISHU_APP_ID:-}" || -z "${FEISHU_APP_SECRET:-}" ]]; then
  echo "⚠️  提示：FEISHU_APP_ID 或 FEISHU_APP_SECRET 为空，网关接口仍可启动，飞书长连接通道将在配置凭证后连接。"
fi

export PYTHONPATH="${BACKEND_DIR}:${PYTHONPATH:-}"
export DEER_FLOW_PROJECT_ROOT="${DEERFLOW_DIR}"
export DEER_FLOW_CONFIG_PATH="${DEERFLOW_DIR}/config.yaml"
export DEER_FLOW_EXTENSIONS_CONFIG_PATH="${DEERFLOW_DIR}/extensions_config.json"
export DEER_FLOW_DATE_TIMEZONE="${DEER_FLOW_DATE_TIMEZONE:-Asia/Shanghai}"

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
echo "⚠️  单实例提示：同一 FEISHU_APP_ID 在多台机器同时运行会导致飞书长连接事件轮询分流；远程部署上线时请在本机执行 ./start.sh --stop。"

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
