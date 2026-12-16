#!/usr/bin/env bash
# Podman 只管理单进程飞书网关，共用数据服务由主机维护。
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
export PATH="${HOME}/.local/bin:/opt/homebrew/bin:/usr/local/bin:${PATH}"
export PODMAN_COMPOSE_WARNING_LOGS=false
# 保留已停止的历史容器，即使宿主环境配置了自动清理。
export COMPOSE_REMOVE_ORPHANS=false
action="${1:-start}"
compose_files=(-f compose.yaml)

# 列出支持的操作。只停止网关，不改变共用网络和数据服务。
show_usage() {
  cat <<'USAGE'
用法：./start.sh [--dev | --status | --logs | --stop | --help]
  无参数     构建并启动网关，连接已有的外部 PostgreSQL
  --dev      在同一个网关容器中启用业务代码热重载
  --status   查看本项目的容器、健康状态和端口
  --logs     跟踪最近 100 行网关日志，Ctrl+C 退出查看
  --stop     停止并移除网关，保留运行目录和共用服务
USAGE
}

# 固定项目名，确保开发和生产模式互相替换，不影响同一台机器上的其他服务。
compose_project() {
  podman compose -p feishurobot "${compose_files[@]}" "$@"
}

# 从 Podman 直接读取健康状态，避免部分 Compose 提供程序只显示容器已启动。
show_status() {
  podman ps -a --filter label=com.docker.compose.project=feishurobot --filter label=com.docker.compose.service=gateway \
    --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
}

# 外接盘存放 macOS 虚拟机磁盘，先核实实际挂载点，避免在空目录上启动虚拟机。
# 查询状态和停止服务时不唤醒已经关闭的虚拟机，Linux 直接使用本机 Podman。
ensure_podman() {
  if ! command -v podman >/dev/null; then
    echo "未找到 Podman，请先安装 Podman 和 Compose 提供程序。" >&2
    exit 1
  fi
  if [[ "$(uname -s)" == Darwin ]]; then
    if ! mount | grep -F ' on /Volumes/SBHui (' >/dev/null; then
      echo "SBHui 未挂载，无法访问 Podman 虚拟磁盘。" >&2
      exit 1
    fi
    local state
    state="$(podman machine inspect --format '{{.State}}')"
    if [[ "$state" != running ]]; then
      case "$action" in
        start|--dev) podman machine start ;;
        *) echo "Podman 虚拟机未运行。"; exit 0 ;;
      esac
    fi
  fi
}

# 在主机上选择真实网络接口，跳过虚拟网桥、隧道和代理的虚假地址。
# Compose 优先使用 .env 中的 HAIER_SERVER_IP，域名和回调路径由现有认证模块处理。
detect_host_ip() {
  if [[ "$(uname -s)" == Darwin ]]; then
    local iface
    iface="$(route -n get default 2>/dev/null | awk '/interface:/ {print $2}')" || iface=""
    ifconfig | awk -v preferred="$iface" '
      /^[^[:space:]]/ {name=$1; sub(/:$/, "", name)}
      $1=="inet" && name ~ /^(en|bond)[0-9]+$/ && $2 !~ /^(127\.|169\.254\.|198\.1[89]\.)/ {
        if (name==preferred) selected=$2
        if (!fallback) fallback=$2
      }
      END {print selected ? selected : fallback}'
  else
    ip -4 route get 10.255.255.255 2>/dev/null | awk '
      {for (i=1; i<NF; i++) if ($i=="src" && $(i+1) !~ /^(127\.|169\.254\.|198\.1[89]\.)/) print $(i+1)}' || true
  fi
}

# 由 Podman 原生构建并复用本地缓存。Compose 只操作网关，不清理历史容器或数据卷。
start_project() {
  if [[ ! -f .env ]]; then
    echo "请先复制 .env.example 为 .env，填写飞书、模型及海尔 IAM 配置。" >&2
    exit 1
  fi
  # 只校验本机连接文件。外部实例的运行状态由数据库管理员负责。
  if [[ ! -r "$HOME/.config/local-mock-db/connections.env" || ! -s "$HOME/.config/local-mock-db/connections.env" ]]; then
    echo "未找到可读的外部 PostgreSQL 连接配置 connections.env。" >&2
    exit 1
  fi
  podman image ls
  FEISHU_HOST_IP="$(detect_host_ip)"
  export FEISHU_HOST_IP
  if [[ "$action" == --dev ]]; then
    compose_files+=(-f compose.dev.yaml)
  fi
  compose_project config --quiet
  podman build --pull=missing --layers -t localhost/feishurobot-gateway:local -f Containerfile .
  if ! compose_project up -d --no-deps --no-build --pull never --wait --wait-timeout 180 gateway; then
    show_status
    echo "服务未就绪，请使用 ./start.sh --logs 检查外部数据库连接及表结构。" >&2
    exit 1
  fi
  show_status
  compose_project logs --tail=150 --no-color gateway | grep '海尔 IAM 授权回调地址' | tail -1 || true
  echo "网关已就绪。使用 ./start.sh --logs 确认飞书长连接，同一个飞书应用只运行一个实例。"
}

case "$action" in
  --help|-h) show_usage; exit 0 ;;
  start|--dev|--stop|stop|--status|status|--logs|logs) ;;
  *) show_usage >&2; exit 2 ;;
esac
ensure_podman
case "$action" in
  --stop|stop) compose_project rm --stop --force gateway ;;
  --status|status) show_status ;;
  --logs|logs) compose_project logs --tail=100 --follow gateway ;;
  *) start_project ;;
esac
