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
project=feishurobot
# 同机部署不同飞书应用时用固定后缀区分项目、镜像和运行卷。默认实例沿用原名称。
if [[ -n "${FEISHU_INSTANCE:-}" ]]; then
  if [[ ! "$FEISHU_INSTANCE" =~ ^[a-z0-9][a-z0-9_-]*$ ]]; then
    echo "FEISHU_INSTANCE 请使用小写字母、数字、连字符或下划线，并以字母或数字开头。" >&2
    exit 1
  fi
  project="feishurobot-$FEISHU_INSTANCE"
fi
export FEISHU_GATEWAY_IMAGE="localhost/${project}-gateway:local"

# 列出支持的操作。只停止网关，不改变共用网络和数据服务。
show_usage() {
  cat <<'USAGE'
用法：./start.sh [--dev | --offline | --no-build | --check | --status | --logs | --stop | --help]
  无参数     构建并启动网关，连接已有的外部 PostgreSQL
  --dev      在同一个网关容器中启用业务代码热重载
  --offline  仅使用本地基础镜像和依赖缓存离线构建，再按正常网络配置启动网关
  --no-build 直接启动已构建或导入的本地网关镜像，不构建也不拉取
  --check    检查 Compose 配置和本地镜像，不构建或启动网关
  --status   查看本项目的容器、健康状态和端口
  --logs     跟踪最近 100 行网关日志，Ctrl+C 退出查看
  --stop     停止并移除网关，保留运行目录和共用服务
USAGE
}

# 同一实例的开发和普通模式共享项目，避免操作其他应用。
compose_project() {
  podman compose -p "$project" "${compose_files[@]}" "$@"
}

# 从 Podman 直接读取健康状态，避免部分 Compose 提供程序只显示容器已启动。
show_status() {
  podman ps -a --filter "label=com.docker.compose.project=$project" --filter label=com.docker.compose.service=gateway \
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
        start|--dev|--offline|--no-build) podman machine start ;;
        --check) echo "Podman 虚拟机未运行，无法检查本地镜像。" >&2; exit 1 ;;
        *) echo "Podman 虚拟机未运行。"; exit 0 ;;
      esac
    fi
  fi
}

# Linux 的 Compose 提供程序可能通过 Docker API 连接 Podman。仅在本次运行内
# 选用当前用户的现有套接字，保留显式连接配置，macOS 交给 Podman machine。
configure_compose_socket() {
  if [[ "$(uname -s)" != Linux || -n "${DOCKER_HOST:-}${CONTAINER_HOST:-}${CONTAINER_CONNECTION:-}" ]]; then
    return
  fi
  local uid socket
  uid="$(id -u)"
  if [[ "$uid" == 0 ]]; then
    socket=/run/podman/podman.sock
  else
    socket="${XDG_RUNTIME_DIR:-/run/user/$uid}/podman/podman.sock"
    if [[ ! -S "$socket" ]]; then
      socket="/run/user/$uid/podman/podman.sock"
    fi
  fi
  if [[ -S "$socket" ]]; then
    export DOCKER_HOST="unix://$socket"
  else
    echo "未找到 ${socket}。若 Compose 需要 Docker API，请检查对应的 podman.socket 服务。" >&2
  fi
}

# 交给 Compose 解析 .env 和环境变量优先级。仅读取网络模式，不执行 .env 或打印配置。
# 基础清单不含端口映射，避免 host 模式忽略 ports，且无需提供程序支持 !reset。
configure_network() {
  local mode
  mode="$(compose_project config | awk '$1 == "network_mode:" {gsub(/["\047]/, "", $2); print $2}')"
  if [[ -z "$mode" ]]; then
    echo "无法从 Compose 配置确认网关网络模式。" >&2
    return 1
  fi
  if [[ "$mode" == host ]]; then
    echo "host 网络直接使用 GATEWAY_HOST 和 GATEWAY_PORT，请为同机各实例分配独立端口。"
  else
    compose_files+=(-f compose.override.yaml)
  fi
  compose_project config --quiet
  echo "网关项目 ${project}，网络 ${mode}，镜像 $FEISHU_GATEWAY_IMAGE"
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

# 从实际构建文件读取两个基础镜像。缓存齐全时不查询仓库，离线模式也禁止构建步骤联网。
prepare_image() {
  local image status pull=never
  local build_flags=(--layers)
  if [[ "$action" == --no-build ]]; then
    if ! podman image exists "$FEISHU_GATEWAY_IMAGE"; then
      echo "未找到本地网关镜像 ${FEISHU_GATEWAY_IMAGE}，请先构建或用 podman load 导入。" >&2
      return 1
    fi
    return
  fi
  while IFS= read -r image; do
    if podman image exists "$image"; then
      continue
    else
      status=$?
    fi
    if [[ "$status" != 1 ]]; then
      echo "无法检查本地镜像 ${image}，请检查 Podman 状态。" >&2
      return "$status"
    fi
    echo "本地缺少基础镜像 ${image}。" >&2
    pull=missing
  done < <(awk 'toupper($1) == "FROM" {print $2}' Containerfile)
  if [[ "$action" == --check ]]; then
    [[ "$pull" == never ]]
    return
  fi
  if [[ "$action" == --offline ]]; then
    if [[ "$pull" != never ]]; then
      echo "离线构建需要全部基础镜像，也可导入成品镜像后使用 --no-build。" >&2
      return 1
    fi
    build_flags+=(--network=none)
  fi
  if ! podman build --pull="$pull" "${build_flags[@]}" -t "$FEISHU_GATEWAY_IMAGE" -f Containerfile .; then
    echo "构建失败。请核对基础镜像和 uv 依赖缓存，或导入同架构的网关镜像并使用 --no-build。" >&2
    return 1
  fi
}

# 只启动网关，不清理历史容器或数据卷。检查模式在校验后退出。
start_project() {
  if [[ ! -f .env ]]; then
    echo "请先复制 .env.example 为 .env，填写外部 PostgreSQL、飞书、模型及海尔 IAM 配置。" >&2
    exit 1
  fi
  # 仅在构建前列出所有镜像。检查和直接启动只按名称检查所需镜像。
  if [[ "$action" != --check && "$action" != --no-build ]]; then
    podman image ls
  fi
  FEISHU_HOST_IP="$(detect_host_ip)"
  export FEISHU_HOST_IP
  if [[ "$action" == --dev ]]; then
    compose_files+=(-f compose.dev.yaml)
  fi
  configure_network
  prepare_image
  if [[ "$action" == --check ]]; then
    return
  fi
  if ! compose_project up -d --no-deps --no-build --pull never --wait --wait-timeout 180 gateway; then
    show_status
    echo "服务未就绪，请使用 ./start.sh --logs 检查外部数据库连接及表结构。" >&2
    exit 1
  fi
  show_status
  compose_project logs --tail=150 --no-color gateway | grep '海尔 IAM 授权回调地址' | tail -1 || true
  echo "网关已就绪。使用 ./start.sh --logs 确认飞书长连接，同一个飞书应用只运行一个实例。"
}

if [[ $# -gt 1 ]]; then
  show_usage >&2
  exit 2
fi
case "$action" in
  --help|-h) show_usage; exit 0 ;;
  start|--dev|--offline|--no-build|--check|--stop|stop|--status|status|--logs|logs) ;;
  *) show_usage >&2; exit 2 ;;
esac
ensure_podman
configure_compose_socket
case "$action" in
  --stop|stop) compose_project rm --stop --force gateway ;;
  --status|status) show_status ;;
  --logs|logs) compose_project logs --tail=100 --follow gateway ;;
  *) start_project ;;
esac
