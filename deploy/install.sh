#!/usr/bin/env bash
#
# NexusIAM 安装脚本。
#
# 用途：在一台只装了 Docker 的机器上，用一条命令得到一套可登录、可签发令牌、
# 可持久化的生产形态部署。脚本不改变拓扑——底层仍是 server / console / gateway /
# MySQL / Redis 独立容器，因此升级、备份与扩容路径与手工 compose 部署完全一致。
#
# 脚本代做的、而手工部署最容易被做错的事：
#   1. 生成随机主密钥。留空会让每个副本各自生成随机 KEK，表现为间歇性解密失败。
#   2. 生成满足出厂口令策略的随机管理员口令，并写入 .env 而不是打印后丢弃。
#   3. 对齐 issuer、前端地址与跨域首项，避免回调校验失败。
#   4. 校验 Docker 与 Compose 版本，避免 !reset 语法在旧版本上静默失效。
#   5. 等待网关健康后再输出访问地址。
#
# 该脚本从 GitHub 原始地址下载配置，不执行任何远程代码以外的特权操作；
# 需要审阅时先下载再运行：
#   curl -fsSL -o install.sh <本文件地址> && less install.sh && bash install.sh

set -euo pipefail

REPO="${NEXUSIAM_REPO:-dl-opensource/NexusIAM}"

# 镜像标签与取部署文件用的 git 引用是两个概念，不能共用一个取值。
# 前者允许写 latest，后者必须落到具体一次发布：compose 与 .env 模板要和对到的
# 镜像同源，否则会出现「新 compose 配旧镜像」这种启动期才暴露的错配。
# 不给 --version 时镜像拉 latest，部署文件由 resolve_source_ref 解析最新发布标签。
IMAGE_TAG="${NEXUSIAM_IMAGE_TAG:-latest}"
SOURCE_REF="${NEXUSIAM_VERSION:+v${NEXUSIAM_VERSION}}"
# 镜像仓库前缀。默认 Docker Hub 的官方发布命名空间，公开仓库匿名即可拉取。
# 换组织名、自建仓库或云厂商仓库时改这个前缀即可，组件名保持不变。
# 组件名固定为 nexusiam-server / nexusiam-console / nexusiam-docs，两处仓库一致，
# 因此这里只需要给前缀。
IMAGE_REPO="devloom0"
INSTALL_DIR="/opt/nexusiam"
WITH_DOCS=0
BIND_PUBLIC=0
EXTERNAL_DB=0
BASE_URL=""
FORCE_ENV=0
BUILD=0
START=1

log() { printf '\033[1;34m[ nexusiam ]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[ warning ]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31m[ failed ]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
用法：install.sh [选项]

  --version <ver>     固定部署版本，对应 git 标签与镜像标签。
                      默认不填：镜像拉 latest，部署文件取最新发布标签，
                      始终跟随官方最近一次发布，不需要知道版本号。
                      长期运行的生产实例建议显式固定，见升级说明。
  --dir <path>        安装目录（默认 /opt/nexusiam）
  --base-url <url>    对外访问地址，例如 https://iam.example.com
  --registry <repo>   镜像仓库前缀（默认 devloom0，即 Docker Hub）。
                      组件名固定为 nexusiam-server / -console / -docs，此处只给前缀：
                      --registry registry.cn-hangzhou.aliyuncs.com/devloom 走自建仓库
  --build             官方镜像尚不可用时，检出源码在本地构建后启动
  --with-docs         同时部署本地文档站容器
  --bind-public       网关绑定 0.0.0.0（需自行处理 TLS，见 --base-url 说明）
  --external-db       不启动 MySQL 与 Redis，改为使用外部实例
  --force-env         覆盖已存在的 .env（会丢失既有口令与主密钥，慎用）
  --no-start          只准备文件与配置，不拉取镜像、不启动
  -h, --help          显示本帮助

未提供 --base-url 时，脚本会尝试交互询问；非交互环境下回落到
http://localhost:9080 并给出告警，该取值仅适合本机验证，不适合对外提供服务。
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      IMAGE_TAG="${2:?--version 需要取值}"
      # --version latest 只固定镜像标签；文件仍解析最新发布标签，vlatest 不存在。
      [ "$IMAGE_TAG" = "latest" ] || SOURCE_REF="v${IMAGE_TAG}"
      shift 2 ;;
    --dir) INSTALL_DIR="${2:?--dir 需要取值}"; shift 2 ;;
    --base-url) BASE_URL="${2:?--base-url 需要取值}"; shift 2 ;;
    --with-docs) WITH_DOCS=1; shift ;;
    --bind-public) BIND_PUBLIC=1; shift ;;
    --external-db) EXTERNAL_DB=1; shift ;;
    --force-env) FORCE_ENV=1; shift ;;
    --registry) IMAGE_REPO="${2:?--registry 需要取值}"; shift 2 ;;
    --build) BUILD=1; shift ;;
    --no-start) START=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "未知参数：$1（--help 查看可用选项）" ;;
  esac
done

# ------------------------------------------------------------------ 环境校验

require_docker() {
  command -v docker >/dev/null 2>&1 || die "未找到 docker。请先安装 Docker Engine 或 Docker Desktop。"
  docker info >/dev/null 2>&1 || die "docker 无法连接守护进程。请确认服务已启动，且当前用户有权限（或改用 sudo）。"

  if docker compose version >/dev/null 2>&1; then
    COMPOSE=(docker compose)
  elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE=(docker-compose)
    warn "使用 docker-compose v1。外部数据库覆盖层依赖 v2.24.4+ 的 !reset 语法，建议升级到 Docker Compose v2。"
  else
    die "未找到 Docker Compose。请安装 docker-compose-plugin。"
  fi

  if [ "$EXTERNAL_DB" -eq 1 ]; then
    local minor
    minor="$(${COMPOSE[*]} version --short 2>/dev/null | sed -n 's/^\([0-9]*\)\.\([0-9]*\).*/\2/p' | head -1)"
    if [ -n "${minor:-}" ] && [ "${minor:-0}" -lt 24 ]; then
      die "使用 --external-db 需要 Docker Compose v2.24 以上（覆盖层使用 !reset）。当前版本过低。"
    fi
  fi
}

# ------------------------------------------------------------------ 取值准备

random_hex() { od -An -tx1 -N "${1:-32}" /dev/urandom | tr -d ' \n'; }

# 管理员口令需要满足出厂策略：≥8 位、含大小写、数字与特殊字符。
random_admin_password() {
  local body
  body="$(head -c 9 /dev/urandom | base64 | tr -d '/+=' | cut -c1-9)"
  printf 'Nx%s%s@%s' "$(printf '%s' "$body" | cut -c1-4 | tr 'a-z' 'A-Z')" "$(printf '%s' "$body" | cut -c5-9)" "$(random_hex 2 | tr 'a-f' '059418')"
}

# 把脚本自身留一份在安装目录里，升级才是同一条命令：文档与结尾摘要都按
# 「cd 到安装目录后重跑」来写。管道执行时 $0 不是文件，这时跳过。
keep_installer() {
  [ -f "${0:-}" ] || return 0
  local dest="${INSTALL_DIR}/install.sh"
  # 用 inode 而不是字符串比较：脚本可能以相对路径执行，安装目录也可能是软链，
  # 拼出来的字面量不同但指向同一个文件，拷自己会报错。
  if [ "$0" -ef "$dest" ] 2>/dev/null; then return 0; fi
  if cp "$0" "$dest"; then
    chmod 700 "$dest" 2>/dev/null || true
  else
    warn "未能把安装脚本复制到 ${dest}，升级时需要重新下载。"
  fi
}

host_of() { printf '%s' "$1" | sed -e 's#^[a-zA-Z]*://##' -e 's#/.*##' -e 's#:.*##'; }

resolve_base_url() {
  if [ -n "$BASE_URL" ]; then return; fi
  if [ -t 0 ]; then
    printf '对外访问地址（issuer 与所有回调地址的根），例如 https://iam.example.com：'
    read -r BASE_URL || true
  fi
  if [ -z "$BASE_URL" ]; then
    BASE_URL="http://localhost:9080"
    warn "未提供 --base-url，回落到 ${BASE_URL}。该取值只适合本机验证：对外提供服务前必须改为真实域名，否则令牌 issuer 与回调地址会指向错误主机。"
  fi
  BASE_URL="${BASE_URL%/}"
}

# ------------------------------------------------------------------ 文件准备

fetch() {
  local url="$1" dest="$2"
  mkdir -p "$(dirname "$dest")"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --max-time 60 -o "$dest" "$url" || die "下载失败：$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T 60 -t 3 -O "$dest" "$url" || die "下载失败：$url"
  else
    die "需要 curl 或 wget 用于下载部署文件。"
  fi
  [ -s "$dest" ] || die "下载内容为空：$url"
}

fetch_json() {
  local url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 2 --max-time 30 -H "Accept: application/vnd.github+json" "$url" 2>/dev/null
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T 30 -t 2 -O - "$url" 2>/dev/null
  else
    return 1
  fi
}

# 未显式指定版本时解析「最新发布」的 git 引用。
# 先问 releases/latest：它会排除草稿与预发布，语义上等于最新的那个正式版。
# 没有建过 Release 就退回 /tags 的首条，GitHub 按提交时间倒序返回。
# 两者都拿不到（api.github.com 不可达，或仓库还没有任何标签）才落到 main 并告警。
resolve_source_ref() {
  [ -n "${SOURCE_REF}" ] && return 0
  local body tag=""
  for q in "releases/latest" "tags?per_page=1"; do
    body="$(fetch_json "https://api.github.com/repos/${REPO}/${q}" || true)"
    [ -z "$body" ] && continue
    if [ "$q" = "releases/latest" ]; then
      tag="$(printf '%s' "$body" | grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')"
    else
      tag="$(printf '%s' "$body" | grep -o '"name"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')"
    fi
    [ -n "$tag" ] && break
  done
  if [ -n "$tag" ]; then
    SOURCE_REF="$tag"
    log "跟随最近一次发布 ${SOURCE_REF}，镜像标签 ${IMAGE_TAG}"
  else
    SOURCE_REF="main"
    warn "解析不到最新发布标签（api.github.com 不可达，或仓库还没有发布过）。部署文件改用 ${SOURCE_REF}，镜像仍拉 ${IMAGE_TAG}。要精确锁定一次发布，加 --version <ver>。"
  fi
}

# --build 需要完整源码：compose 的 build 上下文指向仓库内的 server/ console/ 与根目录。
fetch_source() {
  command -v git >/dev/null 2>&1 || die "--build 需要 git。或者先发布镜像，再用默认的拉取模式。"
  resolve_source_ref
  log "检出源码 ${SOURCE_REF}"
  git clone --depth 1 --branch "${SOURCE_REF}" "https://github.com/${REPO}.git" "${INSTALL_DIR}/src" \
    || die "检出失败，确认引用 ${SOURCE_REF} 存在"
  COMPOSE_DIR="${INSTALL_DIR}/src/deploy"
}

download_deployment_files() {
  resolve_source_ref
  local base="https://raw.githubusercontent.com/${REPO}/${SOURCE_REF}/deploy"
  log "获取部署文件（${REPO} @ ${SOURCE_REF}）"
  fetch "${base}/docker-compose.yml" "${INSTALL_DIR}/docker-compose.yml"
  fetch "${base}/.env.example" "${INSTALL_DIR}/.env.example"
  fetch "${base}/nginx/nexusiam.conf" "${INSTALL_DIR}/nginx/nexusiam.conf"
  fetch "${base}/nginx/proxy-common.inc" "${INSTALL_DIR}/nginx/proxy-common.inc"
  mkdir -p "${INSTALL_DIR}/nginx/certs"
  : > "${INSTALL_DIR}/nginx/certs/.gitkeep"
  if [ "$EXTERNAL_DB" -eq 1 ]; then
    fetch "${base}/docker-compose-external-db.yml" "${INSTALL_DIR}/docker-compose-external-db.yml"
  fi
  # 配置内容自检交给后面的 pull：拉取式部署没有源码树，在这里校验 build 上下文没有意义。
}

write_env() {
  local env_file="${COMPOSE_DIR}/.env"
  if [ -f "$env_file" ] && [ "$FORCE_ENV" -eq 0 ]; then
    log "沿用已存在的 ${env_file}（--force-env 可覆盖）"
    return
  fi
  [ -f "$env_file" ] && warn "--force-env 将覆盖既有 .env：原主密钥与口令会被替换，已入库的加密数据将无法解密。"

  local master_key root_password admin_password rp_id
  master_key="$(random_hex 32)"
  root_password="$(random_hex 12)"
  admin_password="$(random_admin_password)"
  rp_id="$(host_of "$BASE_URL")"

  umask 077
  sed \
    -e "s#^SERVER_IMAGE=.*#SERVER_IMAGE=${IMAGE_REPO}/nexusiam-server:${IMAGE_TAG}#" \
    -e "s#^CONSOLE_IMAGE=.*#CONSOLE_IMAGE=${IMAGE_REPO}/nexusiam-console:${IMAGE_TAG}#" \
    -e "s#^DOCS_IMAGE=.*#DOCS_IMAGE=${IMAGE_REPO}/nexusiam-docs:${IMAGE_TAG}#" \
    -e "s#^MYSQL_ROOT_PASSWORD=.*#MYSQL_ROOT_PASSWORD=${root_password}#" \
    -e "s#^NEXUSIAM_MASTER_KEY=.*#NEXUSIAM_MASTER_KEY=${master_key}#" \
    -e "s#^NEXUSIAM_BASE_URL=.*#NEXUSIAM_BASE_URL=${BASE_URL}#" \
    -e "s#^FRONTEND_LOGIN_URL=.*#FRONTEND_LOGIN_URL=${BASE_URL}/login#" \
    -e "s#^FRONTEND_CONSOLE_URL=.*#FRONTEND_CONSOLE_URL=${BASE_URL}/dashboard#" \
    -e "s#^CORS_ALLOWED_ORIGINS=.*#CORS_ALLOWED_ORIGINS=${BASE_URL}#" \
    -e "s#^WEBAUTHN_RP_ID=.*#WEBAUTHN_RP_ID=${rp_id}#" \
    -e "s#^BOOTSTRAP_ADMIN_PASSWORD=.*#BOOTSTRAP_ADMIN_PASSWORD=${admin_password}#" \
    -e "s#^HTTP_BIND=.*#HTTP_BIND=$( [ "$BIND_PUBLIC" -eq 1 ] && echo 0.0.0.0 || echo 127.0.0.1 )#" \
    -e "s#^SPRING_PROFILES_ACTIVE=.*#SPRING_PROFILES_ACTIVE=prod#" \
    -e "s#^SESSION_COOKIE_SECURE=.*#SESSION_COOKIE_SECURE=$( case "$BASE_URL" in https://*) echo true ;; *) echo false ;; esac )#" \
    "${COMPOSE_DIR}/.env.example" > "$env_file"
  chmod 600 "$env_file"

  printf '%s' "$admin_password" > "${COMPOSE_DIR}/.bootstrap-admin-password"
  chmod 600 "${COMPOSE_DIR}/.bootstrap-admin-password"

  log "已生成 ${env_file}（权限 600）"
  log "主密钥、数据库口令与管理员口令已随机生成；管理员口令同时存于 .bootstrap-admin-password"
}

# ------------------------------------------------------------------ 启动

compose() {
  local args=(-f "${COMPOSE_DIR}/docker-compose.yml")
  [ "$EXTERNAL_DB" -eq 1 ] && args+=(-f "${COMPOSE_DIR}/docker-compose-external-db.yml")
  [ "$WITH_DOCS" -eq 1 ] && args+=(--profile docs)
  ( cd "$COMPOSE_DIR" && "${COMPOSE[@]}" "${args[@]}" "$@" )
}

wait_healthy() {
  local url="${BASE_URL}/" i
  log "等待网关就绪"
  for i in $(seq 1 60); do
    if command -v curl >/dev/null 2>&1; then
      curl -fsS -o /dev/null --max-time 5 "$url" 2>/dev/null && return 0
    else
      wget -q -T 5 -O /dev/null "$url" 2>/dev/null && return 0
    fi
    sleep 5
  done
  warn "网关在 5 分钟内未就绪。用 docker logs nexusiam-gateway 与 docker logs nexusiam-server 查看原因。"
  return 1
}

summary() {
  local host
  host="$(host_of "$BASE_URL")"
  cat <<EOF

NexusIAM 部署完成（镜像标签 ${IMAGE_TAG}，部署文件 ${SOURCE_REF}）。

  控制台与登录页   ${BASE_URL}
  管理员账号       admin
  初始口令         见 ${INSTALL_DIR}/.bootstrap-admin-password（首次登录要求修改）

  安装目录         ${INSTALL_DIR}
  配置文件         ${INSTALL_DIR}/.env
  数据卷           nexusiam-mysql-data / nexusiam-redis-data / nexusiam-data

常用命令（在 ${INSTALL_DIR} 下执行）：

  docker compose logs -f server     查看后端日志
  docker compose ps                 查看服务状态
  docker compose pull && docker compose up -d    升级镜像（部署文件不变）
  bash install.sh --base-url ${BASE_URL}         升级镜像与部署文件，沿用现有 .env
  docker compose down               停止（保留数据）

必须知道的两件事：

  1. ${INSTALL_DIR}/.env 里的 NEXUSIAM_MASTER_KEY 是字段加密主密钥。
     它丢失即等于所有加密数据永久失效，请把它备份到与数据库不同的权限域。
  2. 首次登录必须修改 admin 口令。在完成修改之前不要把实例暴露到公网。
EOF
}

# ------------------------------------------------------------------ 主流程

require_docker
resolve_base_url
log "安装目录 ${INSTALL_DIR}"
mkdir -p "$INSTALL_DIR"
keep_installer
COMPOSE_DIR="${INSTALL_DIR}"
if [ "$BUILD" -eq 1 ]; then fetch_source; else download_deployment_files; fi
write_env

if [ "$START" -eq 0 ]; then
  log "已按 --no-start 跳过拉取与启动。进入 ${INSTALL_DIR} 后执行 docker compose up -d。"
  exit 0
fi

if [ "$BUILD" -eq 1 ]; then
  log "本地构建镜像（官方镜像尚未发布时的兜底路径，耗时取决于机器与网络）"
  compose build
else
  log "拉取镜像"
  compose pull
fi

log "启动服务"
compose up -d

wait_healthy || true
summary
