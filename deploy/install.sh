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
# 实例前缀：同机并存第二套时区分容器名与 compose 项目名。
INSTANCE="${NEXUSIAM_INSTANCE:-nexusiam}"
# 端口优先用显式参数：独立一行写的 HTTP_PORT=xxx 没有 export，子进程看不到，
# 脚本会静默按默认值检查，用户以为换了端口其实没有。
PORT_HTTP="${HTTP_PORT:-}"
PORT_SERVER="${SERVER_PORT:-}"
PORT_DOCS="${DOCS_PORT:-}"
# 直接用脚本所在目录的部署文件，不联网。国内服务器访问 raw.githubusercontent.com
# 普遍超时，而用户此时往往就在源码克隆里，联网下载纯属多余。
LOCAL_FILES=0
WITH_DOCS=0
BIND_LOOPBACK=0
EXTERNAL_DB=0
WITH_DEMO=0
BASE_URL=""
FORCE_ENV=0
BUILD=0
START=1
CHECK_ONLY=0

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
  --instance <name>   实例前缀（默认 nexusiam）。同机并存第二套时用它区分容器名与数据卷归属
  --http-port <port>  网关对外端口（模板默认 9080）。同机第二套必须换
  --server-port <port> 后端直连端口（模板默认 9081）。同机第二套必须换
  --docs-port <port>  文档站端口（模板默认 9082）。同机第二套必须换
  --local             使用脚本所在目录的部署文件，不联网下载。
                      在源码克隆的 deploy/ 里运行时首选；raw 域名不可达时，
                      这也是不依赖任何镜像源就能装上的办法
  --base-url <url>    对外访问地址，例如 https://iam.example.com
  --registry <repo>   镜像仓库前缀（默认 devloom0，即 Docker Hub）。
                      组件名固定为 nexusiam-server / -console / -docs，此处只给前缀：
                      --registry registry.cn-hangzhou.aliyuncs.com/devloom 走自建仓库
  --build             官方镜像尚不可用时，检出源码在本地构建后启动
  --with-docs         同时部署本地文档站容器
  --with-demo         播种演示组织/用户/用户组/应用，口令随机生成并写入 .demo-password
  --bind-loopback     网关只绑 127.0.0.1，由宿主机的反向代理或负载均衡对外并提供 TLS
  --bind-public       兼容旧文档的空操作：默认已是 0.0.0.0
  --external-db       不启动 MySQL 与 Redis，改为使用外部实例
  --force-env         覆盖已存在的 .env（会丢失既有口令与主密钥，慎用）
  --no-start          只准备文件与配置，不拉取镜像、不启动
  --check             不做安装，只对已部署的实例跑一遍自检并退出
  -h, --help          显示本帮助

未提供 --base-url 时，脚本会尝试交互询问；非交互环境下回落到
http://localhost:9080 并给出告警，该取值仅适合本机验证，不适合对外提供服务。

--check 读取安装目录 .env 里的 NEXUSIAM_BASE_URL（或用 --base-url 指定），逐项校验
网关可达、发现文档 issuer 一致、JWKS 有可用公钥、管理端点未从外部匿名可读、后端
容器在跑。任一项不通过时退出码为 1，可直接用于部署后的验收。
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
    --http-port) PORT_HTTP="${2:?--http-port 需要取值}"
                 case "$PORT_HTTP" in
                   *[!0-9]*) die "--http-port 必须是数字：$PORT_HTTP" ;;
                 esac
                 shift 2 ;;
    --server-port) PORT_SERVER="${2:?--server-port 需要取值}"
                   case "$PORT_SERVER" in
                     *[!0-9]*) die "--server-port 必须是数字：$PORT_SERVER" ;;
                   esac
                   shift 2 ;;
    --docs-port) PORT_DOCS="${2:?--docs-port 需要取值}"
                 case "$PORT_DOCS" in
                   *[!0-9]*) die "--docs-port 必须是数字：$PORT_DOCS" ;;
                 esac
                 shift 2 ;;
    --instance) INSTANCE="${2:?--instance 需要取值}"
                case "$INSTANCE" in
                  *[!a-z0-9-]*) die "--instance 只允许小写字母、数字与连字符：$INSTANCE" ;;
                esac
                shift 2 ;;
    --base-url) BASE_URL="${2:?--base-url 需要取值}"; shift 2 ;;
    --with-docs) WITH_DOCS=1; shift ;;
    --with-demo) WITH_DEMO=1; shift ;;
    --bind-public) BIND_LOOPBACK=0; shift ;;
    --bind-loopback) BIND_LOOPBACK=1; shift ;;
    --external-db) EXTERNAL_DB=1; shift ;;
    --force-env) FORCE_ENV=1; shift ;;
    --registry) IMAGE_REPO="${2:?--registry 需要取值}"; shift 2 ;;
    --build) BUILD=1; shift ;;
    --no-start) START=0; shift ;;
    --local) LOCAL_FILES=1; shift ;;
    --check) CHECK_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "未知参数：$1（--help 查看可用选项）" ;;
  esac
done

# ------------------------------------------------------------------ 环境校验

# 容器运行时：优先 docker，没有 docker 时回落 podman（RHEL/Fedora 默认装
# podman）。只有 docker 的机器上行为与此前完全一致。RUNTIME 供 ps 检查用，
# COMPOSE 是实际执行的 compose 命令数组。
RUNTIME=""
COMPOSE=()

require_docker() {
  if command -v docker >/dev/null 2>&1; then
    RUNTIME="docker"
    docker info >/dev/null 2>&1 || die "docker 无法连接守护进程。请确认服务已启动，且当前用户有权限（或改用 sudo）。"
  elif command -v podman >/dev/null 2>&1; then
    RUNTIME="podman"
    podman info >/dev/null 2>&1 || die "podman 无法运行。请确认 podman 已正确安装（rootless 时检查 /etc/subuid、/etc/subgid）。"
  else
    die "未找到 docker 或 podman。请先安装 Docker Engine / Docker Desktop，或 podman。"
  fi

  if [ "$RUNTIME" = "docker" ] && docker compose version >/dev/null 2>&1; then
    COMPOSE=(docker compose)
  elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE=(docker-compose)
    warn "使用 docker-compose v1。外部数据库覆盖层依赖 v2.24.4+ 的 !reset 语法，建议升级到 Docker Compose v2。"
  elif [ "$RUNTIME" = "podman" ] && podman compose version >/dev/null 2>&1; then
    # podman compose 是对已装 compose provider 的转发，语义随 provider 而定
    COMPOSE=(podman compose)
  elif command -v podman-compose >/dev/null 2>&1; then
    COMPOSE=(podman-compose)
    # podman-compose 对 !reset 的支持与 Docker Compose v2 不同：
    # --external-db 的覆盖层依赖它，必须明确告警而不是静默继续。
    warn "使用 podman-compose。它对 Compose !reset 标签的支持与 Docker Compose v2 不同；--external-db 的覆盖层依赖 !reset，合并结果可能与预期不一致，建议改用 podman compose（配 docker-compose provider）或 Docker Compose v2。"
  else
    die "未找到 Compose。请安装 docker-compose-plugin，或 podman-compose / podman compose 的 provider。"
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

# ------------------------------------------------------------------ 前置检查

env_value_of() {
  # 从已生成的 .env 里读一个键。文件不存在或没有该键时输出空，不报错。
  local key="$1" file="${INSTALL_DIR}/.env"
  [ -f "$file" ] || return 0
  sed -n "s#^${key}=##p" "$file" | tail -1
}

port_listening() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | grep -qE "[:.]${port}[[:space:]]"
    return $?
  fi
  if command -v netstat >/dev/null 2>&1; then
    netstat -ltn 2>/dev/null | grep -qE "[:.]${port}[[:space:]]"
    return $?
  fi
  # 两个工具都没有时判为「未占用」：宁可漏报，也不要在缺工具的机器上拦住安装。
  return 1
}

stack_running() { "$RUNTIME" ps --format '{{.Names}}' 2>/dev/null | grep -q "^${INSTANCE}-gateway$"; }

# 容器名在宿主机上全局唯一，与项目名无关。第二套沿用默认前缀时即使端口已经换开，
# docker 仍会在 create 阶段报 name already in use，因此提前判掉。
name_taken() { "$RUNTIME" ps -a --format '{{.Names}}' 2>/dev/null | grep -q "^${INSTANCE}-gateway$"; }

# 安装前把「失败得最难看懂」的几件事先问掉：端口冲突表现为 nginx bind 失败，
# 磁盘写满表现为 MySQL 中途退出，内存不足表现为容器反复被 OOM kill——
# 这三类报错都不会指向真实原因。
preflight() {
  local http_port docs_port free_kb mem_kb
  # 取值优先级：命令行参数 > 已存在的 .env > 环境变量 > 出厂默认
  http_port="${PORT_HTTP:-$(env_value_of HTTP_PORT)}"
  http_port="${http_port:-${HTTP_PORT:-9080}}"
  docs_port="${PORT_DOCS:-$(env_value_of DOCS_PORT)}"
  docs_port="${docs_port:-${DOCS_PORT:-9082}}"
  server_port="${PORT_SERVER:-$(env_value_of SERVER_PORT)}"
  server_port="${server_port:-${SERVER_PORT:-9081}}"

  if [ "$INSTANCE" != "nexusiam" ] && name_taken; then
    die "已存在名为 ${INSTANCE}-gateway 的容器（可能处于停止状态）。换前缀，或先执行 ${RUNTIME} rm ${INSTANCE}-gateway。"
  fi

  if stack_running; then
    # 网关已在监听说明这是升级：compose 会原地重建容器，端口占用不是错误。
    log "检测到 nexusiam-gateway 正在运行，按升级处理，跳过端口检查"
  else
    if port_listening "$http_port"; then
      die "端口 ${http_port} 已被占用，网关起不来。换端口用 HTTP_PORT=9180 bash install.sh ...，或先停掉占用者：ss -ltnp | grep :${http_port}"
    fi
    # 后端直连端口同样要判：模板默认 9081 与生产实例相同，同机第二套不改必撞。
  if port_listening "$server_port"; then
    die "端口 ${server_port} 已被占用，后端直连端口起不来。同机第二套请用 --server-port 换一个，例如 --server-port 10081。"
  fi

  if [ "$WITH_DOCS" -eq 1 ] && port_listening "$docs_port"; then
      die "端口 ${docs_port} 已被占用，文档站起不来。换端口用 DOCS_PORT=9182 ...，或去掉 --with-docs 改读公共文档站。"
    fi
  fi

  free_kb="$(df -Pk "${INSTALL_DIR}" 2>/dev/null | awk 'NR == 2 {print $4}')"
  if [ -n "${free_kb:-}" ] && [ "${free_kb}" -lt 4194304 ]; then
    warn "${INSTALL_DIR} 所在分区可用空间约 $((free_kb / 1048576)) GB。镜像、数据库与日志合计通常需要 4 GB 以上；空间不足会让 MySQL 在写入中途失败，而不是在启动时报错。"
  fi

  mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null)"
  if [ -n "${mem_kb:-}" ] && [ "${mem_kb}" -lt 2097152 ]; then
    warn "物理内存不足 2 GB。后端按 mem_limit 起 JVM，MySQL 与 Redis 还要各自的空间，低配机器上更稳的做法是用 --external-db 指向已有实例。"
  fi

  case "$(uname -m)" in
    x86_64 | aarch64 | arm64) : ;;
    *) warn "当前架构 $(uname -m) 不在官方镜像的构建目标内（linux/amd64、linux/arm64）。拉取失败时用 --build 本地构建。" ;;
  esac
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
  # 两个来源都只读 tag_name，且都必须「最新在前」：
  #   /releases/latest      官方语义即最新正式版，自动排除草稿与预发布
  #   /releases?per_page=1  按创建时间倒序，首条就是最近一次发布
  # 不再使用 /tags —— 它不保证按版本或提交时间倒序，实测会把最旧的标签排在第一位，
  # 于是解析出一个陈旧发布：拿旧 compose 配新镜像比退回 main 更危险。
  for q in "releases/latest" "releases?per_page=1"; do
    body="$(fetch_json "https://api.github.com/repos/${REPO}/${q}" || true)"
    [ -z "$body" ] && continue
    tag="$(printf '%s' "$body" | grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')"
    [ -n "$tag" ] && break
  done
  if [ -n "$tag" ]; then
    SOURCE_REF="$tag"
    log "跟随最近一次发布 ${SOURCE_REF}，镜像标签 ${IMAGE_TAG}"
  else
    SOURCE_REF="main"
    warn "解析不到最新发布标签（api.github.com 不可达，或仓库还没有发布过）。部署文件改用 ${SOURCE_REF}，镜像仍拉 ${IMAGE_TAG}。要精确锁定一次发布，加 --version <ver>；在源码克隆里运行则加 --local，完全不联网。"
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

use_local_files() {
  local src dest
  src="$(cd "$(dirname "$0")" && pwd)"
  [ -f "${src}/docker-compose.yml" ] \
    || die "--local 需要在包含 docker-compose.yml 的目录旁运行（通常是源码克隆的 deploy/）；$src 里没有该文件"
  SOURCE_REF="local"
  log "使用本地部署文件（${src}）"
  mkdir -p "${INSTALL_DIR}/nginx/certs"
  : > "${INSTALL_DIR}/nginx/certs/.gitkeep"
  if [ "$src" = "$INSTALL_DIR" ]; then
    # 安装目录就是源目录：文件已就位，不自我复制
    [ -f "${INSTALL_DIR}/.env.example" ] || die "本地缺少 .env.example，无法生成 .env"
    return 0
  fi
  for dest in docker-compose.yml .env.example nginx/nexusiam.conf nginx/proxy-common.inc; do
    [ -f "${src}/${dest}" ] || die "本地缺少 ${dest}"
    cp "${src}/${dest}" "${INSTALL_DIR}/${dest}"
  done
  if [ "$EXTERNAL_DB" -eq 1 ]; then
    [ -f "${src}/docker-compose-external-db.yml" ] || die "本地缺少 docker-compose-external-db.yml"
    cp "${src}/docker-compose-external-db.yml" "${INSTALL_DIR}/"
  fi
}

download_deployment_files() {
  if [ "$LOCAL_FILES" -eq 1 ]; then use_local_files; return; fi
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
    if [ "$WITH_DEMO" -eq 1 ] && ! grep -q '^BOOTSTRAP_DEMO_DATA=true' "$env_file"; then
      warn "已沿用现有 .env，--with-demo 没有生效：演示开关不在里面。要么手工把 BOOTSTRAP_DEMO_DATA 置 true 并填 BOOTSTRAP_DEMO_PASSWORD 后重启 server，要么用 --force-env 重新生成（会替换主密钥与全部口令，仅限还没有真实数据的实例）。"
    fi
    return
  fi
  [ -f "$env_file" ] && warn "--force-env 将覆盖既有 .env：原主密钥与口令会被替换，已入库的加密数据将无法解密。"

  local master_key root_password admin_password demo_password rp_id
  master_key="$(random_hex 32)"
  root_password="$(random_hex 12)"
  admin_password="$(random_admin_password)"
  # 不给出厂演示口令：演示账号的口令同样是随机生成，只落进 600 权限的文件。
  demo_password=""
  [ "$WITH_DEMO" -eq 1 ] && demo_password="$(random_admin_password)"
  rp_id="$(host_of "$BASE_URL")"

  umask 077
  sed \
    -e "s#^NEXUSIAM_INSTANCE=.*#NEXUSIAM_INSTANCE=${INSTANCE}#" \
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
    -e "s#^BOOTSTRAP_DEMO_DATA=.*#BOOTSTRAP_DEMO_DATA=$( [ "$WITH_DEMO" -eq 1 ] && echo true || echo false )#" \
    -e "s#^BOOTSTRAP_DEMO_PASSWORD=.*#BOOTSTRAP_DEMO_PASSWORD=${demo_password}#" \
    -e "s#^HTTP_BIND=.*#HTTP_BIND=$( [ "$BIND_LOOPBACK" -eq 1 ] && echo 127.0.0.1 || echo 0.0.0.0 )#" \
    -e "s#^SPRING_PROFILES_ACTIVE=.*#SPRING_PROFILES_ACTIVE=prod#" \
    -e "s#^SESSION_COOKIE_SECURE=.*#SESSION_COOKIE_SECURE=$( case "$BASE_URL" in https://*) echo true ;; *) echo false ;; esac )#" \
    "${COMPOSE_DIR}/.env.example" > "$env_file"
  # 前置检查按环境变量判定端口占用，落盘也必须用同一取值，否则检查通过而 .env 仍是
  # 模板默认值，compose 起容器时才撞车。只在显式指定时覆盖。
  [ -n "$PORT_HTTP" ] && sed -i "s#^HTTP_PORT=.*#HTTP_PORT=${PORT_HTTP}#" "$env_file"
  [ -n "$PORT_SERVER" ] && sed -i "s#^SERVER_PORT=.*#SERVER_PORT=${PORT_SERVER}#" "$env_file"
  [ -n "$PORT_DOCS" ] && sed -i "s#^DOCS_PORT=.*#DOCS_PORT=${PORT_DOCS}#" "$env_file"
  chmod 600 "$env_file"

  printf '%s' "$admin_password" > "${COMPOSE_DIR}/.bootstrap-admin-password"
  chmod 600 "${COMPOSE_DIR}/.bootstrap-admin-password"
  if [ -n "$demo_password" ]; then
    printf '%s' "$demo_password" > "${COMPOSE_DIR}/.demo-password"
    chmod 600 "${COMPOSE_DIR}/.demo-password"
  fi

  log "已生成 ${env_file}（权限 600）"
  log "主密钥、数据库口令与管理员口令已随机生成；管理员口令同时存于 .bootstrap-admin-password"
}

# ------------------------------------------------------------------ 部署自检

resolve_check_base_url() {
  local from_env
  from_env="$(env_value_of NEXUSIAM_BASE_URL)"
  if [ -n "$from_env" ]; then
    BASE_URL="${from_env%/}"
    return
  fi
  [ -n "$BASE_URL" ] || die "确定不了访问地址：${INSTALL_DIR}/.env 里没有 NEXUSIAM_BASE_URL，请加 --base-url <url>。"
  BASE_URL="${BASE_URL%/}"
}

CHECK_FAIL=0

check_line() {
  # 用法：check_line <说明> <0 表示通过> <取值或提示>
  local label="$1" ok="$2" detail="$3"
  if [ "$ok" = "0" ]; then
    printf '  \033[32mOK  \033[0m %s  %s\n' "$label" "$detail"
  else
    printf '  \033[31mFAIL\033[0m %s  %s\n' "$label" "$detail"
    CHECK_FAIL=1
  fi
}

self_check() {
  local code issuer keys
  CHECK_FAIL=0
  log "部署自检 ${BASE_URL}"

  code="$(curl -s -o /dev/null -w '%{http_code}' -m 10 "${BASE_URL}/" 2>/dev/null || true)"
  check_line "网关可达" "$([ "$code" = "200" ] && echo 0 || echo 1)" "HTTP ${code:-000}"

  # issuer 与访问地址不一致是最常见的一类故障：令牌能签发，但下游应用一律校验失败。
  issuer="$(curl -s -m 10 "${BASE_URL}/.well-known/openid-configuration" 2>/dev/null \
    | sed -n 's/.*"issuer"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' || true)"
  if [ -n "$issuer" ] && [ "${issuer%/}" = "${BASE_URL}" ]; then
    check_line "发现文档 issuer 一致" 0 "$issuer"
  else
    check_line "发现文档 issuer 一致" 1 "期望 ${BASE_URL}，实际 ${issuer:-未取到}；issuer 取自 nexusiam.issuer 并回落 nexusiam.base-url，与代理头无关，核对 .env 这两项即可"
  fi

  keys="$(curl -s -m 10 "${BASE_URL}/oauth2/jwks" 2>/dev/null | grep -c '"kid"' || true)"
  check_line "签名公钥可取" "$([ "${keys:-0}" -gt 0 ] && echo 0 || echo 1)" "${keys:-0} 把密钥"

  code="$(curl -s -o /dev/null -w '%{http_code}' -m 10 "${BASE_URL}/actuator/env" 2>/dev/null || true)"
  case "$code" in
    401 | 403 | 404) check_line "管理端点未外泄" 0 "HTTP ${code:-000}" ;;
    000) check_line "管理端点未外泄" 1 "请求失败，无法判定" ;;
    200) check_line "管理端点未外泄" 1 "HTTP 200：/actuator/env 可匿名读取，收紧 management 暴露面" ;;
    *) check_line "管理端点未外泄" 1 "HTTP ${code:-000}：非预期的响应码" ;;
  esac

  if "$RUNTIME" ps --format '{{.Names}}' 2>/dev/null | grep -q '^nexusiam-server$'; then
    check_line "后端容器在跑" 0 "nexusiam-server"
  else
    check_line "后端容器在跑" 1 "未找到 nexusiam-server；看 ${RUNTIME} logs nexusiam-server"
  fi

  if [ "$CHECK_FAIL" -eq 0 ]; then
    log "自检全部通过"
  else
    warn "自检有未通过项，按上面的提示逐条处理。"
  fi
  return "$CHECK_FAIL"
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
  warn "网关在 5 分钟内未就绪。用 ${RUNTIME} logs nexusiam-gateway 与 ${RUNTIME} logs nexusiam-server 查看原因。"
  return 1
}

summary() {
  local host
  host="$(host_of "$BASE_URL")"
  cat <<EOF

NexusIAM 部署完成（镜像标签 ${IMAGE_TAG}，部署文件 ${SOURCE_REF}）。

  控制台与登录页   ${BASE_URL}
  网关绑定         $( [ "$BIND_LOOPBACK" -eq 1 ] && echo '127.0.0.1（仅本机，需自行加反向代理）' || echo '0.0.0.0（对外可达，但本容器只 listen 80，是明文 HTTP）' )
  管理员账号       admin
  初始口令         见 ${INSTALL_DIR}/.bootstrap-admin-password（首次登录要求修改）

  安装目录         ${INSTALL_DIR}
  配置文件         ${INSTALL_DIR}/.env
  数据卷           nexusiam-mysql-data / nexusiam-redis-data / nexusiam-data
  演示账号         $( [ "$WITH_DEMO" -eq 1 ] && echo "demo.* 共 6 个，口令见 ${INSTALL_DIR}/.demo-password" || echo "未启用（评估时可加 --with-demo）" )

常用命令（在 ${INSTALL_DIR} 下执行）：

  bash install.sh --check           重跑部署自检
  ${COMPOSE[*]} logs -f server     查看后端日志
  ${COMPOSE[*]} ps                 查看服务状态
  ${COMPOSE[*]} pull && ${COMPOSE[*]} up -d    升级镜像（部署文件不变）
  bash install.sh --base-url ${BASE_URL}         升级镜像与部署文件，沿用现有 .env
  ${COMPOSE[*]} down               停止（保留数据）

必须知道的两件事：

  1. ${INSTALL_DIR}/.env 里的 NEXUSIAM_MASTER_KEY 是字段加密主密钥。
     它丢失即等于所有加密数据永久失效，请把它备份到与数据库不同的权限域。
  2. 网关默认已绑定 0.0.0.0，即安装完成那一刻实例就是公网可达的，而本容器只提供明文
     HTTP。请先改 admin 口令（首登已强制改密），再补 TLS，二选一：由云负载均衡终结
     https 后回源到 HTTP_PORT 指向的端口（默认 9080）；或启用 nginx/nexusiam.conf 里
     注释的 443 server 块并把证书放进 nginx/certs/。宿主机已有前置 nginx 时改用
     --bind-loopback 重跑，把网关收回 127.0.0.1 由那一层对外。
EOF
}

# ------------------------------------------------------------------ 主流程

require_docker

if [ "$CHECK_ONLY" -eq 1 ]; then
  COMPOSE_DIR="${INSTALL_DIR}"
  resolve_check_base_url
  self_check
  exit $?
fi

resolve_base_url
log "安装目录 ${INSTALL_DIR}（实例 ${INSTANCE}）"
mkdir -p "$INSTALL_DIR"
keep_installer
COMPOSE_DIR="${INSTALL_DIR}"
preflight
if [ "$BUILD" -eq 1 ]; then fetch_source; else download_deployment_files; fi
write_env

if [ "$START" -eq 0 ]; then
  log "已按 --no-start 跳过拉取与启动。进入 ${INSTALL_DIR} 后执行 ${COMPOSE[*]} up -d。"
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
self_check || true
summary
