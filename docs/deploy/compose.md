# Docker Compose 部署

仓库提供三份 compose 文件，按场景组合使用。

| 文件 | 用途 |
| --- | --- |
| `deploy/docker-compose.yml` | 完整栈：MySQL、Redis、server、console、gateway，以及可选的 docs |
| `deploy/docker-compose-infra.yml` | 只起 MySQL 与 Redis，供本地开发连 |
| `deploy/docker-compose-external-db.yml` | 覆盖层，让完整栈改用外部数据库 |

首次部署推荐用[安装脚本](../deploy/install-script.md)，它会代做主密钥生成、口令生成与地址对齐。本页说明底层文件与取值。

## 镜像来源

三个应用镜像发布在 Docker Hub，公开仓库匿名即可拉取，不需要本地构建。`.env` 默认标签是 `latest`，跟随最近一次发布，升级时不必改这份文件：

```text
devloom0/nexusiam-server:latest
devloom0/nexusiam-console:latest
devloom0/nexusiam-docs:latest      # 仅启用 docs profile 时
```

每次发布除 `latest` 外还会打上与 git 标签同名的数字标签，需要固定版本时直接替换标签即可：

```properties
SERVER_IMAGE=devloom0/nexusiam-server:1.0.6
CONSOLE_IMAGE=devloom0/nexusiam-console:1.0.6
DOCS_IMAGE=devloom0/nexusiam-docs:1.0.6
```

`latest` 的取值只在 `docker compose pull` 时重新解析。本地已有该标签时单跑 `up -d` 不会联网比对，升级看起来"没生效"正是这个原因。长期运行的实例建议固定数字标签，理由见[脚本部署](../deploy/install-script.md)的升级一节。

换组织命名空间（例如建成 `nexusiam`）或改用自建仓库时，改 `.env` 的
`SERVER_IMAGE` / `CONSOLE_IMAGE` / `DOCS_IMAGE` 前缀即可，组件名 `nexusiam-<组件>` 保持不变。
网关用原生 `nginx:1.27-alpine` 加挂载配置，不发布镜像。

```bash
docker compose pull            # 拉官方镜像（latest 也在这一步才更新）
docker compose up -d           # 镜像已存在，不会触发构建
```

改成本地构建时用 `up -d --build`。此时 compose 的 build 上下文指向仓库内的 `server/`、`console/` 与根目录，必须在源码树里执行。

> [!WARNING]
> `server`、`console`、`docs` 三个服务同时带 `image:` 和 `build:`，因此 `up -d` 到底做什么取决于本地镜像与 registry 是否可得：
>
> | 条件 | 行为 |
> | --- | --- |
> | 本地已有该镜像 | 直接使用，既不拉取也不构建 |
> | 本地没有，registry 能拉到 | 拉取 |
> | 本地没有，registry 拉不到（命名空间不存在、无网络、需要登录） | **静默转为源码构建** |
> | 显式 `--build` | 无条件构建 |
>
> 需要留意的是第三行：构建不会报错，它会跑十几分钟，然后产出一个**标签与官方相同、内容由本机编译**的镜像，此后不带 `pull` 的 `up -d` 会一直复用它。历史上就发生过一次：v1.0.0 的默认命名空间 `nexusiam/` 从未发布过镜像，拉取必然失败，于是所有人都在本地构建；换成 `devloom0/` 之后同一条命令变成直接拉取。
>
> 部署固定按 `pull` → `up -d` 的顺序执行。确认镜像来源：`docker inspect --format='{{.RepoDigests}}' nexusiam-server`，输出里有 `@sha256:` 才是从 registry 拉下来的，空值说明是本机构建。
部署固定按 `pull` → `up -d` 的顺序执行；确认镜像来源用 `docker inspect --format='{{.RepoDigests}}' nexusiam-server`，输出里有 `@sha256:` 才是从仓库拉下来的。

## 完整栈

```bash
cd deploy
cp .env.example .env
docker compose -f docker-compose.yml pull
docker compose -f docker-compose.yml up -d
```

### 同机多实例

`NEXUSIAM_INSTANCE` 决定 compose 项目名与容器名前缀（默认 `nexusiam`）。同机并存第二套
时改它，并同步改 `HTTP_PORT` / `DOCS_PORT`；数据卷与网络由 compose 按项目名自动隔离。
安装脚本对应参数是 `--instance`，细节见[脚本部署](install-script.md)的同机第二套一节。

### 端口与暴露范围

| 服务 | 宿主端口 | 绑定 | 可配项 |
| --- | --- | --- | --- |
| gateway | `HTTP_PORT`（9080） | 默认 `0.0.0.0`（所有网卡） | `HTTP_BIND` |
| server | `SERVER_PORT`（9081） | 固定 `127.0.0.1` | 无（刻意不提供） |
| docs | `DOCS_PORT`（9082） | 默认所有网卡 | `DOCS_BIND` |
| mysql / redis | 不发布 | 仅容器网络内可达 | 无 |

网关默认绑 `0.0.0.0`，即 `docker compose up -d` 完成的那一刻实例就是外部可达的。这是一次刻意放宽的默认值：目的是降低首次部署的门槛，装完就能访问，不必先搭一层 nginx；代价是 TLS 的责任显式交给部署方。容器内的 nginx 只 `listen 80`（`deploy/nginx/nexusiam.conf`），compose 也不映射 443——容器内没有 443 监听，映射了只会得到一条连接被拒的无效映射——因此新默认形态是明文 HTTP 直接对外，不是加密入口。

新装完即可访问，但必须二选一补上 TLS：由云负载均衡终结 HTTPS 后回源到 `${HTTP_PORT}`，或启用 `nginx/nexusiam.conf` 里注释的 443 server 块、把证书放进 `deploy/nginx/certs/` 并自行补一条 443 端口映射。`SESSION_COOKIE_SECURE`（默认 `false`）跟着 TLS 落点走：浏览器侧确实是 https 才置 `true`，仍是 http 源时保持 `false`，否则 `Secure` 位与 http 冲突会让浏览器直接丢掉会话 Cookie，现象与定位见[故障排查](../deploy/troubleshooting.md)的「前置代理与对外地址」一节。

宿主机已有前置 nginx 或负载均衡时把 `HTTP_BIND` 收回 `127.0.0.1`，由那一层终结 443 与证书后反代到 `${HTTP_PORT}`。安装脚本对应 `--bind-loopback`，形态与配置见[反向代理与 TLS](reverse-proxy.md)。

server 端口不提供绑定开关：后端直连发布会让网关 `/actuator/` 的源地址白名单形同虚设。

server 直连端口绑回环的原因：网关对 `/actuator/` 按来源 IP 限制内网，若后端直接发布到所有网卡，调用方就能绕过这层限制。

### 卷

| 卷 | 挂载点 | 内容 |
| --- | --- | --- |
| `nexusiam-mysql-data` | `/var/lib/mysql` | 数据库 |
| `nexusiam-redis-data` | `/data` | Redis 持久化（默认关闭 AOF） |
| `nexusiam-data` | `/var/lib/nexusiam` | **KEK 文件**、本地对象存储、应用日志 |
| `nexusiam-gateway-logs` | `/var/log/nginx` | 网关日志 |

`nexusiam-data` 是备份与迁移的关键，见[备份、升级与回滚](../deploy/backup-upgrade.md)。

### 依赖与健康检查

`server` 硬依赖 MySQL 与 Redis 达到健康状态；网关只依赖 `server` 与 `console`（它的 upstream 里没有 docs，纳入依赖只会拉长启动等待）。

文档站带 `profiles: ["docs"]`，默认不参与 `up`。需要本地离线文档时显式启用：

```bash
docker compose --profile docs pull
docker compose --profile docs up -d
```

server 的健康检查用 `bash` 而不是 `sh`（镜像内 dash 不支持 `/dev/tcp`），并判定 HTTP 状态行而不是搜索 `"UP"`——整体不健康时各组件仍会各自报告 UP。

### 资源

全栈只有一处资源限制：`mem_limit`（默认 1536m）作用于 server，它同时是 JVM 按百分比计算堆的基数。MySQL 侧设置缓冲池与最大连接数，Redis 侧设置最大内存与淘汰策略。

## 使用外部数据库

```bash
docker compose -f docker-compose.yml -f docker-compose-external-db.yml up -d
```

需要 Compose v2.24.4 以上（覆盖层使用 `!reset` 抹掉依赖）。

`SPRING_DATASOURCE_URL` 一旦填写即完全接管连接串：不再拼接库名，也不会自动建库，需要先建好数据库与账号。

Kubernetes 侧的等价开关是图表的 `datastore.bundled=false` 加 `external.*`，见[Kubernetes 部署](../deploy/kubernetes.md)。

## 本地开发

```bash
# 终端 1：只起数据层
docker compose -f docker-compose-infra.yml up -d

# 终端 2：本地跑后端。必须显式给数据库账号：application.yml 的
# MYSQL_USER / MYSQL_PASSWORD 没有默认值，缺失即报 Could not resolve placeholder 'MYSQL_PASSWORD'；
# infra 栈只创建 root 账号（口令取 MYSQL_ROOT_PASSWORD，默认 nexusiam），不会建独立应用账号。
cd server && MYSQL_USER=root MYSQL_PASSWORD=nexusiam mvn spring-boot:run

# 终端 3：本地跑前端，代理到后端
cd console && corepack pnpm install && NEXUSIAM_BACKEND=http://127.0.0.1:8080 corepack pnpm dev
```

开发用的数据层把端口发布到回环地址（MySQL 3306、Redis 6379）。Redis 默认无口令，因此**必须**保持回环绑定。

## 常见问题

| 现象 | 原因 |
| --- | --- |
| 网关起不来，日志提示 upstream 主机名无法解析 | `server` 或 `console` 未就绪 |
| 后端反复重启，日志有播种失败 | 数据库账号权限不足或连接串错误；修正后重启即可从失败处继续 |
| 前端构建报 `ERR_PNPM_UNSUPPORTED_ENGINE` | 本地 pnpm 版本与 `packageManager` 不符，改用 `corepack pnpm` |
| 内存受限主机上 `up --build` 失败 | 构建期后端容器仍占满内存上限；先 `stop server gateway` 再构建 |

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 每一项配置的含义 | [配置项参考](../deploy/configuration.md) |
| 对外提供服务 | [反向代理与 TLS](../deploy/reverse-proxy.md) |
| Kubernetes | [Kubernetes 部署](../deploy/kubernetes.md) |
