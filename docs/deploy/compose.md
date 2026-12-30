# Docker Compose 部署

仓库提供三份 compose 文件，按场景组合使用。

| 文件 | 用途 |
| --- | --- |
| `deploy/docker-compose.yml` | 完整栈：MySQL、Redis、server、console、docs、gateway |
| `deploy/docker-compose-infra.yml` | 只起 MySQL 与 Redis，供本地开发连 |
| `deploy/docker-compose-external-db.yml` | 覆盖层，让完整栈改用外部数据库 |

## 完整栈

```bash
cd deploy
cp .env.example .env
docker compose -f docker-compose.yml up -d --build
```

### 端口与暴露范围

| 服务 | 宿主端口 | 绑定 |
| --- | --- | --- |
| gateway | `HTTP_PORT`（9080） | **仅 127.0.0.1** |
| server | `SERVER_PORT`（9081） | **仅 127.0.0.1** |
| docs | `DOCS_PORT`（9082） | 不绑回环，可对外直连 |
| mysql / redis | 不发布 | 仅容器网络内可达 |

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

server 的健康检查用 `bash` 而不是 `sh`（镜像内 dash 不支持 `/dev/tcp`），并判定 HTTP 状态行而不是搜索 `"UP"`——整体不健康时各组件仍会各自报告 UP。

### 资源

全栈只有一处资源限制：`mem_limit`（默认 1536m）作用于 server，它同时是 JVM 按百分比计算堆的基数。MySQL 侧设置缓冲池与最大连接数，Redis 侧设置最大内存与淘汰策略。

## 使用外部数据库

```bash
docker compose -f docker-compose.yml -f docker-compose-external-db.yml up -d
```

需要 Compose v2.24.4 以上（覆盖层使用 `!reset` 抹掉依赖）。

`SPRING_DATASOURCE_URL` 一旦填写即完全接管连接串：不再拼接库名，也不会自动建库，需要先建好数据库与账号。

## 本地开发

```bash
# 终端 1：只起数据层
docker compose -f docker-compose-infra.yml up -d

# 终端 2：本地跑后端
cd server && mvn spring-boot:run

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
