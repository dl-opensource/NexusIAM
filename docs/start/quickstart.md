# 快速开始

本文在最短时间内得到一套可登录、可签发令牌的 NexusIAM 实例。全程需要 Docker 与一次 `git clone`，不需要预先准备数据库。

## 环境要求

| 组件 | 版本 | 说明 |
| --- | --- | --- |
| JDK | 21 | 服务端编译与运行版本一致 |
| Docker 与 Docker Compose | Compose v2.24.4 以上 | 使用外部数据库时需要 `!reset` 标签支持 |
| MySQL | 8.4 | 由 compose 启动，或指向已有实例 |
| Redis | 7.4 | 会话、限流计数与分布式锁依赖，不可省略 |
| Node.js | 22.18 以上 | 仅在从源码构建前端时需要 |

## 启动

```bash
git clone https://github.com/dl-opensource/NexusIAM.git
cd NexusIAM/deploy
cp .env.example .env
docker compose -f docker-compose.yml up -d --build
```

首次构建需要拉取 Maven 与 npm 依赖，耗时取决于网络。之后重启不再触发构建。

启动顺序由健康检查约束：`server` 等待 MySQL 与 Redis 就绪后才启动，网关等待 `server` 与 `console`。`docs` 不被网关反代，因此不参与依赖链。

## 访问

| 入口 | 地址 | 说明 |
| --- | --- | --- |
| 控制台与登录页 | <http://localhost:9080> | 网关端口 `HTTP_PORT`，仅绑定 `127.0.0.1` |
| 文档站 | <http://localhost:9082> | 独立静态容器，端口 `DOCS_PORT` |
| 服务端直连 | <http://localhost:9081> | 端口 `SERVER_PORT`，仅绑定 `127.0.0.1`，供健康检查与内网调试 |

网关只监听回环地址，对外提供服务需要在其前置一层反向代理，见[反向代理与 TLS](../deploy/reverse-proxy.md)。

## 首次登录

播种的管理员账号凭据：

| 字段 | 值 |
| --- | --- |
| 用户名 | `admin`（`BOOTSTRAP_ADMIN_USERNAME`） |
| 口令 | `Nexusiam@2026`（`BOOTSTRAP_ADMIN_PASSWORD` 的默认值） |

> [!CAUTION]
> 该口令是公开写在仓库里的默认值。账号带有强制改密标记，首次登录必须更换口令后才能进入控制台。在完成更换之前，不要把实例暴露到公网。

登录后的界面：

![控制台概览](../img/console-dashboard.png)

## 建表与基础数据

服务启动时自动完成，无需手工执行 SQL：

- **空库**：创建 89 张表（86 张 `nxi_*` 业务表与 3 张 Spring Authorization Server 表），写入出厂权限点、内置角色、签名密钥、控制台 OIDC 客户端、默认品牌与通知模板。
- **存量库**：按增量方式补齐缺失的列。引导程序只执行 `ADD COLUMN`，不修改类型、不删除列、不改动索引与数据。`NOT NULL` 且无默认值的列不会被自动补加，而是记录错误并给出待手工执行的语句。

播种过程逐步幂等。任一步骤失败时进程以非零状态退出，而不是带着不完整的初始化结果继续运行；修正配置后重启即可从失败处继续。

## 生产环境必改项

`.env.example` 中标注【必须修改】的配置项如下，保留默认值会导致数据不可解密、账号可被公开访问或回调校验失败：

| 配置项 | 后果 |
| --- | --- |
| `NEXUSIAM_MASTER_KEY` | 派生字段加密主密钥。留空时首启自动生成并写入数据卷，卷丢失后已入库的密文永久无法解密 |
| `MYSQL_ROOT_PASSWORD` | 默认值为公开信息 |
| `NEXUSIAM_BASE_URL` | 决定 issuer、SAML entityID 与回调地址 |
| `FRONTEND_LOGIN_URL` | 路径必须以 `/login` 结尾，否则会产生双层 redirect 包装 |
| `FRONTEND_CONSOLE_URL` | 邮件与站内信中的控制台链接由此拼接 |
| `CORS_ALLOWED_ORIGINS` | 不可填 `*`；首项会被写入控制台 OIDC 客户端的回调地址 |
| `WEBAUTHN_RP_ID` | 必须等于用户实际访问的域名，改动会使已注册的通行密钥失效 |
| `BOOTSTRAP_ADMIN_PASSWORD` | 见上文 |

完整取值语义见[配置项参考](../deploy/configuration.md)。

## 使用已有的 MySQL 与 Redis

```bash
cd deploy
# 在 .env 中填写 SPRING_DATASOURCE_URL / USERNAME / PASSWORD 与 SPRING_DATA_REDIS_*
docker compose -f docker-compose.yml -f docker-compose-external-db.yml up -d
```

`SPRING_DATASOURCE_URL` 一旦填写即完全接管连接串，不再拼接 `MYSQL_DATABASE`，也不会自动建库，需要先创建好数据库与账号。

## 停用

```bash
docker compose -f docker-compose.yml down          # 停止，保留数据卷
docker compose -f docker-compose.yml down -v       # 停止并删除数据卷，不可恢复
```

## 下一步

| 目标 | 文档 |
| --- | --- |
| 理解租户、应用、主体与策略的关系 | [核心概念](../start/concepts.md) |
| 接入第一个 OIDC 应用 | [OIDC 与 OAuth 2.0](../protocols/oidc.md) |
| 配置品牌与登录页 | [品牌配置](../brand/configuration.md) |
| 部署到生产环境 | [Docker Compose 部署](../deploy/compose.md) |
| 备份数据与密钥 | [备份、升级与回滚](../deploy/backup-upgrade.md) |
