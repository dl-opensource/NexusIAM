# 快速开始

本文在最短时间内得到一套可登录、可签发令牌的 NexusIAM 实例。

两条路径任选：

| 路径 | 前置 | 说明 |
| --- | --- | --- |
| 安装脚本 | 只需 Docker | 一条命令，自动生成密钥与口令 |
| 源码 compose | Docker，构建期还需 Maven 与 npm 网络 | 完全掌控构建产物 |

## 环境要求

| 组件 | 版本 | 说明 |
| --- | --- | --- |
| JDK | 21 | 仅源码构建时需要 |
| Docker 与 Docker Compose | Compose v2.24.4 以上 | 使用外部数据库时需要 `!reset` 标签支持 |
| MySQL | 8.4 | 由 compose 启动，或指向已有实例 |
| Redis | 7.4 | 会话、限流计数与分布式锁依赖，不可省略 |
| Node.js | 22.18 以上 | 仅从源码构建前端时需要 |

## 在线演示

[demo.nxi.devloom.cn](https://demo.nxi.devloom.cn) 是一套预先播种了演示数据的实例：组织架构、用户、用户组与应用均已就位，可直接体验登录、令牌签发、审计链校验、策略分层与职责分离。

演示账密是**公开约定值**，所有演示实例统一使用：

| 角色 | 用户名 | 口令 |
| --- | --- | --- |
| 平台管理员 | `admin` | `Demo@2026` |
| 普通用户 | `demo.alice`、`demo.bob`、`demo.carol`、`demo.dave` | `Demo@2026` |
| 身份管理员 | `demo.erin` | `Demo@2026` |
| 安全审计员 | `demo.auditor` | `Demo@2026` |

`demo.erin` 与 `demo.auditor` 刻意分给两个账号：同一主体同时持有 `USER_ADMIN` 与 `AUDITOR` 会被职责分离矩阵拒绝，这正是可以在演示里直接看到的行为。

> [!WARNING]
> 这组账密随仓库公开，等于任何知道地址的人都能登录。因此演示实例**必须**满足：不配置真实身份源凭据（钉钉/企业微信/飞书的 corpId 与 secret）、不配置生产 SMTP、关闭自助注册、库内不存在任何真实租户数据。把这套账密指向真实数据，等同于把系统对全网开放。

> [!NOTE]
> 演示数据**不会自动清理**。审计表 `nxi_audit_log` 是哈希链，平台刻意不提供保留期与删除入口——应用自行删行会让链从断点起整体校验失败。重置演示环境的正确方式是销毁数据卷后重新播种：
>
> ```bash
> cd /opt/nexusiam-demo && docker compose down -v
> bash install.sh --base-url https://demo.nxi.devloom.cn --dir /opt/nexusiam-demo >   --instance demo --http-port 10080 --server-port 10081 --local --with-demo
> ```
>
> 需要周期性还原就把它交给 cron，而不是给应用加删除接口。

## 下一步

```bash
curl -fsSL -o install.sh \
  https://raw.githubusercontent.com/dl-opensource/NexusIAM/main/deploy/install.sh
bash install.sh --base-url http://localhost:9080
```

脚本生成随机主密钥与管理员口令、拉取官方镜像、启动容器并等待网关就绪，结束时打印访问地址与口令所在位置。**全程不需要填写版本号**：镜像跟随 `latest`，compose 与 `.env` 模板取自最近一次发布标签，两者同源。参数、环境变量文件的生成方式，以及外部数据库、域名与反向代理的配置见[脚本部署](../deploy/install-script.md)。

`--base-url` 是用户浏览器里实际看到的地址。本机验证用 `http://localhost:9080` 即可；对外提供服务必须换成真实域名。

评估功能时建议加 `--with-demo`：额外播种一套虚构的组织、用户、用户组与应用，
审计链校验、策略分层与职责分离当场可试。公开演示实例使用仓库内约定的固定账密（见上文
「在线演示」）；脚本自身仍是随机生成写入 `.demo-password`，固定值要显式写进该实例的
`.env`。正式部署不要开启，细节见[脚本部署](../deploy/install-script.md)的演示数据一节。

## 路径二：源码 compose

```bash
git clone https://github.com/dl-opensource/NexusIAM.git
cd NexusIAM/deploy
cp .env.example .env
docker compose -f docker-compose.yml pull
docker compose -f docker-compose.yml up -d
```

官方镜像已发布在 Docker Hub 的 `devloom0/nexusiam-{server,console,docs}`，公开仓库匿名可拉，所以这条路径**不需要构建**。
只有镜像拉取不通时才改用 `up -d --build`：那会去下载 Maven 与 npm 依赖，耗时取决于网络，且产物是本地编译版本而非官方镜像。

启动顺序由健康检查约束：`server` 等待 MySQL 与 Redis 就绪后才启动，网关等待 `server` 与 `console`。文档站默认不启动，需要本地离线文档时加 `--profile docs`。

## 访问

| 入口 | 地址 | 说明 |
| --- | --- | --- |
| 控制台与登录页 | <http://localhost:9080> | 网关端口 `HTTP_PORT`，默认绑 `0.0.0.0`，外部即可访问 |
| 文档站 | <http://localhost:9082> | 独立静态容器，默认不启动 |
| 服务端直连 | <http://localhost:9081> | 端口 `SERVER_PORT`，仅绑定 `127.0.0.1`，供健康检查与内网调试 |

网关默认绑 `0.0.0.0`，装完即可从外部访问；但容器内 nginx 只 `listen 80`，这条链路是明文 HTTP，所以对外提供服务前必须二选一补 TLS：由云负载均衡终结 HTTPS 后回源到 `HTTP_PORT`，或启用 `nginx/nexusiam.conf` 里注释的 443 server 块。宿主机已有前置反向代理时把 `HTTP_BIND` 收回 `127.0.0.1`（安装脚本加 `--bind-loopback`），见[反向代理与 TLS](../deploy/reverse-proxy.md)。注意 `--base-url http://localhost:9080` 只影响 issuer 与回调地址，不会收窄端口绑定。

## 首次登录

播种的管理员账号凭据：

| 字段 | 值 |
| --- | --- |
| 用户名 | `admin`（`BOOTSTRAP_ADMIN_USERNAME`） |
| 口令 | 安装脚本：写入 `.bootstrap-admin-password`；源码部署：`Nexusiam@2026` |

> [!CAUTION]
> `Nexusiam@2026` 是随仓库公开的默认口令，而网关默认绑 `0.0.0.0`：安装完成的那一刻，这把口令就是公网可尝试的，先到者会占住 `admin` 账号并把它改成自己的口令。账号带强制改密标记，所以首次登录必须立刻完成换密——这一步不是可选加固，而是必须执行的第一步。安装脚本生成的是随机口令（见 `.bootstrap-admin-password`），不受此影响；`BOOTSTRAP_ADMIN_PASSWORD` 只在账号首次创建时生效，已自行改过口令的部署不会再被要求改密。

登录后的界面：

![控制台概览](../img/console-dashboard.png)

## 建表与基础数据

服务启动时自动完成，不需要手工运行 SQL：

- **空库**：创建 89 张表（86 张 `nxi_*` 业务表与 3 张 Spring Authorization Server 表），写入出厂权限点、内置角色、签名密钥、控制台 OIDC 客户端、默认品牌与通知模板。
- **存量库**：按增量方式补齐缺失的列。引导程序只执行 `ADD COLUMN`，不修改类型、不删除列、不改动索引与数据。`NOT NULL` 且无默认值的列不会被自动补加，而是记录错误并给出待手工执行的语句。

播种过程逐步幂等。任一步骤失败时进程以非零状态退出，而不是带着不完整的初始化结果继续运行；修正配置后重启即可从失败处继续。

## 生产环境必改项

`.env.example` 中标注【必须修改】的配置项如下，保留默认值会导致数据不可解密、账号可被公开访问或回调校验失败。使用安装脚本时这些项已自动生成或推导，无需手工处理。

| 配置项 | 后果 |
| --- | --- |
| `NEXUSIAM_MASTER_KEY` | 派生字段加密主密钥。留空时首启自动生成并写入数据卷，卷丢失后已入库的密文永久无法解密 |
| `MYSQL_ROOT_PASSWORD` | 默认值为公开信息 |
| `NEXUSIAM_BASE_URL` | 决定 issuer、SAML 实体标识与回调地址 |
| `FRONTEND_LOGIN_URL` | 路径必须以 `/login` 结尾，否则会产生双层 redirect 包装 |
| `FRONTEND_CONSOLE_URL` | 邮件与站内信中的控制台链接由此拼接 |
| `CORS_ALLOWED_ORIGINS` | 不可填 `*`；首项会被写入控制台 OIDC 客户端的回调地址 |
| `WEBAUTHN_RP_ID` | 必须等于用户实际访问的域名，改动会使已注册的通行密钥失效 |
| `BOOTSTRAP_ADMIN_PASSWORD` | 见上文 |

完整取值语义见[配置项参考](../deploy/configuration.md)。

## 使用已有的 MySQL 与 Redis

```bash
cd deploy
# 在 .env 中填写 SPRING_DATASOURCE_* 与 SPRING_DATA_REDIS_*
docker compose -f docker-compose.yml -f docker-compose-external-db.yml up -d
```

`SPRING_DATASOURCE_URL` 一旦填写即完全接管连接串，不再拼接 `MYSQL_DATABASE`，也不会自动建库，需要先创建好数据库与账号。远端 Redis 必须显式给口令。

安装脚本对应 `--external-db --no-start`：先填连接信息，再去掉这两个参数启动，见[脚本部署](../deploy/install-script.md)。

## 停用

```bash
docker compose down          # 停止，保留数据卷
docker compose down -v       # 停止并删除数据卷，不可恢复
```

`down -v` 删除的 `nexusiam-data` 卷同时装着主密钥、上传件与文件日志，误删后的判定与处置见[故障排查](../deploy/troubleshooting.md)的「启动与部署」一节。

## 下一步

| 目标 | 文档 |
| --- | --- |
| 脚本参数与环境文件细节 | [脚本部署](../deploy/install-script.md) |
| 理解租户、应用、主体与策略的关系 | [核心概念](../start/concepts.md) |
| 接入第一个 OIDC 应用 | [OIDC 与 OAuth 2.0](../protocols/oidc.md) |
| 配置域名与反向代理 | [反向代理与 TLS](../deploy/reverse-proxy.md) |
| 备份数据与密钥 | [备份、升级与回滚](../deploy/backup-upgrade.md) |
