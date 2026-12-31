# 脚本部署

`deploy/install.sh` 把首次部署中容易做错的步骤固化下来：生成主密钥、生成满足口令策略的管理员密码、对齐 issuer 与回调地址、拉取镜像、等待网关就绪。它不改变运行拓扑——底层仍是与手工 compose 部署完全相同的容器组合，因此升级、备份与扩容路径一致。

## 获取与执行

脚本只取文件，不执行任何远程代码之外的特权操作，且**不需要预先知道版本号**。

**先审阅再执行**（推荐）：

```bash
curl -fsSL -o install.sh \
  https://raw.githubusercontent.com/dl-opensource/NexusIAM/main/deploy/install.sh
less install.sh
bash install.sh --base-url https://iam.example.com
```

**直接管道执行**：

```bash
curl -fsSL https://raw.githubusercontent.com/dl-opensource/NexusIAM/main/deploy/install.sh \
  | bash -s -- --base-url https://iam.example.com
```

管道写法省略了审阅环节，且下载地址被中间网络设备替换时不会有任何提示。生产环境请优先使用上面那种先落盘的方式。

> [!NOTE]
> 上面的地址固定在 `main`，取到的只是编排逻辑本身。镜像与配置文件另有来源：脚本会先解析最近一次发布（查询 GitHub Releases 的 latest，退回时取仓库标签列表的首项），再从**那个标签**下载 `docker-compose.yml` 与 `.env.example`，镜像标签用 `latest`。因此一次安装拿到的三份产物始终同源于同一次发布，全程无需填写版本。
>
> 解析失败时部署文件退回 `main` 并输出告警，此时镜像与文件的同源性不再有保障——这是脚本唯一会改变行为的异常分支。三种原因会造成解析失败：`api.github.com` 不可达、仓库尚未发布过，以及共享出口 IP 触发匿名调用限流（GitHub 对未认证请求限 60 次/小时/来源 IP，办公网与代理出口容易撞上）。遇到该告警时补一个 `--version <ver>` 重新执行即可精确锁定一次发布。

## 参数

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--version <ver>` | 不填，跟随最新发布 | 同时锁定镜像标签与部署文件的来源标签 |
| `--dir <path>` | `/opt/nexusiam` | 安装目录 |
| `--instance <name>` | `nexusiam` | 实例前缀，同机并存第二套时使用，见下节 |
| `--http-port <port>` | 模板默认 9080 | 网关对外端口，同机第二套必须换 |
| `--server-port <port>` | 模板默认 9081 | 后端直连端口，同机第二套必须换 |
| `--docs-port <port>` | 模板默认 9082 | 文档站端口，同机第二套必须换 |
| `--local` | 关 | 使用脚本所在目录的部署文件，不联网下载 |
| `--base-url <url>` | 交互询问 | 对外访问地址，决定 issuer、回调与邮件链接 |
| `--registry <repo>` | `devloom0` | 镜像仓库前缀；自建或云厂商仓库时带主机名 |
| `--with-docs` | 关 | 额外启动本地文档站容器 |
| `--with-demo` | 关 | 播种演示组织、用户、用户组与应用，见下节 |
| `--bind-loopback` | 关 | 网关只绑 `127.0.0.1`，由宿主机的反向代理或负载均衡对外并提供 TLS |
| `--bind-public` | 关 | 空操作，只为兼容已发布的旧文档命令保留：默认已是 `0.0.0.0` |
| `--external-db` | 关 | 不启动 MySQL 与 Redis，改用外部实例 |
| `--build` | 关 | 检出源码本地构建，用于镜像尚未发布或拉取不通 |
| `--force-env` | 关 | 覆盖已存在的 `.env` |
| `--no-start` | 关 | 只准备文件与配置，不拉取不启动 |
| `--check` | 关 | 不执行任何安装动作，只对已部署实例跑一遍自检后退出。校验网关可达、发现文档 issuer 一致、JWKS 有可用公钥、管理端点未从外部匿名可读、后端容器在跑；任一项不通过退出码为 1。地址取安装目录 `.env` 的 `NEXUSIAM_BASE_URL`，也可用 `--base-url` 指定 |

## 演示数据

正式部署不需要它。`--with-demo` 播种一套虚构的组织、用户、用户组与应用，让评估时能当场
看清那些无法靠截图传达的能力：哈希链审计、策略分层、职责分离、按规则取人。

```bash
bash install.sh --base-url https://iam.example.com --with-demo
```

| 类别 | 数量 | 内容 |
| --- | --- | --- |
| 组织 | 6 | 研发中心（含后端组、前端组）、质量保障组、产品部、综合管理部 |
| 用户 | 6 | `demo.alice` 等，邮箱一律 `@example.com`；分别绑定 `USER_ADMIN` 与 `AUDITOR` |
| 用户组 | 2 | 静态「核心成员」，动态「工程与质量」（按主组织编码取人） |
| 应用 | 2 | OIDC 公共客户端（PKCE，可直接联调）与一个 API 协议应用 |

四条边界：

1. **口令随机生成，没有出厂默认值。** 演示口令写入 `.demo-password`（权限 `600`）。
   安装器不随仓库公开固定口令，等于不给每个忘记关开关的实例留一把万能钥匙，因此
   `BOOTSTRAP_DEMO_PASSWORD` 留空时播种整段跳过，不会回落到任何内置值。
2. **公共演示实例例外，口令是约定值。** 面向公众开放的实例需要读者拿到地址就能登录，
   因此把 `BOOTSTRAP_ADMIN_PASSWORD` 与 `BOOTSTRAP_DEMO_PASSWORD` 显式写成文档站点公布的
   `Demo@2026`。这两个值只属于那一台演示机，与安装器默认行为无关；一旦该实例被填入
   真实数据，公开口令就是公开的门。
3. **不播种一次性凭据。** 应用密钥、服务账号密钥与 API Key 的明文只在创建响应里出现
   一次，落进日志等于落进数据卷并可能被日志采集带走。演示 API 应用需要凭据时，
   在控制台轮换查看。
4. **播种幂等，删除要手动。** 每次启动都会执行，但已存在的对象一律跳过，因此重复启动
   不产生副本，管理员后来改过的数据也不会被覆盖。清理时按 `DEMO_` 编码前缀与
   「演示数据，可安全删除」备注在控制台处理。

对应配置项是 `BOOTSTRAP_DEMO_DATA` 与 `BOOTSTRAP_DEMO_PASSWORD`。`--with-demo` 只在生成
`.env` 时写入这两个键：已存在 `.env` 时脚本沿用原文件并给出告警，需要手工补写再重启后端。

正式环境请保持关闭：多出来的账号与组会进入租户配额统计、目录同步比对与审计检索。

> [!IMPORTANT]
> 脚本默认从 `raw.githubusercontent.com` 下载 compose 与模板，该域名在境内服务器上经常不可达
> （表现为 60 秒零字节超时）。**在源码克隆里运行时加 `--local`**，直接用 `deploy/` 目录下的文件，
> 全程不需要外网：
>
> ```bash
> cd /path/to/nexus-iam/deploy
> bash install.sh --base-url https://demo.example.com --dir /opt/nexusiam-demo >   --instance demo --http-port 10080 --server-port 10081 --local --with-demo
> ```
>
> 端口用显式参数而不是环境变量：独立一行写的 `HTTP_PORT=10080` 没有 `export`，
> 不会传给 `bash install.sh` 子进程，脚本会静默按默认值检查并落盘。

## 前置条件

| 项 | 要求 |
| --- | --- |
| Docker Engine 或 podman | 已安装且当前用户可访问；脚本优先探测 docker，没有 docker 时回落 podman（RHEL/Fedora 默认装 podman） |
| Compose | `docker compose` / `docker-compose` / `podman compose` / `podman-compose` 任一；使用 `--external-db` 时需 Docker Compose v2.24.4 以上（覆盖层依赖 `!reset`），`podman-compose` 对 `!reset` 的支持不同，脚本会明确告警 |
| curl 或 wget | 下载部署文件 |
| git | 仅 `--build` 需要 |
| 端口 | 默认占用 `9080`（网关）与可选的 `9082`（文档站） |

## 同一台机器部署第二套

默认配置下**同机跑不了两套**：compose 的项目名与六个 `container_name` 都写死为
`nexusiam-*`，而容器名在宿主机上全局唯一。加 `--instance` 换前缀，同时必须换端口：

```bash
HTTP_PORT=10080 DOCS_PORT=10082   bash install.sh --base-url https://demo.example.com                   --dir /opt/nexusiam-demo --instance demo --with-demo
```

隔离是怎么成立的：

| 资源 | 隔离方式 |
| --- | --- |
| 容器名 | `${NEXUSIAM_INSTANCE}-<服务>`，由 `--instance` 决定 |
| 数据卷、网络 | 声明时未写显式 `name:`，compose 按项目名自动加前缀 |
| 端口 | `--http-port` / `--server-port` / `--docs-port` 换一组；脚本先判占用再写入 `.env`，两者取值一致 |
| 主密钥 | 每套独立随机生成，**绝不复用生产值** |
| 数据库 | 各自一套容器与卷；指向外部库时 `SPRING_DATASOURCE_URL` 必须分库 |

两个坑：

1. **不要改 `BOOTSTRAP_CONSOLE_CLIENT_ID`**。它看着像容器名，实际是控制台自身的
   OIDC 客户端 ID 字符串，改了登录回调就失效。
2. nginx 的 upstream 用的是**服务名**（`server:8080`、`console:8080`），在每个项目
   自己的网络内解析，因此加实例前缀不需要改网关配置。

端口也可以走环境变量，但必须与命令同行或先 `export`：独立一行写的 `HTTP_PORT=10080`
只是 shell 变量，不会传给 `bash install.sh` 子进程，脚本会静默按默认值检查并落盘，
表现为「明明指定了端口却仍然报冲突」。显式参数没有这个歧义。

演示实例还有一条安全边界：不接真实身份源凭据、不配生产 SMTP、关闭自助注册，
并在登录页声明数据随时清空。公开一套 IAM 而不做这些，等于对外开放一个凭据采集入口。

## 环境变量文件

### 从哪来

`.env` 由 `.env.example` 派生。三种获取方式：

| 方式 | 命令 | 适用 |
| --- | --- | --- |
| 脚本生成 | 默认行为 | 首次部署 |
| 手工下载模板 | `curl -fsSL -o .env https://raw.githubusercontent.com/dl-opensource/NexusIAM/main/deploy/.env.example` | 想完全掌控每一项取值 |
| 源码目录复制 | `cp deploy/.env.example deploy/.env` | 从源码部署 |

模板文件本身在仓库里可读，每一项都有注释说明取值范围与不改的后果。

### 脚本替你写了什么

| 键 | 生成方式 |
| --- | --- |
| `NEXUSIAM_MASTER_KEY` | 32 字节随机值的十六进制串 |
| `MYSQL_ROOT_PASSWORD` | 随机值 |
| `BOOTSTRAP_ADMIN_PASSWORD` | 随机值，保证满足出厂口令策略（长度、四类字符） |
| `NEXUSIAM_BASE_URL` | 由 `--base-url` 推导 |
| `FRONTEND_LOGIN_URL` | `<base-url>/login` |
| `FRONTEND_CONSOLE_URL` | `<base-url>/dashboard` |
| `CORS_ALLOWED_ORIGINS` | `<base-url>`（首项会被写入控制台客户端回调，因此只放这一个） |
| `WEBAUTHN_RP_ID` | `<base-url>` 的主机名 |
| `SPRING_PROFILES_ACTIVE` | `prod` |
| `SESSION_COOKIE_SECURE` | `--base-url` 为 https 时置 `true` |
| `SERVER_IMAGE` 等三项 | `<registry>/nexusiam-<组件>:<tag>`，未指定 `--version` 时为 `latest` |

生成的 `.env` 权限为 `600`。管理员口令同时写入同目录下的 `.bootstrap-admin-password`，同样 `600`。安装目录里还会留下 `install.sh`（`700`）与下载来的 `docker-compose.yml`、`nginx/`，升级时直接重跑即可。

### 位置与生效

`.env` 必须与 `docker-compose.yml` 同目录（拉取式部署在 `--dir` 指定目录，源码构建在 `<dir>/src/deploy`）。compose 启动时读取它做变量插值，**改动后需要重启容器才生效**：

```bash
docker compose up -d --force-recreate server
```

平台没有通用配置热刷新，只有对象存储与逐应用同步开关两处例外。

### 不要提交

`.env` 含真实口令与主密钥。仓库的 `.gitignore` 已排除 `deploy/.env`，从源码操作时不要绕过它。

## 最小化配置

如果只用脚本参数、不动 `.env`，需要确认的就四项：

| 项 | 判断方法 |
| --- | --- |
| `--base-url` | 用户浏览器里实际看到的地址，不是容器内部地址 |
| `NEXUSIAM_MASTER_KEY` | 脚本已随机生成。**备份它**，见[备份、升级与回滚](../deploy/backup-upgrade.md) |
| 网关暴露方式 | 默认绑 `0.0.0.0`，装完即外部可达，但只有明文 HTTP，必须补 TLS；宿主机有前置反代时加 `--bind-loopback` |
| 数据库来源 | 内置容器还是外部实例（`--external-db`） |

其余取值（端口、内存上限、算法选型、播种开关）保持默认即可正常工作。

## 配置外部数据库与 Redis

```bash
bash install.sh --base-url https://iam.example.com --external-db --no-start
```

`--no-start` 让你先填连接信息。编辑生成的 `.env`：

```properties
SPRING_DATASOURCE_URL=jdbc:mysql://db.internal:3306/nexusiam?useUnicode=true&characterEncoding=utf8&serverTimezone=Asia/Shanghai
SPRING_DATASOURCE_USERNAME=nexusiam
SPRING_DATASOURCE_PASSWORD=...
SPRING_DATA_REDIS_HOST=redis.internal
SPRING_DATA_REDIS_PORT=6379
SPRING_DATA_REDIS_PASSWORD=...
SPRING_DATA_REDIS_DATABASE=0
```

四条必须知道的约束：

1. **数据库要预先建好。** `SPRING_DATASOURCE_URL` 一旦填写就完全接管连接串，不再拼接库名，也不会自动建库。
2. **字符集与排序规则。** 建库使用 `utf8mb4`，否则中文姓名与标语会写入失败或变成问号。
3. **远端 Redis 必须有口令。** 会话、限流计数与分布式锁都存放在 Redis；无口令的 Redis 一旦可达，等于把「谁登录了」交给网络上的任何人。
4. **账号需要 DDL 权限。** 首次启动要建 89 张表；存量库还需要 `ALTER` 权限补列。缺权限时引导程序会打印待手工执行的语句并继续启动，但后续可能出现「列不存在」的运行期错误。

去掉 `--no-start` 重新执行即可启动：

```bash
bash install.sh --base-url https://iam.example.com --external-db
```

## 配置域名

域名要同时满足三处，任何一处不一致都会表现为「能打开但登录失败」：

| 位置 | 取值 |
| --- | --- |
| DNS | 域名解析到部署机 |
| 证书 | 覆盖该域名（单域名或多域名证书） |
| `.env` | `NEXUSIAM_BASE_URL`、`FRONTEND_LOGIN_URL`、`FRONTEND_CONSOLE_URL`、`CORS_ALLOWED_ORIGINS`、`WEBAUTHN_RP_ID` |

`FRONTEND_LOGIN_URL` 的路径**必须以 `/login` 结尾**。填站点根地址会产生双层 redirect 包装，启动日志会输出告警。

`WEBAUTHN_RP_ID` 必须等于用户实际访问的主机名。上线后再改，会让已注册的通行密钥全部失效，用户需要重新绑定。

### 租户独立域名

要让某个租户用自己的域名访问登录页：

1. DNS 指到同一入口，证书覆盖该域名。
2. 控制台「品牌与登录体验 → 自定义域名」登记并校验，用途分为登录、API、控制台三类。
3. 前置层为该域名单独建 server 块指向网关。

## 配置反向代理

### 情形一：有前置 nginx 或负载均衡

TLS 在前置层终结，网关收回宿主机的回环地址。这不是默认形态，需要显式加 `--bind-loopback`：

```bash
bash install.sh --base-url https://iam.example.com --bind-loopback
```

该参数把 `.env` 的 `HTTP_BIND` 写成 `127.0.0.1`，宿主机上的前置层再反代到 `127.0.0.1:9080`：

```nginx
server {
    listen 443 ssl http2;
    server_name iam.example.com;

    ssl_certificate     /etc/nginx/certs/iam.example.com.pem;
    ssl_certificate_key /etc/nginx/certs/iam.example.com.key;

    location / {
        proxy_pass http://127.0.0.1:9080;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host  $host;
    }
}
```

四个头都必须传：`Host` 用于按域名解析租户；`X-Forwarded-Proto` 决定重定向协议与 `Secure` Cookie；`X-Forwarded-For` / `X-Real-IP` 进入审计与风险信号；`X-Forwarded-Host` 在多域名共用上游时保留原始主机。

同时把 `.env` 的 `SESSION_COOKIE_SECURE` 置为 `true`。

细节见[反向代理与 TLS](../deploy/reverse-proxy.md)。

### 情形二：没有前置层，网关直接对外（默认）

```bash
bash install.sh --base-url https://iam.example.com
```

不带绑定参数即为这一形态：`HTTP_BIND` 取 `0.0.0.0`，网关绑在 `0.0.0.0:9080`，安装结束就是外部可达的。`--bind-public` 保留为兼容旧文档命令的空操作，写与不写结果相同。

外部可达不等于加密访问。容器内 nginx 只 `listen 80`，compose 也不映射 443，所以这条链路是明文 HTTP，TLS 必须另外有一个落点：

| 方案 | 做法 |
| --- | --- |
| 云负载均衡 / CDN 终结 HTTPS | 回源到 `9080`，保持 `--base-url` 为 https，并把 `SESSION_COOKIE_SECURE` 置 `true` |
| 由容器网关自己终结 | 启用 `deploy/nginx/nexusiam.conf` 中注释的 443 server 块，把证书放入 `nginx/certs/`，并额外映射 443 端口 |

两条路都没走之前，会话 Cookie 与登录口令就在公网上走未加密通道，`WEBAUTHN_RP_ID` 与通行密钥在 http 源上也不可用。脚本结束时的安装摘要会打印「网关绑定」一行，把明文对外这件事直接说出来；改完 TLS 再按 [TLS 之后的三处必改配置](../deploy/reverse-proxy.md) 回头对齐 `.env`。

### 情形三：只要内网可用

加 `--bind-loopback`，等价于把 `.env` 的 `HTTP_BIND` 写成 `127.0.0.1`。此时外部无法访问，通过 SSH 隧道或内网跳板使用；这也是 `--base-url` 回落为 `http://localhost:9080` 时应有的形态。

## 部署后校验

| 检查 | 方法 | 预期 |
| --- | --- | --- |
| 服务状态 | `docker compose ps` | 各容器 healthy |
| 网关可达 | `curl -I <base-url>/` | 200 |
| 发现文档 | `curl -s <base-url>/.well-known/openid-configuration` | issuer 与 `--base-url` 完全一致 |
| 公钥集 | `curl -s <base-url>/oauth2/jwks` | 至少一把密钥，`kid` 与签名密钥页一致 |
| 首次登录 | 浏览器打开 `<base-url>` | 用 `.bootstrap-admin-password` 的值登录，被要求改口令 |
| 管理端点未外泄 | 从公网 `curl <base-url>/actuator/health` | 403 或 404，不是 200 |

发现文档里的 issuer 与访问地址不一致时，**不要查代理头**：issuer 取自 `nexusiam.issuer`，未配置时回落 `nexusiam.base-url`，与请求头无关。先核对 `.env` 里这两项是否等于用户浏览器地址栏的 origin。代理头影响的是租户按域名解析、重定向协议与 `Secure` Cookie，表现是登录回跳而非 issuer 不符。

## 升级

默认形态下升级就是重跑一次安装命令，不需要填写版本号：

```bash
cd /opt/nexusiam
cp .env .env.bak
bash install.sh --base-url https://iam.example.com
```

脚本重新解析最近一次发布：部署文件按新标签下载，`docker compose pull` 取回新的 `latest` 镜像，`up -d` 只重建镜像或配置发生变化的容器。已存在的 `.env` 原样沿用，主密钥与口令不动。数据库结构随进程启动自动增量对齐。

能直接重跑的前提是脚本还在：安装时它会把自身复制一份到安装目录（权限 `700`），所以升级不需要重新下载。以管道方式执行时拿不到脚本文件，这一步跳过，此时升级需要先按上面的地址重新取一次。

只想换镜像、不动部署文件时用底层命令：

```bash
docker compose pull && docker compose up -d
```

`latest` 只在 `pull` 那一刻生效。本地已有同名标签时，单独执行 `up -d` 不会重新解析远端，表现为「升级了但版本没变」——升级必须带上 `pull`。

### 生产环境建议固定标签

`latest` 没有回退点：滚动出问题时无从指回上一版，只能依赖备份。长期运行的实例建议把三个镜像标签固定在具体版本上，此后每次升级都显式带上版本号：

```bash
bash install.sh --version 1.0.4 --base-url https://iam.example.com
```

`--version` 同时改两处：镜像标签变为 `:1.0.6`，部署文件也从 `v1.0.6` 下载，不会混入未发布的改动。回滚即把三个 `*_IMAGE` 改回上一个标签再 `up -d`，前提是那次数据库变更是向后兼容的（见[备份、升级与回滚](../deploy/backup-upgrade.md)）。

升级前的核对项见[备份、升级与回滚](../deploy/backup-upgrade.md)。

## 停止与卸载

```bash
cd /opt/nexusiam
docker compose down              # 停止，保留数据卷
docker compose down -v           # 停止并删除数据卷，不可恢复
```

删除数据卷前确认已经备份数据库与主密钥。`nexusiam-data` 卷里同时放着 KEK、上传文件与日志，删掉它等于同时失去三者。

## 常见问题

| 现象 | 原因与处理 |
| --- | --- |
| `docker 无法连接守护进程` | 服务未启动，或当前用户不在 `docker` 组 |
| 提示需要 Compose v2.24 | 使用 `--external-db` 时的版本要求，升级 Docker Engine |
| 下载失败 | 原始地址不可达。改用源码方式：`git clone` 后执行 `bash deploy/install.sh --build` |
| 告警「解析不到最新发布标签」 | `api.github.com` 不可达或仓库尚未发布过。加 `--version <ver>` 显式指定 |
| 网关 5 分钟未就绪 | `docker logs nexusiam-server` 看播种是否失败。数据库权限不足或连接串错误最常见 |
| 登录成功又回到登录页 | 前置层未传 `X-Forwarded-Proto`，或 `SESSION_COOKIE_SECURE` 与实际协议不符 |
| 拉取镜像超时 | 用 `--registry` 指向可达的仓库前缀，或用 `--build` 本地构建 |

改完 `.env` 却看不到效果时，先按[故障排查](troubleshooting.md)的「静默失败」一节确认变量是否被 compose 转发。

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 手工 compose 部署与文件结构 | [Docker Compose 部署](../deploy/compose.md) |
| 每一项配置的语义 | [配置项参考](../deploy/configuration.md) |
| 备份范围与升级核对 | [备份、升级与回滚](../deploy/backup-upgrade.md) |
| 生产加固项 | [生产加固清单](../security/hardening.md) |
