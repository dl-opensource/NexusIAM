<div align="center">

<img src="docs/img/brand/nexusiam-mark.png" width="96" height="96" alt="NexusIAM">

# NexusIAM

**面向人类、服务与智能体的自托管身份与访问管理平台。**

[文档站](https://doc.nxi.devloom.cn) · [在线演示](https://demo.nxi.devloom.cn) · [快速开始](https://doc.nxi.devloom.cn/#/start/quickstart) · [系统架构](https://doc.nxi.devloom.cn/#/start/architecture) · [问题反馈](https://github.com/dl-opensource/NexusIAM/issues)

[English](README.md) | 简体中文

[![许可证](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/dl-opensource/NexusIAM/ci.yml?branch=main&label=ci)](https://github.com/dl-opensource/NexusIAM/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dl-opensource/NexusIAM?label=release)](https://github.com/dl-opensource/NexusIAM/releases)
![Java](https://img.shields.io/badge/Java-21-orange.svg)
![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.3-6DB33F.svg)
![React](https://img.shields.io/badge/React-18-149eca.svg)
![Ant Design](https://img.shields.io/badge/antd-6-1677FF.svg)
![MySQL](https://img.shields.io/badge/MySQL-8.4-4479a1.svg)
![PRs](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)

</div>

---

NexusIAM 是一套可单进程部署的身份平台：向周边应用输出 **OIDC、OAuth 2.0、
SAML 2.0、CAS 与 SCIM 2.0**，把登录委托给 **13 种上游身份系统**，从已存有人员数据
的系统拉取组织架构，并把每一次认证与授权决策写入**按租户串接、可事后验证的哈希链**。

一套部署服务多个租户。每个租户拥有独立的品牌、登录页、策略与配额，而协议端点、
签名密钥与审计记录按租户隔离。

![登录门户与上游联邦](docs/img/login-portal.png)

---

## 界面一览

| **管理控制台** — 用户、组织、应用、策略与审计共用一套数据模型。 | **访问治理** — 角色、权限点与 PBAC 策略引擎，支持影子模式与决策回放。 | **品牌化** — 15 套主题预设由真实设计令牌渲染，自建主题可发布，五种页面类型 × 四种版式。 |
|:--:|:--:|:--:|
| ![控制台概览](docs/img/console-dashboard.png) | ![授权策略](docs/img/console-policies.png) | ![主题预设](docs/img/console-themes.png) |

---

## 核心特性

**全功能开源，没有版本分层。** 协议、多租户、审计链、品牌化、目录同步与治理能力
全部在主仓库内，构建产物即完整功能，没有需要解锁的企业开关，也没有按人头计费的功能墙。

**多租户是结构性的。** 租户按请求头、路径前缀、客户端标识、自定义域名与子域名
五个来源依次解析。显式指名但解析失败的租户直接返回 404，不会静默降级到默认租户。

**能自证的审计链。** 每条记录携带前一条的摘要，按租户独立成链。任何位置的改写、
删除或插入都可以通过重新验真发现。应用侧刻意不提供留存与清理配置——从内部删行
等于摧毁这张表存在的意义。

**协议覆盖延伸到存量系统。** 授权码、设备码与令牌交换；SAML 双向角色且
`AuthnRequest` 可签名；CAS 1.0/2.0/3.0 含代理链；SCIM 2.0 服务端；面向网关的
Forward Auth；以及为「只会说老协议」的应用准备的协议转换。

**品牌即配置。** 配色、圆角、语义令牌、登录背景、页脚、邮件外壳与页面文案在控制台
按租户维护，用真实组件树预览，带版本、发布与回滚。管理员提供的脚本字段只存储、
不执行——登录页是凭据入口。

**人类、服务与智能体同栈。** 服务账号、API 密钥与 Agent 身份共用同一套角色、
权限点与策略引擎，并额外具备：范围收敛的权限委派、工具级允许与拒绝、并发与预算
限制、逐次调用日志。

**目录同步能应对真实环境。** 支持 LDAP、AD、钉钉、飞书、企业微信、SCIM、CSV 与
JDBC 源；全量、增量与回调触发；字段级冲突策略；干跑评估；以及记录每个对象每个
字段前后值的同步明细。

---

## 系统架构

```mermaid
flowchart TB
    subgraph Clients["接入面"]
        A["业务应用<br/>OIDC · SAML2 · CAS · JWT"]
        G["网关<br/>forward-auth · oauth2-proxy"]
        S["系统调用<br/>开放 API · Java SDK"]
    end

    subgraph Core["NexusIAM 服务端"]
        P["协议层"]
        E["策略引擎<br/>PDP / PEP"]
        D["目录与同步引擎"]
        N["非人类身份"]
        U["审计链"]
    end

    subgraph Data["状态"]
        M[("MySQL<br/>89 张表")]
        R[("Redis<br/>会话 · 锁")]
        K[["签名密钥<br/>主密钥加密"]]
    end

    subgraph Fed["上游（可选）"]
        I["13 类身份系统<br/>OIDC · SAML · CAS · 厂商扫码 · 社交"]
    end

    A --> P
    G --> P
    S --> P
    P --> E
    P --> D
    P --> N
    E --> U
    D --> U
    N --> U
    E --> M
    D --> M
    U --> M
    P --> R
    P --> K
    I -.-> P
```

## 登录时序

```mermaid
sequenceDiagram
    participant U as 用户
    participant A as 应用
    participant I as 上游身份源（可选）
    participant N as NexusIAM

    U->>A: 访问受保护页面
    A->>N: authorize（PKCE，按租户）
    N->>U: 登录页（租户品牌）
    U->>N: 口令 / 验证码 / 通行密钥 / 推送确认
    N->>N: 风险评分、MFA 策略、会话建立
    opt 联邦登录
        N->>I: 跳转上游
        I-->>N: 断言或授权码
        N->>N: JIT 建档、账号关联
    end
    N-->>A: 授权码换令牌
    A->>N: JWKS 验签
    A-->>U: 登录完成
    N->>N: 写入租户审计链
```

---

## 协议支持

| 能力 | 状态 | 说明 |
| --- | :---: | --- |
| OIDC / OAuth 2.0 授权码 + PKCE | ✅ | 公共客户端恒定强制 PKCE |
| 刷新令牌轮换 | ✅ | 每次使用即更换 |
| 设备码流程（RFC 8628） | ✅ | 按应用启用 |
| 令牌交换（RFC 8693） | ✅ | 按应用启用，默认下发 `act` 声明 |
| 客户端凭据 | ✅ | 系统间调用 |
| 内省 / 吊销 | ✅ | `/userinfo` 侧强制校验，查库失败拒绝 |
| SAML 2.0 身份提供方 | ✅ | POST 与 Redirect 绑定、断言签名、加密、元数据 |
| SAML 2.0 服务提供方（上游） | ✅ | 消费 HTTP-POST 断言，`AuthnRequest` 签名可配 |
| CAS 1.0 / 2.0 / 3.0 | ✅ | 代理链、属性释放、服务正则匹配 |
| SCIM 2.0 服务端 | ✅ | Users、Groups、PATCH、bulk、filter、分页 |
| SCIM 2.0 出站 | ✅ | 逐应用投递台账与重试 |
| Forward Auth | ✅ | Nginx、Traefik、Envoy、oauth2-proxy |
| 多租户隔离 | ✅ | 端点、密钥、品牌与审计按租户 |
| 动态客户端注册（RFC 7591） | ⛔ | 刻意不启用 |
| `password` / `jwt-bearer` | ⛔ | 刻意不支持 |
| SAML Artifact 绑定 | ⛔ | 刻意不支持 |
| PAR · DPoP · JAR · CIBA | ⬜ | 路线图 |
| SCIM `/.search`、`/Me`、ETag | ⬜ | 路线图 |

⛔ 表示在当前威胁模型下做出的取舍，不是尚未实现。

---

## 文档

完整文档位于 **[doc.nxi.devloom.cn](https://doc.nxi.devloom.cn)**，正文与本仓库
的 [`docs/`](docs) 目录同源，不存在站点与仓库两份内容。

| 分组 | 内容 |
| --- | --- |
| [开始使用](docs/start/overview.md) | 产品概览、快速开始、核心概念、系统架构 |
| [控制台导览](docs/console/shell.md) | 12 个分组共 60 个功能页，另加顶层概览页（菜单路由共 61 条），逐页配图 |
| [品牌与门户](docs/brand/theming.md) | 主题预设、自建主题、登录页变体、用户门户 |
| [协议与接入](docs/protocols/oidc.md) | OIDC、SAML、CAS、SCIM、联邦、同步与协议转换 |
| [开发者](docs/dev/open-api.md) | 开放 API、服务账号与 Agent、Forward Auth、Java SDK |
| [部署与运维](docs/deploy/install-script.md) | 安装脚本、Compose、Kubernetes、配置项、TLS、备份与排查 |
| [安全与合规](docs/security/model.md) | 安全模型、审计链与取证、生产加固清单 |

![文档站](docs/img/docs-site.png)

---

## 快速开始

**一条命令。** 安装脚本生成主密钥与管理员口令、拉取官方镜像、启动服务并等待网关就绪。

```bash
curl -fsSL -o install.sh   https://raw.githubusercontent.com/dl-opensource/NexusIAM/main/deploy/install.sh
bash install.sh --base-url http://localhost:9080
```

不需要先查版本号：脚本解析最近一次发布，镜像按 `latest` 拉取，compose 与 `.env`
模板取自同一个发布标签。需要回退点时用 `--version 1.0.4` 固定。

评估功能时加 `--with-demo`：播种一套虚构的组织、用户、用户组与应用，审计链校验、
策略分层与职责分离当场可试。演示口令随机生成并写入 `.demo-password`，没有出厂演示口令，
正式部署请保持关闭。

常用参数：`--external-db`（已有 MySQL/Redis）、`--bind-loopback`（把网关收回
`127.0.0.1`，由前置层对外）、`--with-docs`（附带本地文档站）、`--registry <repo>`
（指向自建或云厂商仓库）、`--build`（镜像拉不动时改为源码构建）。完整说明见
[脚本部署](https://doc.nxi.devloom.cn/#/deploy/install-script)。

**源码部署。** 同样的栈，本地构建：

```bash
git clone https://github.com/dl-opensource/NexusIAM.git
cd NexusIAM/deploy
cp .env.example .env
docker compose -f docker-compose.yml pull
docker compose -f docker-compose.yml up -d
```

镜像发布于 Docker Hub 的 `devloom0/nexusiam-{server,console,docs}`，公开仓库匿名即可
`docker compose pull`，不需要登录。每次发布同时推进 `latest` 与与 git 标签同名的数字标签，
每个标签都是 `linux/amd64` 与 `linux/arm64` 多架构。网关用原生 nginx 加挂载配置，不单独发布镜像。

网关默认绑定 `0.0.0.0:9080`，安装完成的那一刻实例就对外可达。这是便利而非加密：容器内
nginx 只 `listen 80`，这一跳是明文 HTTP，TLS 必须另有落点——由云负载均衡终结 HTTPS 后
回源到 `HTTP_PORT`，或启用 `nginx/nexusiam.conf` 里注释的 443 server 块并挂载证书。
宿主机已有前置层时加 `--bind-loopback` 把网关收回回环。打开 <http://localhost:9080>
以 `admin` 登录；源码部署的口令是 `Nexusiam@2026`，安装脚本生成的口令写入
`.bootstrap-admin-password`。

> [!CAUTION]
> 该口令是仓库中公开的默认值，而网关默认就对外可达——安装结束的那一刻它是公网可尝试的。
> 账号带有强制改密标记，首次登录必须更换口令后才能进入控制台：这是装完要做的第一步，
> 不是事后的加固项。

建表与基础数据在首次启动时自动完成，不需要手工执行 DDL。存量库在启动时按增量方式对齐。

使用已有的 MySQL 与 Redis：

```bash
cd deploy
# 先在 .env 中设置 SPRING_DATASOURCE_* 与 SPRING_DATA_REDIS_*
docker compose -f docker-compose.yml -f docker-compose-external-db.yml up -d
```

配置项语义见 [`deploy/.env.example`](deploy/.env.example)。标注【必须修改】的
取值在生产环境必须更改：主密钥、数据库口令、对外基础地址与初始管理员口令。

## 环境要求

| 组件 | 版本 |
| --- | --- |
| JDK | 21 |
| MySQL | 8.4（或兼容实例） |
| Redis | 7.4 |
| Node.js | ≥ 22.18，pnpm ≥ 10（经 `corepack` 激活） |
| Docker Compose | 使用外部数据库覆盖层时需 v2.24.4 以上 |

## 源码构建

```bash
# 服务端
cd server && mvn clean package -DskipTests

# Java SDK
cd ../sdk && mvn install

# 控制台
cd ../console && corepack pnpm install && corepack pnpm build

# 文档站
cd ../docs-site && corepack pnpm install && corepack pnpm build
```

## 仓库结构

| 路径 | 内容 |
| --- | --- |
| `server/` | Spring Boot 应用：协议、身份、策略、同步、审计、品牌 |
| `sdk/` | 开放 API 的 Java 客户端，含 Spring Boot 自动装配 |
| `console/` | React + Ant Design 控制台、门户与登录页 |
| `docs/` | 文档正文与图片 |
| `docs-site/` | 由 `docs/` 构建的静态文档站 |
| `deploy/` | Compose 文件、Kubernetes 清单与 Helm 图表、网关配置与环境变量模板 |

## 测试

```bash
cd server && mvn test
cd ../sdk && mvn test
cd ../console && corepack pnpm test
```

服务端测试覆盖协议端点、策略求值、审计链、租户隔离、凭据处理与启动播种。SDK
测试把契约钉在后端接口目录上：字段改名会让构建失败，而不是在运行期表现为一个空值。
控制台测试断言权限码匹配、租户路径处理与菜单推导。

## 路线图

进行中的方向：

- 高级授权能力：PAR、DPoP、JAR、CIBA 与 Rich Authorization Requests
- SCIM `/.search`、`/Me` 与 ETag 并发控制
- 更多出站目录目标
- JWT 访问令牌的会话级即时失效
- 数据加密主密钥的轮换
- 更完整的部署指南与用户手册

明确不做：动态客户端注册、密码模式与 JWT 断言模式、SAML Artifact 绑定，以及
任何由管理员提供脚本的执行能力。

## 安全

安全缺陷请按 [SECURITY.md](SECURITY.md) 的方式私密报告，不要开公开 issue。
影响安全边界的取舍记录在 [docs/security/model.md](docs/security/model.md)。

## 参与贡献

先读 [CONTRIBUTING.md](CONTRIBUTING.md)：其中列出了改动必须通过的检查，包括存量库
的结构兼容，以及新增控制台路由必须同步登记权限点。

## 开发者寄语

身份层是所有系统的入口，也是最容易被拆成「社区版 + 企业版」的那一层。我们没有这样
做：协议、多租户、审计链、品牌化、同步与治理能力全部在这座仓库里，以 Apache-2.0
发布，你构建出来的产物就是完整的产品。

去读源码，改任何一行，把它部署在自己机房的某台机器上，然后为自己的组织长期维护它。

我们只提一个要求：把它当作你在凌晨三点被叫起来处理登录故障时，希望接手的那套系统来
写——报错要说清原因，配置要有可用的默认值，行为要能在事后被审计证明。

## 许可证

Apache License 2.0，见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。
