# NexusIAM

**面向人员、服务与智能体的自托管身份与访问管理平台。**

多租户。协议完整。审计可验证。

[English](README.md) | 简体中文

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Java](https://img.shields.io/badge/Java-21-orange.svg)](https://openjdk.org/projects/jdk/21/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.3-6DB33F.svg)](https://spring.io/projects/spring-boot)
[![Node](https://img.shields.io/badge/Node-%E2%89%A522.18-339933.svg)](https://nodejs.org/)
[![antd](https://img.shields.io/badge/antd-6-1677FF.svg)](https://ant.design/)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

![NexusIAM 登录门户](.github/assets/portal-login.png)

---

## 项目简介

NexusIAM 是一个单体可部署的身份平台。它对周边应用提供 OIDC、OAuth 2.0、SAML 2.0、
CAS 与 SCIM 2.0，从已存有人员数据的系统拉取组织架构，并把每一次认证与授权决策记入
追加式哈希链。

一份构建产物服务多个租户。每个租户拥有独立的品牌、登录页、策略与配额，而协议端点、
签名密钥与审计按租户隔离。

## 核心特性

**双向协议覆盖。** NexusIAM 既是 OIDC 提供方，也是 SAML 服务提供方：可以向上联邦到
企业既有 IdP，同时向下为业务应用签发令牌。Forward Auth 让改不动的老系统也能接入同一
套登录。

**非人类身份是一等公民。** Agent、服务账号、API Key 与委派各有生命周期、信任等级、
工具级放行/拒绝规则、调用日志与速率限制，而不是共用一个静态密钥。

**审计可校验。** 审计日志追加写入并以哈希链串联，删除或篡改可被发现。令牌签发另立台账
并记录阶段事件，能回答「这个用户当前持有哪些有效令牌」与「这次授权在哪一跳失败」。

**授权决策可解释。** 角色与权限码结合策略 DSL，决策留痕并可在上线前模拟。临时权限需
审批、有时限、自动过期。

**同步能应对真实环境。** 支持 LDAP、AD、钉钉、飞书、企业微信、SCIM、CSV 与 JDBC 源。
分页与增量、试运行、显式冲突策略、删除检测，以及带重试台账的反向推送。

**换品牌不需要分叉。** 15 套内置主题预设携带完整 Design Token 契约，平台管理员还可
发布自建主题。预设以枚举 code 存储，绝不存任意 CSS 或 JavaScript，因此发布的主题不会
成为注入通道。

**国密与通用算法并存。** SM2 / SM3 / SM4 与 RSA / AES / SHA-2 并列，由配置选择。

## 架构

```mermaid
flowchart TB
    subgraph clients["Clients"]
        B["Browser"]
        A["Business application"]
        S["SDK / open API caller"]
    end

    subgraph edge["Edge"]
        G["nginx gateway<br/>protocol routing · issuer redirect"]
    end

    subgraph app["NexusIAM server (Spring Boot 3.3 / Java 21)"]
        P["Protocol layer<br/>OIDC · OAuth2 · SAML2 · CAS · SCIM2 · forward-auth"]
        C["Console API<br/>session + XSRF · permission codes"]
        O["Open API<br/>application token · per-dataset grants"]
        E["Policy engine<br/>DSL · AST budget · decision log"]
        Y["Sync engine<br/>paged · incremental · reverse push"]
        N["Non-human identity<br/>agents · keys · delegations · tool rules"]
        U["Audit<br/>append-only hash chain · token ledger"]
    end

    subgraph data["State"]
        M[("MySQL 8.4")]
        R[("Redis 7.4<br/>sessions · locks · rate limits")]
        J["Signing keys<br/>RSA · EC · SM2"]
    end

    B --> G
    A --> G
    S --> G
    G --> P
    G --> C
    G --> O
    P --> E
    C --> E
    O --> E
    P --> U
    C --> U
    O --> U
    E --> M
    Y --> M
    N --> M
    U --> M
    P --> R
    C --> R
    O --> R
    P --> J
```

## 登录时序

```mermaid
sequenceDiagram
    participant U as Browser
    participant App as Business app
    participant N as NexusIAM
    participant IdP as Upstream IdP

    U->>App: access protected page
    App->>U: 302 to /oauth2/authorize
    U->>N: authorize (PKCE S256)
    alt upstream federation
        N->>IdP: AuthnRequest / authorize
        IdP-->>N: assertion / code
        N->>N: verify signature, audience, InResponseTo
    else local credentials
        U->>N: password / passkey / TOTP / push
    end
    N->>N: policy decision + risk step-up
    N-->>U: 302 with code
    U->>App: code
    App->>N: POST /oauth2/token (code + verifier)
    N-->>App: id_token + access_token + refresh_token
    App->>N: /userinfo
    N-->>App: claims
    N->>N: append token ledger + audit chain
```

## 协议支持

| 协议 / 能力 | 状态 | 说明 |
| --- | :---: | --- |
| OIDC / OAuth 2.0 授权码 + PKCE | ✅ | 公共客户端强制 S256 |
| 刷新令牌 / 客户端凭据 | ✅ | 刷新令牌每次使用即轮换 |
| 设备授权许可（RFC 8628） | ✅ | 用户码 + 同意页 |
| 令牌交换（RFC 8693） | ✅ | |
| 令牌内省 / 吊销 | ✅ | 另有强制吊销过滤器 |
| 后端通道 / 前端通道登出 | ✅ | 按客户端签发 `logout_token` |
| SAML 2.0 作为 IdP | ✅ | 断言签名、可选加密、元数据 |
| SAML 2.0 作为 SP | ✅ | 强制校验断言签名；可选签名 `AuthnRequest` |
| CAS 服务端 | ✅ | |
| SCIM 2.0 服务端（入站） | ✅ | PATCH、bulk、filter、排序、分页 |
| SCIM 2.0 客户端（出站） | ✅ | 逐应用投递台账与重试 |
| Forward Auth / 反向代理 | ✅ | 失败即拒绝 |
| 动态客户端注册（RFC 7591） | ⛔ | 刻意不启用 |
| `jwt-bearer` / `password` 许可 | ⛔ | 刻意不启用 |
| CIBA · PAR · DPoP · JAR | ⬜ | 路线图 |
| SAML Artifact 绑定 / 入站加密断言 | ⛔ | 刻意不实现 |
| SCIM `/.search`、`/Me`、ETag | ⬜ | 路线图 |

`⛔` 表示刻意不实现，而非遗漏。理由记录在代码中它所保护的边界旁边。

## 界面截图

| | |
| :---: | :---: |
| ![概览](.github/assets/console-overview.png) | ![用户](.github/assets/console-users.png) |
| **概览** — 会话、风险与资源计数 | **用户目录** — 用户、组织、自定义属性 |
| ![应用](.github/assets/console-apps.png) | ![主题](.github/assets/console-themes.png) |
| **应用管理** — 协议配置与授权 | **主题预设** — 15 套内置预设，实时预览 |
| ![策略](.github/assets/console-policies.png) | ![审计](.github/assets/console-audit.png) |
| **策略** — DSL 编辑与决策模拟 | **审计** — 追加式哈希链 |

截图使用本地演示数据。

## 快速开始

```bash
git clone https://github.com/dl-opensource/NexusIAM.git
cd NexusIAM/deploy
docker compose -f docker-compose.yml up -d --build
```

网关绑定在 `127.0.0.1:9080`。打开 <http://localhost:9080>，用
`admin` / `Nexusiam@2026` 登录。

> **该口令是公开的出厂默认值。** 账号已被标记为首次登录强制改密。对外暴露实例前请先修改。

首次启动自动建表并播种参考数据，无需手工执行 DDL。存量库在启动时按增量方式补齐。

使用已有 MySQL 或 Redis：

```bash
cd deploy
# 先在 .env 中设置 SPRING_DATASOURCE_* 与 SPRING_DATA_REDIS_*
docker compose -f docker-compose.yml -f docker-compose-external-db.yml up -d
```

配置项说明见 [`deploy/.env.example`](deploy/.env.example)。标注 `【必须修改】`
的项在生产环境必须修改：主密钥、数据库口令、对外基址与初始管理员口令。

## 环境要求

| 组件 | 版本 |
| --- | --- |
| JDK | 21 |
| Maven | 3.9 |
| Node.js | 22.18 及以上 |
| pnpm | 10，通过 corepack 激活 |
| MySQL | 8.4 |
| Redis | 7.4 |

运行期必须有 Redis 承载会话。Node 最低 22.18 是因为控制台测试依赖原生 TypeScript
类型剥离。

## 源码构建

```bash
# 服务端
cd server && mvn test

# Java SDK
cd sdk && mvn test

# 控制台
cd console
corepack enable
corepack pnpm install
corepack pnpm test
corepack pnpm build
```

必须用 `corepack`：项目通过 `packageManager` 钉住 pnpm 10 并以 `engine-strict`
强制校验，旧版 pnpm 会在安装阶段直接失败。

控制台开发服务器，代理到运行中的后端：

```bash
cd console
NEXUSIAM_BACKEND=http://127.0.0.1:8080 corepack pnpm dev
```

不用 Docker 直接运行服务端时必须设置 `MYSQL_USER` 与 `MYSQL_PASSWORD`：这两个
占位符没有默认值，缺失时启动即失败。Compose 路径提供
`SPRING_DATASOURCE_USERNAME` 与 `SPRING_DATASOURCE_PASSWORD`，会覆盖它们。

## 仓库结构

| 路径 | 内容 |
| --- | --- |
| `server/` | Spring Boot 应用、建表脚本、启动播种 |
| `console/` | React 管理控制台 |
| `sdk/` | 开放 API 的 Java 客户端 SDK |
| `deploy/` | Docker Compose、nginx 与 Kubernetes 清单 |
| `docs-site/` | 文档站骨架 |

## 测试

全部测试离线运行，不需要 MySQL、Redis 或网络：服务端台架使用 MySQL 兼容模式的内置
数据库与内存缓存模板。

| 套件 | 命令 | 用例数 |
| --- | --- | --- |
| 服务端 | `cd server && mvn test` | 3046 |
| Java SDK | `cd sdk && mvn test` | 72 |
| 控制台 | `cd console && corepack pnpm test` | 45 |

## 路线图

- CIBA、推送授权请求、DPoP、请求对象
- 共享信号 / CAEP / RISC
- SCIM `/.search`、`/Me` 与 ETag 并发控制
- 更多出站目录目标与账号合并
- 特权访问的凭据保管与会话录制
- 控制台正文国际化（机制已具备，页面文案尚未接入）
- 用户手册、部署指南与接入指南

## 安全

漏洞请私密报告至 **opensource@devloom.cn**，不要开公开 issue。详见
[SECURITY.md](SECURITY.md)。

若干出厂默认值不适用于生产，已在 `deploy/.env.example` 中标注。特别注意：
`CORS_ALLOWED_ORIGINS` 绝不可设为 `*`；保存生成主密钥的数据卷绝不可丢失。

## 参与贡献

欢迎 issue 与 PR。请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md)，其中列出了改动必须
通过的检查，包括空库与存量库两种情况下的建表兼容性，以及新增控制台路由的权限点登记。

本项目遵循 [Contributor Covenant](CODE_OF_CONDUCT.md)。

## 许可证

[Apache License 2.0](LICENSE)。

分发产物按各自许可打包了第三方组件，其中一个 JDBC 驱动为 GPLv2 附 Universal FOSS
Exception。[NOTICE](NOTICE) 记录了归属声明与该组合的分发依据。
