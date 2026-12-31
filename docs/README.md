# NexusIAM 文档

本目录是 NexusIAM 文档的唯一正文来源。文档站
[doc.nxi.devloom.cn](https://doc.nxi.devloom.cn) 在构建期直接读取这里的 Markdown，
因此仓库内浏览与站点内容始终一致。

在 GitHub 上可以直接阅读本页链接到的每个文件；站点版式、目录树与站内搜索见文档站。

## 开始使用

| 文档 | 内容 |
| --- | --- |
| [产品概览](start/overview.md) | 定位、能力构成、运行形态 |
| [快速开始](start/quickstart.md) | 五分钟得到一套可登录的实例 |
| [核心概念](start/concepts.md) | 租户、主体、应用、角色、权限点、策略的边界 |
| [系统架构](start/architecture.md) | 过滤链、数据访问、启动序列、密钥层次、策略引擎 |

## 控制台导览

按职责域分组，逐页说明字段语义、生效规则与界面截图。

| 分组 | 覆盖 |
| --- | --- |
| [控制台外壳](console/shell.md) | 布局、导航、命令面板、标签页、租户切换、偏好 |
| [身份管理](console/identity.md) | 组织架构、用户、用户组、自定义属性、邀请码、口令策略 |
| [身份同步](console/sync.md) | 身份源、同步任务、冲突策略、反向推送 |
| [应用与单点登录](console/sso.md) | 应用、签名密钥、SAML、CAS、协议转换、代理路由、上游、令牌 |
| [授权与策略](console/authz.md) | 角色、权限点、策略 DSL、应用授权、主体角色、决策日志 |
| [认证安全](console/security.md) | 会话、会话策略、设备、风险与 IP 信誉、MFA |
| [行为分析](console/analytics.md) | 告警、检测规则、行为基线 |
| [非人类身份](console/nhi.md) | 服务账号、API 密钥、Agent、委派、调用日志 |
| [治理与合规](console/governance.md) | 审批处置、临时权限、访问审查、审批流 |
| [审计日志](console/audit.md) | 查询、验真、导出 |
| [通知与集成](console/notify.md) | 模板、发送日志、邮件、短信、Webhook |
| [平台设置](console/platform.md) | 租户、联邦、系统配置、扩展、词条、资产、存储、开放 API |

## 品牌与门户

| 文档 | 内容 |
| --- | --- |
| [品牌配置](brand/configuration.md) | 名称、标识、配色、形状、背景、页脚与自定义字段 |
| [主题与设计令牌](brand/theming.md) | 三层装配、15 套预设、令牌覆盖、平台自建主题 |
| [登录页定制](brand/login-pages.md) | 五种页面类型、四种版式、登录方式与第三方按钮 |
| [用户门户](brand/portal.md) | 账号、应用、安全、会话、消息与治理自助 |

## 协议与接入

| 文档 | 内容 |
| --- | --- |
| [OIDC 与 OAuth 2.0](protocols/oidc.md) | 端点、grant、作用域、声明、令牌生命周期 |
| [SAML 2.0](protocols/saml.md) | IdP 与 SP 两侧、签名与加密、NameID、属性 |
| [CAS 与 SCIM 2.0](protocols/cas-scim.md) | 票据与校验端点；SCIM 端点、分页、批量与边界 |
| [上游身份联邦](protocols/federation.md) | 类型、JIT、账号关联、属性映射、出站边界 |
| [目录同步与供给](protocols/provisioning.md) | 入站、应用开通、反向推送与一致性建议 |
| [协议转换与反向代理](protocols/bridge.md) | 跨协议桥接与网关路由 |

## 开发者

| 文档 | 内容 |
| --- | --- |
| [开放 API](dev/open-api.md) | 链路区别、鉴权、出厂操作、授权、限流 |
| [服务账号与 Agent 身份](dev/nhi-identity.md) | 机器主体、工具准入、委派收敛 |
| [Forward Auth 网关接入](dev/forward-auth.md) | 端点、头契约、状态码语义、部署约束 |
| [Java SDK](dev/sdk.md) | 坐标、用法、自动装配、能力边界 |

## 部署与运维

| 文档 | 内容 |
| --- | --- |
| [脚本部署](deploy/install-script.md) | 一条命令完成安装：参数、环境文件、外部数据库、域名与反代 |
| [Docker Compose 部署](deploy/compose.md) | 拓扑、镜像来源、端口与绑定、卷、健康检查 |
| [Kubernetes 部署](deploy/kubernetes.md) | 原始清单与 Helm 图表、清单划分、探针、多副本主密钥、指标抓取 |
| [配置项参考](deploy/configuration.md) | 分组、必改项、未透传变量、重启边界 |
| [反向代理与 TLS](deploy/reverse-proxy.md) | 头传递、路由、租户域名、文档站域名 |
| [备份、升级与回滚](deploy/backup-upgrade.md) | 备份范围、恢复顺序、升级核对、审计容量 |
| [故障排查](deploy/troubleshooting.md) | 按现象定位 |

## 安全与合规

| 文档 | 内容 |
| --- | --- |
| [安全模型](security/model.md) | 信任边界、隔离、密钥、令牌、代码执行面、已知边界 |
| [审计链与取证](security/audit-chain.md) | 链结构、可检出范围、外部锚定、取证流程 |
| [生产加固清单](security/hardening.md) | 必做、建议与合规相关项 |

## 参与项目

| 文档 | 内容 |
| --- | --- |
| [源码构建与本地开发](guide/development.md) | 环境、构建、测试、目录约定 |
| [贡献流程](guide/contributing.md) | 提交前检查、改动约束、文档要求 |

## 撰写约定

- 只写代码里成立的事实；能给默认值与取值范围就给。
- 未实现的能力明确标注，不写成「支持」。
- 界面截图来自本仓库构建的产物，不使用生产环境数据。
- 图片放在 `img/` 下，正文以 `../img/<name>.png` 相对路径引用，GitHub 与站点共用一份。
