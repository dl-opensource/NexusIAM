# 应用与单点登录

本分组是协议层的控制台入口，共九页：应用、签名密钥、SAML 服务提供方、CAS 服务、协议转换、反向代理路由、上游身份提供方、账号关联、令牌与授权。

## 应用

`/sso/apps`，权限码 `app:read`。

应用是接入系统的抽象。一个应用同时携带「在门户里怎么展示」与「用什么协议握手」两类信息。

### 协议

| 协议 | 握手方式 | 是否需要客户端凭据 |
| --- | --- | --- |
| `OIDC` | 授权码 + 发现 + JWKS | 是（公共客户端除外） |
| `OAUTH2_PROXY` | 供 oauth2-proxy 使用的 OAuth 2.0 | 是 |
| `SAML2` | 浏览器断言 | 否 |
| `CAS` | ticket 校验 | 否 |
| `JWT` | 平台直接签发 JWT 给业务系统 | 否（不注册客户端、不签发 client_id/secret） |
| `PROXY` | 平台代管会话并回源 | 否 |
| `FORWARD_AUTH` | 网关子请求判定 | 否 |
| `API` | 纯机器调用 | 是 |

### 关键字段

| 字段 | 说明 |
| --- | --- |
| `code` | 应用编码，租户内唯一，形如 `^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$` |
| `client_id` | 协议客户端标识，**跨租户全局唯一**，留空时以 `nxi_` 前缀自动生成 |
| `authorization_mode` | `EXPLICIT` / `POLICY` / `ALL`，决定谁能单点登录 |
| `sso_initiation` | `SP` / `IDP` / `BOTH`，控制发起方向 |
| `visible_in_portal` | 是否在门户「我的应用」中出现 |
| `mfa_policy_id` | 逐应用覆盖 MFA 策略 |
| `provisioning_enabled` | 是否向该应用推送账号 |

### 接入模板

模板目录是静态代码，不落库，分两层：

- **接入形态**（7 种）：单页应用、服务端 Web 应用、移动端/桌面客户端、机器对机器、输入受限设备、SAML 服务提供方、CAS 服务。
- **具名模板**（15 个）：覆盖自研应用与常见开源/云产品的参数组合。

模板给出的回调地址带 `{host}` 占位，**只作为填写线索，不会自动写入白名单**。这样做的目的是避免模板值被当成权威配置，导致实际部署时回调地址与真实域名不一致。

![应用管理](../img/console-apps.png)

### 密钥轮换

应用凭据的明文只在创建成功的响应中返回一次，库内保存密文、哈希与指纹。轮换后旧值在宽限期内仍可校验（默认 7 天，`nexusiam.app.secret-grace-days`），避免调用方来不及切换造成中断。

## 签名密钥

`/sso/signing-keys`，权限码 `key:read`。

| 项 | 取值 |
| --- | --- |
| 算法 | 密钥规格 `RSA2048`（默认）/ `RSA4096` / `EC-P256` / `EC-P384` / `SM2`，落库的 JWS 算法相应为 `RS256` / `ES256` / `ES384` / `SM2`。生成请求也接受算法名，但 `RS256`/`RS384`/`RS512` 一律归到 `RSA2048`：填 `RS512` 得到的仍是 2048 位 RSA 密钥并按 `RS256` 签发，需要 4096 位时直接选 `RSA4096` |
| 用途 | `SIGNING` / `ENCRYPTION` |
| 归属 | 租户级；`tenant_id = 0` 为平台级 |

生命周期：**生成 → 激活 → 轮换 → 退役 → 吊销**。新生成的密钥处于待激活状态，不参与签发；激活时同组（租户 × 算法 × 用途）原活跃密钥降级为退役，并在宽限期内继续用于验签，使已签发的令牌不会立刻失效；吊销后从所有查询、JWKS 与验签集合中移除。

私钥以 PKCS#8 加密后落库，公钥明文存储并只读展示。任何接口出参、日志与审计明细中只出现密钥标识与公钥指纹。

**没有激活的签名密钥时，令牌签发会回落到一把内存兜底密钥**：不落库、重启即失效、已签发令牌全部无法验签。因此首次部署必须在此页生成并激活一把密钥，播种流程也会自动完成这一步。

![签名密钥](../img/console-signing-keys.png)

## SAML 服务提供方

`/sso/saml-sps`，权限码 `sso:read`。

平台作为身份提供方向 SAML 应用签发断言的登记表。

| 配置 | 默认 | 说明 |
| --- | --- | --- |
| `sign_assertion` | 开 | 对断言签名 |
| `sign_response` | 关 | 对响应签名；与断言签名同时开启会增大报文体积 |
| `encrypt_assertion` | 关 | 加密断言，需要应用提供加密证书 |
| `want_authn_requests_signed` | 关 | 要求应用签名其认证请求 |
| `name_id_format` | — | 四种格式：`unspecified`（用户名）、`emailAddress`、`persistent`（按租户+用户+SP 派生）、`transient`（一次性随机） |
| `attribute_mapping` | 默认六项 | 「IAM 字段 → SAML 属性名」，未配置时释放用户名、邮箱、显示名、电话、组织名与角色 |

签名算法支持 RSA-SHA256/384/512 与 ECDSA-SHA256/384，`rsa-sha1` 在签发与验签两侧都不接受。

元数据地址：`GET /saml2/metadata`（平台级）与 `GET /saml2/{租户编码}/metadata`（租户级）。无可用签名密钥时返回 503 并说明原因。

![SAML 服务提供方](../img/console-saml-sps.png)

## CAS 服务

`/sso/cas-services`，权限码 `sso:read`。

| 项 | 说明 |
| --- | --- |
| 协议版本 | 1.0（纯文本 yes/no）、2.0（XML）、3.0（XML 带属性块），默认 3.0 |
| 服务匹配 | 正则全匹配语义（不是前缀匹配），带运行期时间预算防止回溯爆炸 |
| 属性释放 | 按服务配置决定回传哪些属性 |
| 代理 | 允许代理列表 + 代理链深度上限；PGT 回调失败时仍发放 ST 但不发放 PGT |
| 签名 | 可选对校验响应签名 |

页面提供「试算」入口：输入一个 service URL，返回是否命中该服务的匹配规则及原因，避免上线后才发现正则写错。

校验端点：`/cas/validate`、`/cas/serviceValidate`、`/cas/p3/serviceValidate`、`/cas/proxyValidate`、`/cas/proxy`。不支持 `format=JSON`。

![CAS 服务](../img/console-cas-services.png)

## 协议转换

`/sso/protocol-bridges`，权限码 `sso:read`。

用于「应用只会说 A 协议、身份来源只会说 B 协议」的场景。典型组合：存量 CAS 客户端对接仅支持 OIDC 的上游企业身份源。转换记录定义两侧协议、映射关系与生效租户。

![协议转换](../img/console-protocol-bridges.png)

## 反向代理路由

`/sso/proxy-routes`，权限码 `sso:read`。

为 `FORWARD_AUTH` 与 `OAUTH2_PROXY` 两种模式维护路由表：匹配前缀或主机、上游地址、要求的 scope 与角色、Cookie 域、会话时长、请求头映射与是否剥离前缀。

页面提供**模拟**入口：给定一个请求路径与主体，返回该请求会命中哪条路由、判定结果与注入的身份头，配置变更可先验证再上线。

![反向代理路由](../img/console-proxy-routes.png)

## 上游身份提供方

`/sso/upstream-idps`，权限码 `upstream:read`。

把登录动作委托给外部身份系统。与「身份源」的区别见[核心概念](../start/concepts.md)：这一项走浏览器跳转，用于登录；身份源走服务端拉取，用于搬数据。

### 支持的类型

OIDC、OAuth 2.0、SAML 2.0、CAS、钉钉、飞书、企业微信、微信、QQ、微博、GitHub、Google、Microsoft Entra ID。

LDAP 被明确排除并给出中文说明：它是目录同步协议，不存在浏览器授权流程。

### 通用配置

| 配置 | 说明 |
| --- | --- |
| `show_on_login_page` | 是否在登录页出现按钮 |
| `auto_provision` | 首次登录自动建档（默认开） |
| `jit_enabled` | 每次登录刷新受管字段（默认开） |
| `account_link_policy` | `AUTO_BY_EMAIL` / `FIRST_LOGIN_MANUAL` / `FORBIDDEN` / `ADMIN_ONLY` |
| `target_org_id` / `org_landing_mode` | 建档落位组织与归属跟随策略 |
| `default_roles` | 建档时授予的角色 |
| `attribute_mapping` | 上游声明 → IAM 字段 |

### JIT 的可覆盖范围

自动刷新只允许覆盖 `email`、`mobile`、`nickname`、`displayName`、`realName`、`avatar` 六个字段。**状态字段被刻意排除**：否则一次上游登录就能把已停用的账号刷回可用状态。组织归属、用户类型同样不在白名单内。

刷新失败不阻断本次登录，只记录告警。

### 账号关联策略

| 策略 | 行为 |
| --- | --- |
| `AUTO_BY_EMAIL` | 按邮箱自动关联已有账号；未验证邮箱必须落在受信域名白名单内才允许关联 |
| `FIRST_LOGIN_MANUAL` | 首次登录要求用户以本平台账号认领，认领令牌走 HttpOnly Cookie，默认有效期 600 秒 |
| `ADMIN_ONLY` | 只接受管理员预先建立的关联 |
| `FORBIDDEN` | 禁止关联，即便历史关联存在也拒绝登录 |

### 出站安全边界

上游配置中的地址由服务端发起请求，因此受 SSRF 约束：默认拒绝私网端点；即使显式放开，环回、链路本地（含元数据地址）与运营商级网段仍一律拒绝。回跳地址需命中白名单。匿名端点按来源 IP 限流，Redis 不可用时拒绝而非放行。

![上游身份提供方](../img/console-upstream-idps.png)

## 账号关联

`/sso/user-links`，权限码 `upstream:read`。

展示「外部身份 ↔ 本平台用户」的绑定关系，支持手工建立与解除。

关联表用一个判别列区分来源：`ID_SOURCE`（目录同步）与 `UPSTREAM_IDP`（登录联邦）。两类记录的主键空间重叠，缺少判别列会让同步与联邦互相误读对方的记录。唯一键包含租户，因为同一家身份提供方给不同租户返回的主体标识可能相同。

![账号关联](../img/console-user-links.png)

## 令牌与授权

`/sso/tokens`，权限码 `oidc-token:read`。

令牌台账，按应用、主体、scope 与状态检索已签发的访问令牌与刷新令牌记录。支持吊销与明文查看（后者需单独权限位并可整体关闭），刷新记录归类为「轮换」而非「吊销」，与协议语义一致。

吊销来源被区分记录：用户自助撤回、管理员吊销、超时清理、单点登出、会话劫持处置、改密联动、并发策略挤出、告警自动处置等，便于事后判断一次失效是谁触发的。

![令牌与授权](../img/console-tokens.png)

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 端点、grant 与声明配置 | [OIDC 与 OAuth 2.0](../protocols/oidc.md) |
| 断言与绑定细节 | [SAML 2.0](../protocols/saml.md) |
| Forward Auth 头契约 | [Forward Auth 网关接入](../dev/forward-auth.md) |
| 上游联邦的完整流程 | [上游身份联邦](../protocols/federation.md) |
