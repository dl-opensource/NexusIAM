# SAML 2.0

平台同时承担两个角色：向下游应用做身份提供方（IdP），以及把登录委托给上游身份系统做服务提供方（SP）。

## 作为身份提供方

### 端点

| 用途 | 路径 |
| --- | --- |
| 元数据 | `GET /saml2/metadata`、`GET /saml2/{租户编码}/metadata` |
| 单点登录（Redirect） | `GET /saml2/sso`、`GET /saml2/{租户编码}/sso` |
| 单点登录（POST） | `POST /saml2/sso`、`POST /saml2/{租户编码}/sso` |
| IdP 发起 | `GET /saml2/sso/initiate/{应用编码}` 及租户变体 |
| 单点登出 | `GET|POST /saml2/slo` 及租户变体 |

元类型 `application/samlmetadata+xml`，响应头 `Cache-Control: no-store`。没有可用签名密钥时返回 503 并在错误页里直接指出需要先生成并激活一把签名密钥。

实体标识按 `{base}/saml2[/{租户编码}]` 推导。**元数据里的 issuer 与获取元数据所用的 URL 必须完全一致**，否则上游会因受众不匹配拒绝断言，报错通常只是 `Invalid audience`，很难反推原因。

### 签名与加密

| 项 | 支持 |
| --- | --- |
| 签名算法 | RSA-SHA256 / SHA384 / SHA512、ECDSA-SHA256 / SHA384 |
| 摘要算法 | SHA-256 / SHA-384 / SHA-512 |
| 规范化 | 签发固定用独占 XML 规范化（SignedInfo 与引用变换都是）；验签的白名单额外容纳独占带注释、c14n 1.0 与 c14n 1.0 带注释，以放行仍用 c14n 1.0 的老 IdP |
| SHA-1 系 | 不接受，签发与验签两侧都排除 |
| 断言加密 | Element 级，内容算法 AES-256-CBC，密钥传输 RSA-OAEP |
| Artifact 绑定 | 不支持 |

每个 SAML 应用独立配置是否签名断言、是否签名响应、是否加密断言、是否要求对端签名认证请求，默认「签断言、不签响应、不加密、不强制对端签名」。

### 断言内容

NameID 支持四种格式：

| 格式 | 取值 |
| --- | --- |
| `unspecified` | 用户名 |
| `emailAddress` | 邮箱，缺失即拒绝签发 |
| `persistent` | 按「租户 + 用户 + SP 实体」派生的稳定标识 |
| `transient` | 一次性随机值 |

属性映射的语义是「IAM 字段 → SAML 属性名」。可映射字段共 16 个：用户名、显示名、邮箱、电话、头像、语言、用户标识、租户标识与编码、主体类型、组织名、组织列表、用户组、角色、本次登录时间、是否已完成多因素；另有 `attr.` 前缀取扩展属性。其中「本次登录时间」取的是会话建立那一刻，不是上一次登录，且格式化为 UTC 的 `yyyy-MM-dd'T'HH:mm:ss'Z'`，与库里的本地时间不是同一时区。

未配置映射时释放默认六项：用户名、邮箱、显示名、电话、组织名、角色。

## 作为服务提供方（对接上游 IdP）

### 端点

| 用途 | 路径 |
| --- | --- |
| 断言消费（ACS） | `POST /sso/upstream/{租户编码}/{配置编码}/callback` |
| 本方元数据 | `GET /sso/upstream/{租户编码}/{配置编码}/saml/metadata` |

ACS 是唯一推导源头：SP 实体标识由 ACS 去掉后缀得到，元数据地址再由实体标识加后缀得到。三条路径各自独立推导会因 issuer 与 base-url 配置差异而分叉，表现为「上游登录成功、断言被拒」。

### 配置

| 字段 | 说明 |
| --- | --- |
| `idpEntityId` | 上游实体标识 |
| `idpSsoUrl` | 上游 SSO 地址 |
| `idpSloUrl` | 上游登出地址 |
| `idpMetadataXml` / `metadataUrl` | 元数据来源，二选一 |
| `idpCertificate` | 验签证书 |
| `authnRequestBinding` | `REDIRECT`（默认）或 `POST` |
| `signAuthnRequest` | 是否签名认证请求，默认关 |
| `signingKeyId` | 使用哪把签名密钥 |
| `nameIdFormat` | 要求的 NameID 格式 |
| `forceAuthn` / `gateway` | 强制重认证、已登录即直通 |

签名认证请求时，签名位置随绑定方式分叉：POST 绑定内嵌签名，Redirect 绑定使用查询串上的分离签名。本方元数据中的 `AuthnRequestsSigned` 与「实际是否签名」读取同一个解析结果，因此不会出现元数据声明与行为不一致，上游按元数据预注册之后开启签名也无需重新登记。

### 当前范围

| 能力 | 状态 |
| --- | --- |
| 消费上游 HTTP-POST 断言 | 支持 |
| 上游 IdP 发起（IdP-Initiated） | 不支持 |
| 入站加密断言 | 不支持 |
| Artifact 绑定 | 不支持 |

## 防护细节

RelayState 上限按方向分两处：本方作为 SP 生成 AuthnRequest 时，一次性 state 超过 80 字节当场报错而不是静默丢弃（超长只会是拼接写错）；作为 IdP 时按 UTF-8 计的上限为 512 字节，覆盖入站请求携带的 RelayState 与 SP 配置的 `defaultRelayState`，超限返回 RequestDenied。压缩请求有解压炸弹上限；元数据解析有体积上限；时钟偏移容忍 300 秒。匿名端点按来源 IP 限流，Redis 不可用时拒绝。

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 应用侧登记界面 | [应用与单点登录](../console/sso.md) |
| JIT 与账号关联 | [上游身份联邦](../protocols/federation.md) |
