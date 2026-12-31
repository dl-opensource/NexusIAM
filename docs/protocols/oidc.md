# OIDC 与 OAuth 2.0

## 端点

所有地址相对 issuer。issuer 取 `NEXUSIAM_ISSUER`，未设置时取 `NEXUSIAM_BASE_URL` 去尾斜杠。

| 端点 | 路径 |
| --- | --- |
| 发现文档 | `/.well-known/openid-configuration` |
| OAuth 元数据 | `/.well-known/oauth-authorization-server` |
| 授权 | `/oauth2/authorize` |
| 令牌 | `/oauth2/token` |
| 用户信息 | `/userinfo` |
| 公钥集 | `/oauth2/jwks` |
| 内省 | `/oauth2/introspect` |
| 吊销 | `/oauth2/revoke` |
| 设备码申请 | `/oauth2/device_authorization` |
| 设备码验证 | `/oauth2/device_verification` |
| 同意页 | `/oauth2/consent` |
| RP 发起的登出 | `/connect/logout` |

多租户下同一组端点按请求所属租户返回不同的 issuer 与密钥集，见[多租户隔离](../security/model.md)。

## 授权类型

| grant | 支持 | 出厂默认 |
| --- | --- | --- |
| `authorization_code` | 是 | 是（除纯机器协议外） |
| `refresh_token` | 是 | 是 |
| `client_credentials` | 是 | 仅 `API` 协议应用 |
| `device_code` | 是 | 否，需显式开启 |
| `token_exchange`（RFC 8693） | 是 | 否，需显式开启 |
| `password` | 否 | — |
| `jwt-bearer`（RFC 7523） | 否 | — |

`password` 与 `jwt-bearer` 被排除不是遗漏：前者在授权服务器框架 1.0 起被移除，且把凭据暴露给每个接入方；后者没有对应实现，且与平台自有的委派机制语义重叠。

设备码流程通过选择「输入受限设备」应用模板开启；令牌交换需在应用的 grant 列表里显式声明。

## 客户端认证

只接受三种方式：`client_secret_basic`、`client_secret_post`、`none`（公共客户端）。`none` 不得与其他混用；公共客户端与 `client_credentials` 的组合被直接拒绝。

## PKCE

公共客户端恒定强制。机密客户端默认关闭，可显式开启。控制台自身的客户端强制 PKCE。

## 回调地址

注册进授权服务器时**按完整字符串精确比对**，带 `*.` 的通配项会被剔除而不是静默接受。因此：

- 配置 `https://app.example.com/*` 不会匹配 `https://app.example.com/cb`——写完整路径。
- 声明了授权码模式但没有可用的具体回调地址时，保存阶段即报错，不会等到登录时才发现。

登出回跳地址同样精确匹配。

## 令牌生命周期

| 令牌 | 默认 | 可配范围 | 配置键 |
| --- | --- | --- | --- |
| 授权码 | 300 秒 | 30–600 | `authorizationCodeTtlSeconds` |
| 访问令牌 | 3600 秒 | 60–86400 | `accessTokenTtlSeconds` |
| 刷新令牌 | 7 天 | 600–90 天 | `refreshTokenTtlSeconds` |
| 设备码 | 600 秒 | 60–3600 | `deviceCodeTtlSeconds` |
| JWT 直发 | 3600 秒 | 60–86400 | `jwtTtlSeconds` |

刷新令牌**每次使用即轮换**。旧令牌重放不会触发「吊销整个令牌家族」——该检测未实现，旧值只会因已被替换而校验失败。

## 作用域与声明

默认 scope：`openid profile email phone`。协议为 `OIDC` 或 `OAUTH2_PROXY` 时自动补 `openid`，声明刷新令牌能力时自动补 `offline_access`。

同意页对每个 scope 提供中文说明，未知 scope 落到兜底文案；平台恒定披露的项单独标注。

### 默认下发的声明

默认下发 16 项，不可按应用取消：

`sub`、`uuid`、`preferred_username`、`name`、`email`、`phone_number`、`picture`、`locale`、`tenant_id`、`tenant_code`、`principal_type`、`roles`、`groups`、`org_ids`、`act`、`delegation_id`

其中 `preferred_username`、`name`、`picture`、`locale` 要求 `profile`，`email` 要求 `email`，`phone_number` 要求 `phone`：只授予 `openid` 的客户端拿不到这六项，id_token、access_token 与 `/userinfo` 共用同一判定。`act` 与 `delegation_id` 只在委派场景（存在被代理主体）出现。其余八项不受 scope 约束。

可按应用追加内置声明（如 `real_name`、`employee_no`、`job_title`、`primary_org_name`、`permissions`）与租户自定义属性。`permissions` 只能配置在访问令牌上。追加与协议保留声明同名时会覆盖协议值，界面在候选项中标出这一点。

`sub` 的取值来源可配为用户主键、`uuid` 或邮箱，用于兼容已有系统的用户标识。

## 应用配置示例

```json
{
  "grantTypes": ["authorization_code", "refresh_token"],
  "scopes": ["openid", "profile", "email"],
  "clientAuthenticationMethods": ["client_secret_basic"],
  "accessTokenTtlSeconds": 1800,
  "refreshTokenTtlSeconds": 2592000,
  "requireProofKey": true,
  "requireAuthorizationConsent": true,
  "accessTokenExtraClaims": ["permissions"],
  "idTokenExtraClaims": ["employee_no"]
}
```

配置写入应用的协议参数列，由注册器同步到授权服务器的客户端注册记录。停用或归档应用会同步撤销注册，重新启用时再注册回来。

## 令牌治理

签发的令牌进入台账，可按应用、主体、scope 与状态检索，支持吊销与明文查看（后者需单独权限位，可整体关闭）。`/userinfo` 默认校验令牌是否已被吊销，校验依赖数据库，查库失败时**拒绝而非放行**。

## 未启用与受限能力

| 能力 | 状态 |
| --- | --- |
| 动态客户端注册（RFC 7591） | 端点不声明 |
| PAR、DPoP、JAR、CIBA、RAR | 当前实现未提供 |
| 刷新令牌重放的家族吊销 | 未实现 |
| 已签发 JWT 的即时吊销 | 部分支持：内省与 `/userinfo` 认吊销（见上节），但第三方资源服务器以 JWK 离线验签的 Bearer JWT 不受控，只在令牌自然过期后失效，见[安全模型](../security/model.md) |

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 应用与客户端的关系 | [应用与单点登录](../console/sso.md) |
| 单点登出 | [认证安全](../console/security.md) |
