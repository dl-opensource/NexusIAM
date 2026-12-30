# CAS 与 SCIM 2.0

## CAS

平台实现 CAS 1.0 / 2.0 / 3.0，默认版本 3.0，无法识别的版本值回落 3.0。

### 端点

| 端点 | 形态 |
| --- | --- |
| `GET /cas/login` | 发起登录，参数 `service`、`pgtUrl`、`renew`、`gateway` |
| `GET|POST /cas/logout` | 登出 |
| `GET /cas/validate` | 1.0，纯文本 `yes` / `no` |
| `GET /cas/serviceValidate` | 2.0 XML，无属性块 |
| `GET /cas/p3/serviceValidate` | 3.0 XML，含属性块 |
| `GET /cas/proxyValidate` | ST 与 PT 均可，PT 输出代理链 |
| `GET /cas/proxy` | 用 PGT 换 PT，参数 `pgt`、`targetService` |

校验参数为 `service`、`ticket`、`pgtUrl`。**不支持 `format=JSON`**：需要 JSON 的客户端应改走 OIDC。

### 票据

| 类型 | 前缀 | 默认时长 | 说明 |
| --- | --- | --- | --- |
| TGT | — | 8 小时 | 会话级票据 |
| ST | `ST-` | 30 秒 | 严格一次性 |
| PGT | — | 8 小时 | 代理授予票据 |
| renew nonce | — | 600 秒 | 强制重认证去重 |

代理链有深度上限。PGT 回调失败时仍然发放 ST，但不发放 PGT——不能让一次代理配置错误连带阻断普通登录。

### 服务注册

服务匹配使用正则，语义是**全匹配**而非前缀匹配，并带运行期时间预算防止灾难性回溯。控制台的 CAS 服务页提供试算入口，输入一个 URL 即可看到是否命中及原因。

属性释放、允许代理列表与是否签名校验响应按服务单独配置。

### 单点登出

对配置了登出地址的服务，以 POST 投递 `logoutRequest`。

## SCIM 2.0

平台是 **SCIM 服务端**，供上游身份系统把用户与组推进来。基础路径 `/scim/v2`。

### 端点

| 资源 | 方法 |
| --- | --- |
| `/Users` | GET（列表与过滤）、POST |
| `/Users/{id}` | GET、PUT、PATCH、DELETE |
| `/Groups` | GET、POST |
| `/Groups/{id}` | GET、PUT、PATCH、DELETE |
| `/Bulk` | POST |
| `/Schemas`、`/ResourceTypes`、`/ServiceProviderConfig` | GET |

### 未实现

| 项 | 状态 |
| --- | --- |
| `POST /Users/.search` | 未实现，用 GET + `filter` 表达 |
| `/Me` | 未实现 |
| ETag / `If-Match` / `If-None-Match` | 未实现，`ServiceProviderConfig` 明确广告 `etag.supported = false` |

`filter`、`patch`、`bulk`、`sort`、`changePassword` 为真，认证方案广告 Bearer 与 `X-Api-Key`。

### 分页与批量

| 项 | 取值 |
| --- | --- |
| 分页参数 | `startIndex`（1 起始）、`count` |
| 默认页大小 | 100 |
| 上限 | 200，超出按上限截断或返回 400 |
| 批量 | 单次最多 100 条、1 MiB，超限整批 413 |
| 单条 PATCH 操作数 | 上限 1000 |

### 鉴权与边界

SCIM 走独立的无状态过滤链，只接受 API 密钥或 Bearer 令牌，错误响应遵循 RFC 7644 而非平台统一信封，保证标准客户端能解析。

权限复用 `user:*` 与 `group:*`，可通过开关关闭权限校验（仅限内网验证场景）。此外：

- 平台租户禁止写入。
- 租户停用或到期时当场拒绝。
- 配额超限返回 429。

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 把数据推给外部系统 | [目录同步与供给](../protocols/provisioning.md) |
| 存量 CAS 应用接新身份源 | [协议转换与反向代理](../protocols/bridge.md) |
