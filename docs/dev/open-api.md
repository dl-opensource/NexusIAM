# 开放 API

面向系统间调用的稳定接口面，与控制台管理 API 是两条独立链路。

## 两条链路的区别

| | 控制台 API | 开放 API |
| --- | --- | --- |
| 前缀 | `/api/v1/**` | `/open/v1/**` |
| 凭据 | 会话或机器凭证 | 仅 `Authorization: Bearer <access_token>` |
| 授权 | 按权限点 | 按「应用 × 权限码」的开放接口授权 |
| 状态 | 有会话 | 无状态 |
| 网关 | 显式反代 | 显式反代（缺失时会落进 SPA 返回 HTML，调用方看到的是页面而不是 JSON） |

开放 API **不复用控制台会话**：浏览器会话凭据出现在服务端调用里会让一次日志泄露变成平台级权限泄露。

## 取得令牌

以应用的客户端凭据走 `client_credentials`：

```bash
curl -s -X POST https://iam.example.com/oauth2/token \
  -u 'client_id:client_secret' \
  -d 'grant_type=client_credentials&scope=openid'
```

拿到的 access_token 即为开放 API 的调用凭据。要求：

- 令牌必须携带 scope；没有 scope 的令牌（典型是 id_token）被拒绝。
- 令牌所属租户必须与客户端应用的租户一致，否则 403。
- `X-Tenant-Code` 只表达意图，不作为身份依据。

## 出厂操作

| 分组 | 能力 |
| --- | --- |
| `/me` | 当前令牌身份 |
| `/users` | 列表、读取、创建、更新、删除、状态变更、组织绑定 |
| `/orgs` | 组织树与增删改查 |
| `/groups` | 用户组与成员 |
| `/roles`、`/permissions` | 角色、权限点及其绑定 |
| `/tenants` | 租户读取（平台级） |
| `/apps` | 应用读取 |
| `/directory/*` | 批量导出数据集，共 10 项 |

批量导出使用独立权限码 `directory:<数据集>:read`。这类码**不在权限点表中**，且 `*` 通配不覆盖它们——需要逐项授予，避免一次 `*` 授权连带把全量人员导出能力放出去。

## 授权管理

`/platform/open-api-grants` 按应用配置可调用的权限码集合，`*` 表示该租户全部开放接口（不含上述数据集码）。

自检：`GET /open/v1/me/grants` 返回当前令牌实际拿到的授权，用于排查「403 到底是没授权还是权限码不对」。

## 自定义接口

在不发版的前提下给某个合作方开一个专用入口：把已注册的出厂操作重新包装——改路径、预置默认参数（调用方显式传参优先）、追加一层权限码。

对外形态 `{method} /open/v1/custom/{编码}`。

> [!IMPORTANT]
> 自定义接口只能包装**已注册的出厂操作**，不支持任意代码、任意 URL 或任意上游转发。这是能力与风险的边界：既满足「给合作方一个裁剪过的入口」，又不引入服务端请求伪造面。

## 文档

- 控制台内置接口文档页，内容由后端注册表反射生成，不存在第二份手写来源。
- 机器可读目录在控制台链路上：`GET /api/v1/open-apis/docs`、`GET /api/v1/open-apis/operations`、`GET /api/v1/open-apis/permissions`，按会话身份与 `openapi:read` 授权。`/open/v1` 本身只有令牌自检 `GET /open/v1/me/grants` 与按目录转发的操作入口，不提供文档端点——两条链路的凭据约定不同，把目录挂在 `/open/v1` 下会让应用令牌读到平台接口清单。
- 服务启用文档端点时另有 OpenAPI 描述，生产 profile 默认关闭。

## 限流

三层互相独立：

| 层 | 依据 | 超限行为 |
| --- | --- | --- |
| 租户总量 | 租户 `max_api_rpm` | 429 |
| 单应用协议端点 | 应用 `rateLimitRpm` | 429 + `Retry-After`，错误体用 OAuth 语义 |
| 调用方 | 来源 IP（匿名端点） | 拒绝 |

协议端点限流覆盖授权、令牌、内省、吊销、设备码与 RP 登出，不含同意页与 `/userinfo`。Redis 不可用时**放行**——限流是保护措施，不该成为单点故障源；这与登录接口的 fail-closed 是有意的差异。

## 相关文档

| 主题 | 文档 |
| --- | --- |
| Java 调用封装 | [Java SDK](../dev/sdk.md) |
| 机器主体与凭据 | [服务账号与 Agent 身份](../dev/nhi-identity.md) |
