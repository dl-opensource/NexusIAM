# Forward Auth 网关接入

平台作为网关的认证与授权后端：网关把每个请求先发给平台判定，放行时附带身份信息头。适用于 Nginx `auth_request`、Traefik forwardauth、Envoy ext_authz 与 oauth2-proxy。

## 端点

| 端点 | 用途 |
| --- | --- |
| `GET|HEAD /forward-auth/verify` | 严格判定，未认证 401 |
| `GET|HEAD /forward-auth/verify/**` | 供 Envoy 以 path_prefix 拼接 |
| `GET|HEAD /forward-auth/oauth2/auth` | 探测式判定，未认证 202（oauth2-proxy 约定） |
| `GET /forward-auth/oauth2/start` | 发起登录 |
| `GET /forward-auth/oauth2/callback` | 登录回跳 |
| `GET /forward-auth/userinfo` | 当前身份信息 |
| `GET /forward-auth/ping`、`/ready` | 连通性与就绪 |
| `GET /forward-auth/routes`、`/stats` | 路由与计数 |

判定依据是**浏览器会话**，因此这条链路走主链匿名可达，而不是无状态机器链。

## 请求头契约

平台按优先级从下列头中还原原始请求：`X-Original-URI` → `X-Forwarded-Uri` → `X-Original-URL` → `X-Envoy-Original-Path`；另有 host、proto、method 与显式模式头。

## 响应头契约

放行时注入：

| 头 | 内容 |
| --- | --- |
| `X-Auth-Request-User` | 用户标识 |
| `X-Auth-Request-Email` | 邮箱 |
| `X-Auth-Request-Preferred-Username` | 登录名 |
| `X-Auth-Request-Groups` | 组列表 |
| `X-Auth-Request-Uid` | 主体唯一标识 |

自定义映射可在路由配置里声明，把任意身份字段写成自定义头。

拒绝时附带重定向地址与拒绝原因、说明。放行成功时带命中的路由名，便于排障。

## 状态码语义

| 码 | 含义 |
| --- | --- |
| 200 | 放行（`/verify`） |
| 202 | 放行（`/oauth2/auth`，交由 oauth2-proxy 发起登录） |
| 401 | 未认证 |
| 403 | 已认证但不允许 |
| 302 | 仅在对端确认是浏览器时返回；子请求永不 3xx |
| 503 | 判定过程异常 |

## 三条部署铁律

> [!CAUTION]
> 1. **剥离客户端伪造的身份头。** 网关必须先把外部传入的 `X-Auth-Request-*` 全部删掉，否则任何人都能自称管理员。
> 2. **判定异常是 503，不是 2xx。** 2xx 会被网关当作放行，平台一旦出错就等于鉴权被绕过。因此这条链路是 fail-closed 的。
> 3. **只让网关能访问平台。** 业务应用不应直接暴露这些端点。

## 审计与计数

放行不逐条写审计，按「用户 × 路由 × 小时」计数；拒绝逐条写审计。理由是内部系统经网关的调用量极大，全量审计会把审计链本身打爆，而「谁被拦了」才是需要留痕的信息。

## Nginx 示例

```nginx
location / {
    auth_request /_auth;
    auth_request_set $auth_user $upstream_http_x_auth_request_user;
    auth_request_set $auth_email $upstream_http_x_auth_request_email;
    proxy_set_header X-Auth-Request-User $auth_user;
    proxy_set_header X-Auth-Request-Email $auth_email;
    proxy_pass http://app_backend;
}

location = /_auth {
    internal;
    proxy_method GET;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_pass http://nexusiam/forward-auth/verify;
}
```

## 公开基址

`nexusiam.forward-auth.public-base-url` 控制未登录时给出的跳转地址；留空输出站内相对路径。该键未在默认配置文件中声明，需要显式注入。

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 路由配置与模拟 | [应用与单点登录](../console/sso.md) |
| 反向代理整体拓扑 | [反向代理与 TLS](../deploy/reverse-proxy.md) |
