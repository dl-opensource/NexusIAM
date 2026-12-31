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

下面是最小可用配置，与控制台按路由生成的片段（`ForwardAuthDeployHints`）字段一致。
把 `nexusiam` 换成平台实际地址（同机部署时即网关入口，如 `http://127.0.0.1:9080`），
`app_backend` 换成被保护应用的地址。

```nginx
location / {
    auth_request /_nexusiam_auth;
    auth_request_set $nxi_user     $upstream_http_x_auth_request_user;
    auth_request_set $nxi_email    $upstream_http_x_auth_request_email;
    auth_request_set $nxi_pref     $upstream_http_x_auth_request_preferred_username;
    auth_request_set $nxi_groups   $upstream_http_x_auth_request_groups;
    auth_request_set $nxi_uid      $upstream_http_x_auth_request_uid;
    auth_request_set $nxi_redirect $upstream_http_x_auth_request_redirect;
    # 只有 401（未认证）跳登录页；403 是已认证但不允许，503 是判定异常，
    # 两者都不要跳登录页，更不要放行（fail-closed）。
    error_page 401 = @nexusiam_login;

    # proxy_set_header 会覆盖客户端发来的同名头，这几行同时完成
    # 「剥离伪造入站头」和「注入可信断言」；变量为空时 nginx 不发送该头。
    proxy_set_header X-Auth-Request-User               $nxi_user;
    proxy_set_header X-Auth-Request-Email              $nxi_email;
    proxy_set_header X-Auth-Request-Preferred-Username $nxi_pref;
    proxy_set_header X-Auth-Request-Groups             $nxi_groups;
    proxy_set_header X-Auth-Request-Uid                $nxi_uid;

    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_pass http://app_backend;
}

# 认证子请求端点：internal 保证外部无法直接访问，只能被 auth_request 内部调用
location = /_nexusiam_auth {
    internal;
    proxy_pass http://nexusiam/forward-auth/verify;
    proxy_http_version 1.1;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";

    # 把被代理的原始请求交给平台还原（URI / host / proto / method）
    proxy_set_header X-Original-URI     $request_uri;
    proxy_set_header X-Original-URL     $scheme://$host$request_uri;
    proxy_set_header X-Forwarded-Uri    $request_uri;
    proxy_set_header X-Forwarded-Host   $host;
    proxy_set_header X-Forwarded-Proto  $scheme;
    proxy_set_header X-Forwarded-Method $request_method;
    proxy_set_header Cookie             $http_cookie;

    # 显式声明这是子请求：平台看到后一律返回 401 + X-Auth-Request-Redirect，
    # 绝不返回 302（auth_request 子请求返回 3xx 会被 nginx 当成 500）。
    proxy_set_header X-Auth-Mode subrequest;

    # 防御性清理：绝不让客户端自带的身份断言头进入平台
    proxy_set_header X-Auth-Request-User               "";
    proxy_set_header X-Auth-Request-Email              "";
    proxy_set_header X-Auth-Request-Preferred-Username "";
    proxy_set_header X-Auth-Request-Groups             "";
    proxy_set_header X-Auth-Request-Uid                "";
}

# 401 -> 登录页，地址取自平台的 X-Auth-Request-Redirect
location @nexusiam_login {
    if ($nxi_redirect = "") {
        return 302 http://nexusiam/login;
    }
    return 302 $nxi_redirect;
}
```

平台不可达时 `auth_request` 得到 502/504，默认即拒绝访问，不要额外配降级放行分支。

## Traefik 示例

动态配置（file provider）最小可用片段。顺序即执行顺序：先剥离伪造头，再做 forwardAuth。

```yaml
http:
  middlewares:
    # 1) 先剥离客户端伪造的身份断言头（必须排在 forwardAuth 之前）
    nxi-strip-assertion-headers:
      headers:
        customRequestHeaders:
          X-Auth-Request-User: ""
          X-Auth-Request-Email: ""
          X-Auth-Request-Preferred-Username: ""
          X-Auth-Request-Groups: ""
          X-Auth-Request-Uid: ""
    # 2) 认证中间件。Traefik 会自动带上 X-Forwarded-Uri / -Host / -Proto / -Method / -For。
    #    ?redirect=1 让平台在未登录时直接返回 302 到登录页——Traefik 会把授权服务的
    #    非 2xx 响应原样返回客户端，浏览器能跟随该 302。
    #    不要给 Nginx / Envoy 用这个参数，它们的子请求会把 3xx 当成错误。
    #    判定异常返回 503，Traefik 原样返回客户端即拒绝访问（fail-closed），
    #    不要把 503 当成未登录去跳登录页。
    nxi-forward-auth:
      forwardAuth:
        address: "http://nexusiam/forward-auth/verify?redirect=1"
        trustForwardHeader: true
        # Cookie 必须在名单里，否则平台看不到会话，永远返回 401
        authRequestHeaders:
          - "Cookie"
          - "Accept"
          - "X-Forwarded-Host"
          - "X-Forwarded-Proto"
          - "X-Forwarded-Uri"
          - "X-Forwarded-Method"
        # 白名单：只有列在这里的响应头会被 Traefik 复制给上游服务；
        # 路由的 header_mappings 自定义头名也要一并列出，漏一个上游就收不到。
        authResponseHeaders:
          - "X-Auth-Request-User"
          - "X-Auth-Request-Email"
          - "X-Auth-Request-Preferred-Username"
          - "X-Auth-Request-Groups"
          - "X-Auth-Request-Uid"
  routers:
    app:
      rule: "Host(`app.example.com`)"
      service: app
      middlewares:
        - nxi-strip-assertion-headers   # 必须在 forwardAuth 之前
        - nxi-forward-auth
      entryPoints:
        - websecure
  services:
    app:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:8080"   # 换成被保护应用的实际地址
```

`address` 里的 `nexusiam` 换成平台实际地址。Traefik v2/v3 的 `forwardAuth` 字段
（`address`、`trustForwardHeader`、`authRequestHeaders`、`authResponseHeaders`）一致，
与控制台生成的片段相同。

## 公开基址

`nexusiam.forward-auth.public-base-url` 控制未登录时给出的跳转地址；留空输出站内相对路径。该键未在默认配置文件中声明，需要显式注入。

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 路由配置与模拟 | [应用与单点登录](../console/sso.md) |
| 反向代理整体拓扑 | [反向代理与 TLS](../deploy/reverse-proxy.md) |
