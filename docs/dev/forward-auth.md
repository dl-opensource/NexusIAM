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

## Envoy 示例

Envoy 的 ext_authz HTTP 模式与 Nginx 同类：授权子请求返回 3xx 会被当成拒绝，
所以**不能**用 Traefik 的 `?redirect=1`，必须显式发送 `X-Auth-Mode: subrequest`，
让平台一律返回 `401` + `X-Auth-Request-Redirect`，跳转再交给 Envoy 的
`local_reply`（或前端捕获 401 后自行跳）。下面片段与控制台生成的
`envoy-ext-authz.yaml`（`ForwardAuthDeployHints`）字段一致，`nexusiam` 换成
平台实际地址，业务后端 cluster 按自己的服务补齐。

```yaml
static_resources:
  clusters:
    - name: nexusiam
      connect_timeout: 1s
      type: STRICT_DNS
      lb_policy: ROUND_ROBIN
      load_assignment:
        cluster_name: nexusiam
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: nexusiam   # 平台主机名
                      port_value: 9080    # 平台端口

# 放进 http_connection_manager.http_filters，必须排在 router 之前
http_filters:
  - name: envoy.filters.http.ext_authz
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
      http_service:
        server_uri:
          uri: "http://nexusiam:9080"
          cluster: nexusiam
          timeout: 1s
        # 检查请求的 path = path_prefix + 原始 :path。Envoy 不会把 :path
        # 伪头单独传给外部授权服务，平台按 path_prefix 语义剥掉前缀，
        # 还原出被代理的原始路径（/forward-auth/verify/** 端点即为此设）。
        path_prefix: "/forward-auth/verify"
        authorization_request:
          # Envoy 默认不透传任意请求头：Cookie 不在名单里，平台就看不到
          # 会话，永远返回 401（与 Traefik 的 authRequestHeaders 同类坑）。
          allowed_headers:
            patterns:
              - exact: cookie
              - exact: accept
              - exact: x-forwarded-proto
              - exact: x-forwarded-host
              - exact: x-forwarded-uri
              - exact: x-original-url
              - exact: x-envoy-original-path
          headers_to_add:
            # 关键：ext_authz 会把 3xx 当成拒绝，显式声明子请求模式，
            # 平台于是永远返回 401 + X-Auth-Request-Redirect，不返回 302。
            - key: X-Auth-Mode
              value: subrequest
        authorization_response:
          # allowed_upstream_headers 是白名单：没列进来的响应头 Envoy
          # 不会转发给上游。路由的 header_mappings 自定义头名也要以
          # exact 形式一并列出，漏一个上游就收不到。
          allowed_upstream_headers:
            patterns:
              - prefix: x-auth-request-
          # 拒绝响应回给浏览器的头只放 x-auth-request- 前缀：
          # 自定义身份断言不应该回显给客户端。
          allowed_client_headers:
            patterns:
              - prefix: x-auth-request-
      # 关键：平台不可达时拒绝，绝不能放行（fail-closed）
      failure_mode_allow: false
      status_on_error:
        code: 403
```

每条受保护 route 上还要剥离客户端伪造的入站断言头，这是 Envoy 侧的
唯一手段，必须逐条 route 配置；再接受认证服务返回的同名头：

```yaml
route_config:
  virtual_hosts:
    - name: app
      domains: ["app.example.com"]
      routes:
        - match:
            prefix: "/"
          request_headers_to_remove:
            - x-auth-request-user
            - x-auth-request-email
            - x-auth-request-preferred-username
            - x-auth-request-groups
            - x-auth-request-uid
            - x-auth-request-redirect
          route:
            cluster: app_backend   # 换成被保护应用的 cluster
```

未认证时平台返回 401，`X-Auth-Request-Redirect` 里是登录跳转地址。
Envoy 不会自动把 401 变成跳转：在 `http_connection_manager` 上配
`local_reply_config` 把 401 改写成 302 到登录页，或让前端捕获 401 后
读该头自行跳转。`local_reply` 的响应映射只能按状态码匹配、不能读取
授权响应头拼 `Location`，所以跳转地址要写成固定登录入口（回跳地址
由登录页按原始 URL 处理），需要逐请求透传 `X-Auth-Request-Redirect`
时请用前端跳转或 lua 过滤器。403（已认证但不允许）与 503（判定异常）
不要映射成登录跳转，更不要放行。

## 公开基址

`nexusiam.forward-auth.public-base-url` 控制未登录时给出的跳转地址；留空输出站内相对路径。该键未在默认配置文件中声明，需要显式注入。

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 路由配置与模拟 | [应用与单点登录](../console/sso.md) |
| 反向代理整体拓扑 | [反向代理与 TLS](../deploy/reverse-proxy.md) |
