# 反向代理与 TLS

默认形态下容器栈不处理 TLS：网关绑在 `0.0.0.0:9080` 对外，而容器内的 nginx 只 `listen 80`，所以浏览器到网关这一段是明文 HTTP。证书与 443 要么由宿主机前置层或负载均衡终结，要么启用容器内那段注释掉的 443 server 块。

## 两种暴露方式

| 方式 | 配置 | 适用 |
| --- | --- | --- |
| 网关直接对外（默认） | `HTTP_BIND=0.0.0.0` | 没有前置层，或由云负载均衡终结 HTTPS 后回源 |
| 前置反代 | `HTTP_BIND=127.0.0.1` | 宿主机已有 nginx 或负载均衡，TLS 在那一层终结 |

网关的默认绑定做过一次调整：原先只绑回环、必须先有前置层，现在直接对外。换来的是首次部署门槛降低——装完就能访问，不需要先搭一层 nginx；代价是把 TLS 的责任显式交给部署方。这是一次从安全默认改成便利默认的取舍，不是两头都占：默认形态既不安全也不加密，外部可达只是它的副作用。

新装完即可访问，但必须二选一补上 TLS：由云负载均衡终结 HTTPS 后回源到 `${HTTP_PORT}`（`NEXUSIAM_BASE_URL` 填 https 域名，`SESSION_COOKIE_SECURE` 置 `true`），或启用 `deploy/nginx/nexusiam.conf` 中注释的 443 server 块、把证书放进 `deploy/nginx/certs/` 并额外映射 443 端口——compose 默认不映射 443，因为容器内没有 443 监听，映射了只会得到一条连接被拒的无效映射。宿主机已有前置层时两条都不必走，把 `HTTP_BIND` 收回 `127.0.0.1` 交给那一层终结即可。

TLS 落点确定之前，会话 Cookie 与登录凭据都在公网上走未加密通道，`WEBAUTHN_RP_ID` 与通行密钥在 http 源上也不可用。

安装脚本对应关系：默认形态不加参数（`--bind-public` 是为兼容旧文档保留的空操作），前置反代加 `--bind-loopback`。

## 拓扑

默认形态，网关对外且只 listen 80，TLS 由外层负载均衡终结后回源：

```
浏览器 ──443── 云负载均衡 ──HTTP_PORT── 容器网关（listen 80）──┬── server
                                                              └── console
```

前置反代形态，`HTTP_BIND=127.0.0.1`：

```
浏览器 ──443── 前置 Nginx / 负载均衡 ──127.0.0.1:HTTP_PORT── 容器网关 ──┬── server
                                                                        └── console
```

## 前置层最小配置

```nginx
server {
    listen 443 ssl http2;
    server_name iam.example.com;

    ssl_certificate     /etc/nginx/certs/iam.example.com.pem;
    ssl_certificate_key /etc/nginx/certs/iam.example.com.key;

    location / {
        proxy_pass http://127.0.0.1:9080;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host  $host;
    }
}
```

## 必须传下去的四个头

| 头 | 用途 |
| --- | --- |
| `Host` | 租户域名解析、issuer 推导 |
| `X-Forwarded-Proto` | 混合协议下判断对外是 http 还是 https；不传会把登录页重定向写成 http |
| `X-Forwarded-For` / `X-Real-IP` | 审计里的来源 IP、风险引擎的 IP 信号、限流键 |
| `X-Forwarded-Host` | 多域名共用一个上游时保留原始主机 |

## 容器网关的路由

| 路径 | 去向 | 说明 |
| --- | --- | --- |
| `/api/` | server | 控制台管理接口 |
| `/open/` | server | 开放 API。**必须显式配置**，否则会落进 SPA 的 `location /`，调用方拿到一段 HTML 而不是 JSON |
| `/actuator/` | server | 按来源 IP 限内网，公网抓取方得到 403 |
| `/saml2|/cas|/forward-auth|/scim` | server | 协议端点 |
| `/sso/upstream` | server | 联邦回调，注意是段边界匹配，不能吞掉 `/sso/upstream-idps` |
| `/.well-known/*` | server | 302 收敛到 issuer 主机；`/oauth2/jwks` 刻意不收敛 |
| `/` | console | 静态资源与 SPA 回退 |

## TLS 之后的三处必改配置

| 配置 | 原因 |
| --- | --- |
| `SESSION_COOKIE_SECURE=true` | 不置真则会话 Cookie 在明文通道传输 |
| `NEXUSIAM_BASE_URL=https://...` | issuer 与所有回调地址的根 |
| `FRONTEND_LOGIN_URL` / `FRONTEND_CONSOLE_URL` | 邮件与跳转链接 |

同时 `application-prod.yml` 中的 cookie 安全项需与之一致。

## 负载均衡健康检查

**不要指向 `/actuator/health`**：抓取源通常是公网地址，会被内网白名单拒绝，探测恒失败反而导致后端被判定不健康。改用 `location /`（前端是纯静态的，后端未起时网关本身仍可用）。

## 文档站域名

文档站是独立容器，默认不启动（compose profile `docs`），网关也不反代它。启用后以 `doc.nxi.devloom.cn` 为例：

```nginx
server {
    listen 443 ssl http2;
    server_name doc.nxi.devloom.cn;

    location / {
        proxy_pass http://127.0.0.1:9082;   # DOCS_PORT
        proxy_set_header Host $host;
    }
}
```

文档站容器内已配置：哈希资源永久缓存、入口文件不缓存、安全响应头、埋点端点限流。

## 租户独立域名

要让某个租户用自己的域名访问登录页，需要：

1. DNS 把该域名指到同一入口。
2. 证书覆盖该域名（多域名证书或按域名签发）。
3. 控制台「品牌与登录体验 → 自定义域名」登记并校验，用途分为登录、API、控制台三类，可设主域名。
4. 若需要独立 TLS 终止，在前置层为该域名单独建 server 块并指向同一网关。

转发头缺失导致的 issuer 不一致、租户回落与 Cookie 丢 `Secure` 现象，见[故障排查](troubleshooting.md)的「登录与协议」一节。

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 租户寻址规则 | [核心概念](../start/concepts.md) |
| 配置项 | [配置项参考](../deploy/configuration.md) |
