# 反向代理与 TLS

默认形态下容器栈不处理 TLS：网关仅监听回环的 80，证书与 443 由宿主机或负载均衡终结。

## 两种暴露方式

| 方式 | 配置 | 适用 |
| --- | --- | --- |
| 前置反代（默认） | `HTTP_BIND=127.0.0.1` | 宿主机已有 nginx 或负载均衡，TLS 在那一层终结 |
| 网关直接对外 | `HTTP_BIND=0.0.0.0` | 没有前置层，或由云负载均衡终结 HTTPS 后回源 |

选后者必须解决 TLS：启用 `deploy/nginx/nexusiam.conf` 中注释的 443 server 块并把证书放进 `deploy/nginx/certs/`，同时额外映射 443 端口；或让云负载均衡终结 HTTPS。明文直接暴露公网会让会话 Cookie 与登录凭据走未加密通道，`WEBAUTHN_RP_ID` 与通行密钥在 http 源上也不可用。

安装脚本对应 `--bind-public`。

## 拓扑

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
