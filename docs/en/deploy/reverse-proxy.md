# Reverse proxy and TLS

In its default shape the container stack does not handle TLS: the gateway binds `0.0.0.0:9080` and serves the outside world, while nginx inside the container only does `listen 80`, so the leg between the browser and the gateway is plain HTTP. Certificates and port 443 are either terminated by a front layer on the host or by a load balancer, or the commented-out 443 server block inside the container is enabled.

## Two ways to expose the gateway

| Approach | Configuration | Fits |
| --- | --- | --- |
| Gateway exposed directly (default) | `HTTP_BIND=0.0.0.0` | There is no front layer, or a cloud load balancer terminates HTTPS and forwards to the origin |
| Front reverse proxy | `HTTP_BIND=127.0.0.1` | The host already runs nginx or a load balancer, and TLS terminates in that layer |

The gateway's default binding was adjusted once: it used to bind the loopback address only and required a front layer first, and now it binds publicly. What that buys is a lower barrier on the first deployment — reachable as soon as it is installed, with no nginx to put in front of it beforehand; the price is that responsibility for TLS is handed explicitly to whoever deploys the instance. This is a swap of a secure default for a convenient one, not a way of holding both ends: the default shape is neither secure nor encrypted, and being reachable from outside is only a side effect of it.

A fresh install is reachable straight away, but TLS then has to be added, one of two ways: let a cloud load balancer terminate HTTPS and forward to `${HTTP_PORT}` (with `NEXUSIAM_BASE_URL` set to the https domain and `SESSION_COOKIE_SECURE` set to `true`), or enable the commented 443 server block in `deploy/nginx/nexusiam.conf`, put the certificates in `deploy/nginx/certs/` and add the 443 mapping — compose does not map 443 by default, because nothing listens on 443 inside the container, so mapping it would only produce a dead mapping that refuses connections. When the host already has a front layer, neither path is needed: pull `HTTP_BIND` back to `127.0.0.1` and let that layer terminate.

Until the TLS termination point is settled, the session cookie and the sign-in credentials travel over an unencrypted channel on the public network, and `WEBAUTHN_RP_ID` with passkeys is unavailable on an http origin as well.

What the installer script does: the default shape takes no parameter (`--bind-public` is a no-op kept for compatibility with older documentation), and a front reverse proxy takes `--bind-loopback`.

## Topology

The default shape, with the gateway exposed and listening on 80 only, and TLS terminated by an outer load balancer before it forwards to the origin:

```
browser ──443── cloud load balancer ──HTTP_PORT── container gateway (listen 80)──┬── server
                                                                                 └── console
```

The front reverse proxy shape, with `HTTP_BIND=127.0.0.1`:

```
browser ──443── front Nginx / load balancer ──127.0.0.1:HTTP_PORT── container gateway ──┬── server
                                                                                        └── console
```

## Minimal front-layer configuration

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

## The four headers that must be passed on

| Header | Purpose |
| --- | --- |
| `Host` | Resolving the tenant by domain, deriving the issuer |
| `X-Forwarded-Proto` | Under mixed protocols, decides whether the outward scheme is http or https; without it the login page redirect is written as http |
| `X-Forwarded-For` / `X-Real-IP` | The source IP in the audit record, the IP signal for the risk engine, the rate-limit keys |
| `X-Forwarded-Host` | Preserves the original host when several domains share one upstream |

## Routes inside the container gateway

| Path | Goes to | Notes |
| --- | --- | --- |
| `/api/` | server | Console management interfaces |
| `/open/` | server | The Open API. **Must be configured explicitly**, otherwise it falls into the SPA's `location /` and the caller gets a piece of HTML instead of JSON |
| `/actuator/` | server | Restricted to internal source addresses by IP; a public scraper gets 403 |
| `/saml2`, `/cas`, `/forward-auth`, `/scim` | server | Protocol endpoints |
| `/sso/upstream` | server | The federation callback; note the match is on a segment boundary, so it must not swallow `/sso/upstream-idps` |
| `/.well-known/*` | server | A 302 that converges on the issuer host; `/oauth2/jwks` is deliberately not converged |
| `/` | console | Static assets and the SPA fallback |

## Three values that must change once TLS is in place

| Configuration | Reason |
| --- | --- |
| `SESSION_COOKIE_SECURE=true` | Left false, the session cookie travels on an unencrypted channel |
| `NEXUSIAM_BASE_URL=https://...` | The root of the issuer and of every callback address |
| `FRONTEND_LOGIN_URL` / `FRONTEND_CONSOLE_URL` | The links in email and in the redirects |

The cookie security settings in `application-prod.yml` have to match those as well.

## Load balancer health checks

**Do not point them at `/actuator/health`**: a prober usually arrives from a public address and is refused by the internal allow list, so the probe fails permanently and the backend is judged unhealthy as a result. Use `location /` instead (the front end is purely static, and the gateway on its own stays available while the backend is down).

## The documentation site domain

The documentation site is a separate container that does not start by default (compose profile `docs`), and the gateway does not reverse-proxy it either. Once it is enabled, with `doc.nxi.devloom.cn` as the example:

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

Inside the container the documentation site already configures: permanent caching for hashed assets, no caching for the entry file, security response headers, and rate limiting on the analytics endpoint.

## A tenant's own domain

To have one tenant reach the login page through its own domain:

1. DNS points that domain at the same entry.
2. The certificate covers it (a multi-domain certificate or per-domain issuance).
3. Register and verify it in the console under 「品牌与登录体验 → 自定义域名」, with the purpose set to login, API or console, and one of them settable as the primary domain.
4. If separate TLS termination is needed, add a dedicated server block for that domain in the front layer pointing at the same gateway.

The issuer mismatch, the tenant fallback and the session cookie losing its `Secure` flag that a missing forwarding header produces are in the "sign-in and protocols" section of [Troubleshooting](troubleshooting.md).

## Related documents

| Topic | Document |
| --- | --- |
| Tenant addressing rules | [Core concepts](../start/concepts.md) |
| Configuration items | [Configuration reference](../deploy/configuration.md) |
