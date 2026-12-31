# Forward Auth gateway integration

The platform acts as the authentication and authorisation backend for a gateway: the gateway sends every request to the platform first, and forwards it with identity headers once the decision allows it. This covers Nginx `auth_request`, Traefik forwardAuth, Envoy ext_authz and oauth2-proxy.

## Endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET|HEAD /forward-auth/verify` | Strict decision, 401 when unauthenticated |
| `GET|HEAD /forward-auth/verify/**` | For Envoy to concatenate with path_prefix |
| `GET|HEAD /forward-auth/oauth2/auth` | Probe-style decision, 202 when unauthenticated (the oauth2-proxy convention) |
| `GET /forward-auth/oauth2/start` | Starts sign-in |
| `GET /forward-auth/oauth2/callback` | The sign-in return |
| `GET /forward-auth/userinfo` | Current identity information |
| `GET /forward-auth/ping`, `/ready` | Connectivity and readiness |
| `GET /forward-auth/routes`, `/stats` | Routes and counters |

The decision is based on the **browser session**, so this path rides the anonymously reachable main chain rather than the stateless machine chain.

## Request header contract

The platform reconstructs the original request from the following headers, in priority order: `X-Original-URI` → `X-Forwarded-Uri` → `X-Original-URL` → `X-Envoy-Original-Path`; there are also host, proto, method and the explicit mode header.

## Response header contract

Injected when the request is allowed through:

| Header | Content |
| --- | --- |
| `X-Auth-Request-User` | User identifier |
| `X-Auth-Request-Email` | Email address |
| `X-Auth-Request-Preferred-Username` | Sign-in name |
| `X-Auth-Request-Groups` | Group list |
| `X-Auth-Request-Uid` | Unique subject identifier |

Custom mappings can be declared in the route configuration, writing any identity field as a custom header.

A rejection carries the redirect address together with the rejection reason and description. A successful allow includes the name of the matched route, which helps with troubleshooting.

## Status code semantics

| Code | Meaning |
| --- | --- |
| 200 | Allowed (`/verify`) |
| 202 | Allowed (`/oauth2/auth`, with oauth2-proxy starting the sign-in) |
| 401 | Unauthenticated |
| 403 | Authenticated but not allowed |
| 302 | Returned only when the peer is confirmed to be a browser; a subrequest never receives a 3xx |
| 503 | The decision process itself failed |

## Three deployment rules

> [!CAUTION]
> 1. **Strip identity headers forged by the client.** The gateway must first delete every externally supplied `X-Auth-Request-*` header, otherwise anyone can claim to be an administrator.
> 2. **A failed decision is 503, not 2xx.** The gateway reads 2xx as "allowed", so a platform error would amount to authentication being bypassed. This path is therefore fail-closed.
> 3. **Only the gateway may reach the platform.** Business applications should not expose these endpoints directly.

## Audit and counters

An allowed request writes no individual audit record; it is counted per "user × route × hour". A rejection is audited record by record. The reason is that internal systems call through the gateway at very high volume, so full auditing would overwhelm the audit chain itself, while "who was blocked" is the information that actually needs a trail.

## Nginx example

The following is a minimal working configuration whose fields match the snippet the console generates per route (`ForwardAuthDeployHints`).
Replace `nexusiam` with the platform's actual address (when deployed on the same host, that is the gateway entry, e.g. `http://127.0.0.1:9080`),
and `app_backend` with the address of the protected application.

```nginx
location / {
    auth_request /_nexusiam_auth;
    auth_request_set $nxi_user     $upstream_http_x_auth_request_user;
    auth_request_set $nxi_email    $upstream_http_x_auth_request_email;
    auth_request_set $nxi_pref     $upstream_http_x_auth_request_preferred_username;
    auth_request_set $nxi_groups   $upstream_http_x_auth_request_groups;
    auth_request_set $nxi_uid      $upstream_http_x_auth_request_uid;
    auth_request_set $nxi_redirect $upstream_http_x_auth_request_redirect;
    # Only 401 (unauthenticated) goes to the login page; 403 means authenticated but
    # denied and 503 means the decision itself failed —
    # neither of those should redirect to the login page, and neither may pass through
    # (fail closed).
    error_page 401 = @nexusiam_login;

    # proxy_set_header overwrites a client-supplied header of the same name, so these
    # lines both strip forged inbound headers and inject the trusted assertion;
    # when a variable is empty nginx simply does not send the header.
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

# Authentication subrequest endpoint: internal keeps it unreachable from clients,
    # it can only be invoked by auth_request.
location = /_nexusiam_auth {
    internal;
    proxy_pass http://nexusiam/forward-auth/verify;
    proxy_http_version 1.1;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";

    # Hand the proxied original request over so the platform can reconstruct it
    # (URI / host / proto / method).
    proxy_set_header X-Original-URI     $request_uri;
    proxy_set_header X-Original-URL     $scheme://$host$request_uri;
    proxy_set_header X-Forwarded-Uri    $request_uri;
    proxy_set_header X-Forwarded-Host   $host;
    proxy_set_header X-Forwarded-Proto  $scheme;
    proxy_set_header X-Forwarded-Method $request_method;
    proxy_set_header Cookie             $http_cookie;

    # Declare this as a subrequest: the platform then always answers 401 +
    # X-Auth-Request-Redirect and never a 302,
    # because auth_request treats a 3xx from a subrequest as a 500.
    proxy_set_header X-Auth-Mode subrequest;

    # Defensive cleanup: never let a client-supplied identity assertion reach the platform.
    proxy_set_header X-Auth-Request-User               "";
    proxy_set_header X-Auth-Request-Email              "";
    proxy_set_header X-Auth-Request-Preferred-Username "";
    proxy_set_header X-Auth-Request-Groups             "";
    proxy_set_header X-Auth-Request-Uid                "";
}

# 401 -> login page, using the address the platform returned in X-Auth-Request-Redirect.
location @nexusiam_login {
    if ($nxi_redirect = "") {
        return 302 http://nexusiam/login;
    }
    return 302 $nxi_redirect;
}
```

When the platform is unreachable, `auth_request` gets a 502/504, which denies access by default; do not add an extra degradation branch that lets the request through.

## Traefik example

A minimal working fragment of dynamic configuration (file provider). The order shown is the execution order: strip forged headers first, then run forwardAuth.

```yaml
http:
  middlewares:
    # 1) Strip client-supplied identity assertion headers first (must run before forwardAuth).
    nxi-strip-assertion-headers:
      headers:
        customRequestHeaders:
          X-Auth-Request-User: ""
          X-Auth-Request-Email: ""
          X-Auth-Request-Preferred-Username: ""
          X-Auth-Request-Groups: ""
          X-Auth-Request-Uid: ""
    # 2) Authentication middleware. Traefik adds X-Forwarded-Uri / -Host / -Proto /
    #    -Method / -For on its own. ?redirect=1 makes the platform answer a plain
    #    302 to the login page when nobody is signed in, which works here because
    #    Traefik passes a non-2xx answer from the authorisation service through to
    #    the client, and the browser follows that 302. Do not use this parameter
    #    with Nginx or Envoy: their subrequests treat a 3xx as an error. A 503
    #    means the decision itself failed; Traefik returns it to the client, which
    #    denies access (fail closed) — do not redirect on 503 as if nobody were
    #    signed in.
    nxi-forward-auth:
      forwardAuth:
        address: "http://nexusiam/forward-auth/verify?redirect=1"
        trustForwardHeader: true
        # Cookie must be in this list, otherwise the platform never sees the
        # session and always answers 401.
        authRequestHeaders:
          - "Cookie"
          - "Accept"
          - "X-Forwarded-Host"
          - "X-Forwarded-Proto"
          - "X-Forwarded-Uri"
          - "X-Forwarded-Method"
        # Allowlist: only the response headers listed here are copied to the
        # upstream service. Any custom header name used by the route's
        # header_mappings has to be listed here too — omit one and the
        # upstream never receives it.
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
        - nxi-strip-assertion-headers   # must precede forwardAuth
        - nxi-forward-auth
      entryPoints:
        - websecure
  services:
    app:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:8080"   # replace with the protected application
```

Replace `nexusiam` in `address` with the platform's actual address. The `forwardAuth` fields are
identical in Traefik v2 and v3 (`address`, `trustForwardHeader`, `authRequestHeaders`,
`authResponseHeaders`) and match the snippet the console generates.

## Public base URL

`nexusiam.forward-auth.public-base-url` controls the redirect address given when no one is signed in; left empty it outputs a site-relative path. The key is not declared in the default configuration file and must be injected explicitly.

## Related documents

| Topic | Document |
| --- | --- |
| Route configuration and simulation | [Applications and single sign-on](../console/sso.md) |
| The reverse proxy topology as a whole | [Reverse proxy and TLS](../deploy/reverse-proxy.md) |
