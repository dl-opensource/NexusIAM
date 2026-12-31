# Protocol bridges and reverse proxy

Some legacy systems recognise one protocol only, while the new identity source speaks another. This group of capabilities closes that mismatch without touching application code.

## Protocol bridges

`/sso/protocol-bridges`, permission code `sso:read`.

One bridge record describes the correspondence between "the protocol exposed to the application" and "the upstream protocol actually used". The typical combinations:

| Application side | Upstream side | Scenario |
| --- | --- | --- |
| CAS | OIDC | an existing CAS client moving onto a new enterprise identity source |
| SAML | OIDC | a procurement system that only speaks SAML attaching to an IdP-style platform |
| JWT | OIDC | a home-grown system that wants the token directly instead of implementing the full protocol |

The bridge itself does the handshake and builds the assertion or token, so the application keeps seeing the protocol it has always supported.

## Reverse proxy routes

`/sso/proxy-routes`, permission code `sso:read`.

These give the gateway a central place to configure authentication up front, in two modes:

| Mode | Paired component | Decision semantics |
| --- | --- | --- |
| `FORWARD_AUTH` | Nginx `auth_request`, Traefik forwardauth, Envoy ext_authz | strict decision, unauthenticated requests get 401 |
| `OAUTH2_PROXY` | oauth2-proxy | probing decision, unauthenticated requests get 202 and that component starts the login |

| Setting | Description |
| --- | --- |
| Match prefix / match host | the route selection conditions |
| Upstream address | recorded for audit and display, the platform does not forward on its behalf |
| Required scope / roles | the pass conditions |
| Header mapping | writes identity fields into custom headers |
| Session duration | the session ceiling for that route |
| Strip the path prefix or not | keeps behaviour aligned with the gateway |

The page offers a **simulation**: given a request path and a subject, it returns which route matched, the decision, and the headers that would be injected, so a configuration can be verified before it goes live.

## Gateway-side essentials

See [Forward Auth gateway integration](../dev/forward-auth.md)). Three constraints you have to remember:

1. Identity headers forged by the client must be stripped at the gateway; the platform injects them only when it lets a request through.
2. An error during the decision returns 503 rather than a 2xx — treating an error as a pass is the same as bypassing authorisation.
3. Passes are not written to the audit log one by one (they are counted per user × route × hour), denials are, so that a high-frequency endpoint cannot blow up the audit volume.

## Related documents

| Topic | Document |
| --- | --- |
| CAS details | [CAS and SCIM 2.0](../protocols/cas-scim.md) |
| Application protocol types | [Applications and single sign-on](../console/sso.md)) |
