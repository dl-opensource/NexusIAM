# CAS and SCIM 2.0

## CAS

The platform implements CAS 1.0 / 2.0 / 3.0. The default version is 3.0, and an unrecognised version value falls back to 3.0.

### Endpoints

| Endpoint | Shape |
| --- | --- |
| `GET /cas/login` | starts sign-in, parameters `service`, `pgtUrl`, `renew`, `gateway` |
| `GET|POST /cas/logout` | logout |
| `GET /cas/validate` | 1.0, plain-text `yes` / `no` |
| `GET /cas/serviceValidate` | 2.0 XML, without the attributes block |
| `GET /cas/p3/serviceValidate` | 3.0 XML, with the attributes block |
| `GET /cas/proxyValidate` | accepts both an ST and a PT, and a PT emits the proxy chain |
| `GET /cas/proxy` | exchanges a PGT for a PT, parameters `pgt`, `targetService` |

The validation parameters are `service`, `ticket` and `pgtUrl`. **`format=JSON` is not supported**: a client that needs JSON should move to OIDC.

### Tickets

| Type | Prefix | Default lifetime | Notes |
| --- | --- | --- | --- |
| TGT | — | 8 hours | session-scoped ticket |
| ST | `ST-` | 30 seconds | strictly single use |
| PGT | — | 8 hours | proxy-granting ticket |
| renew nonce | — | 600 seconds | de-duplicates forced re-authentication |

The proxy chain has a depth ceiling. When the PGT callback fails, an ST is still issued but no PGT is — a proxy misconfiguration must not take ordinary sign-in down with it.

### Service registration

Service matching uses regular expressions, and the semantics are **a full match** rather than a prefix match, with a runtime time budget that guards against catastrophic backtracking. The CAS services page in the console offers a trial matcher: enter a URL and it reports whether the entry matched and why.

Attribute release, the proxy allow list, and whether validation responses are signed are configured per service.

### Single logout

For a service that has a logout address configured, the platform delivers `logoutRequest` with POST.

## SCIM 2.0

The platform is a **SCIM server**, used by upstream identity systems to push users and groups in. The base path is `/scim/v2`.

### Endpoints

| Resource | Methods |
| --- | --- |
| `/Users` | GET (listing and filtering), POST |
| `/Users/{id}` | GET, PUT, PATCH, DELETE |
| `/Groups` | GET, POST |
| `/Groups/{id}` | GET, PUT, PATCH, DELETE |
| `/Bulk` | POST |
| `/Schemas`, `/ResourceTypes`, `/ServiceProviderConfig` | GET |

### Not implemented

| Item | Status |
| --- | --- |
| `POST /Users/.search` | Not implemented, express it with GET plus `filter` |
| `/Me` | Not implemented |
| ETag / `If-Match` / `If-None-Match` | Not implemented, and `ServiceProviderConfig` explicitly advertises `etag.supported = false` |

`filter`, `patch`, `bulk`, `sort` and `changePassword` are advertised as true, and the advertised authentication schemes are Bearer and `X-Api-Key`.

### Paging and bulk

| Item | Value |
| --- | --- |
| Paging parameters | `startIndex` (1-based), `count` |
| Default page size | 100 |
| Ceiling | 200; above it the request is truncated to the ceiling or answered with 400 |
| Bulk | at most 100 operations and 1 MiB per call, over either limit the whole batch gets 413 |
| PATCH operations per entry | ceiling of 1000 |

### Authentication and boundaries

SCIM runs on its own stateless filter chain, accepts only an API key or a Bearer token, and its error responses follow RFC 7644 instead of the platform-wide response envelope, so that standard clients can parse them.

Permissions reuse `user:*` and `group:*`, and permission checks can be switched off (intended for intranet verification scenarios only). In addition:

- The platform tenant is read-only; writes are refused.
- A suspended or expired tenant is refused on the spot.
- Exceeding the quota returns 429.

## Related documents

| Topic | Document |
| --- | --- |
| Pushing data out to external systems | [Directory sync and provisioning](../protocols/provisioning.md) |
| Pointing an existing CAS application at a new identity source | [Protocol bridges and reverse proxy](../protocols/bridge.md) |
