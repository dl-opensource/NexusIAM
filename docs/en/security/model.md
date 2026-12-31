# Security model

How the platform draws its trust boundaries, what that implies for keys and tokens, and where its current capabilities deliberately stop.

## Trust boundaries

```
Browser ── Gateway ── Console / portal ─┐
Third-party system ── Gateway ── Open API ─┼── Server ── MySQL / Redis / outbound targets
Upstream identity system ── Federation callback ───────┘
```

Three boundary principles:

1. **The server is the only arbiter.** Front-end permission checks control visibility only; every API call is re-evaluated on the server.
2. **Deny by default.** An unregistered API path, an unrecognised authorisation-grant value, or a delegation whose allow list cannot be resolved is rejected rather than allowed through.
3. **Credentials never enter places they should not.** Plaintext appears only in the single response that creates or rotates it; logs, audit detail and outgoing payloads are masked.

## Tenant isolation

- Isolation predicates are written out explicitly, one query at a time, in the service layer. The common form is `tenant_id IN (0, :tenantId)`, where `0` holds platform-level shared data.
- No global tenant interceptor is enabled: many queries legitimately need to read platform-level data, and blanket injection would filter those reads out as well. The cost is that isolation rests on code discipline, so every new query must carry its own predicate.
- The tenant of an insert comes from the **effective tenant**: data written after a platform administrator switches into tenant B belongs to B, otherwise B's administrator cannot decrypt it.
- A tenant named explicitly but failing to resolve returns 404; there is no degradation to a default tenant.
- Application access control **does not exempt platform administrators**: by default they hold no access to any downstream application and must be granted it explicitly. On the interface authentication side a platform administrator always passes. These are rules at different layers, and each holds independently.

## Keys and encryption

```
KEK (derived from the configuration value with SHA-256, or a 32-byte file on the data volume)
 └── wraps → DEK (one per tenant, SM4-128 or AES-256)
      └── encrypts → business fields
```

- The ciphertext format carries a version and a key identifier, and decryption selects the key from the identifier stored in the ciphertext, so historical ciphertext remains decryptable after a key rotation.
- When the KEK file is not exactly 32 bytes long the process **refuses to start** — overwriting it would permanently invalidate every ciphertext, and failing to come up is preferable to silent corruption.
- **Neither the KEK nor the DEK has a rotation implementation**; only signing keys have rotation and a grace period. This is a known boundary of the current version.
- Creating a tenant's first DEK goes through a distributed lock. When Redis is unavailable or the lock cannot ultimately be acquired, creation is **refused** rather than written without a lock — under concurrency that would leave several active keys and make part of the ciphertext undecryptable.

## Tokens

| Type | Form | Immediately revocable |
| --- | --- | --- |
| Authorization code | One-time | Yes |
| Access token | Self-contained JWT | **No** (default) |
| Reference token | Database ledger | Yes |
| Refresh token | Rotated on every use | Yes |

Once an access token is issued it cannot be revoked before expiry — that is the inherent price of JWT self-containment. The platform's approach is:

- The access token lifetime is configured short by default (1 hour, adjustable per application).
- `/userinfo` checks revocation in real time and rejects when the database lookup fails.
- Where immediate invalidation is required, switch to reference tokens, or combine with session probing at the gateway.
- A password change, deactivation, a suspected hijack and concurrent-session eviction all take sessions offline, but they do **not** invalidate an already-issued JWT.

## Authentication strength

| Mechanism | Position |
| --- | --- |
| Multi-factor | Factor set plus four modes (always / adaptive / conditional / off), overridable per application |
| Risk scoring | 15 signal classes weighted; thresholds drive step-up authentication and alerts |
| Trusted devices | Fingerprint profile plus an exemption window; no exemption under always mode or zero days |
| Username enumeration suppression | A nonexistent account and a wrong password return the same message |
| Anonymous endpoint rate limiting | Rejects when Redis is unavailable (fail-closed) |
| CAPTCHA | Arithmetic expression form, short-lived ticket |

## Code execution surface

The platform deliberately closes the following injection channels:

| Field | Handling |
| --- | --- |
| `customJs` / `customHeadHtml` | Stored only, served only through the public branding endpoint; never injected into any platform page |
| `customHtmlTop` / `customHtmlBottom` | Stored only, never executed |
| `customCss` | Injected into the login portal and the server-rendered pages; variable names are allow-listed, values have `<`, `>` and `}` stripped, and `</` is removed before injection |
| Administrator preview | The four custom fields are stripped, so CSS from the database never enters the administrator DOM |
| Theme snapshot | Contains no CSS, JS or token overrides, so publishing a theme is not an injection channel |
| Login page button icons | Resolved through an allow list, with no "string → component name" reflection |
| Consent links | Sandboxed iframe with scripting disabled; unsafe addresses degrade to plain text |
| Avatar upload | SVG is rejected |
| Custom open APIs | Can only wrap registered operations; no arbitrary code and no arbitrary URL |

## Outbound calls

The server reaches only targets an administrator has explicitly configured: identity sources, sync targets, upstream authorisation addresses, notification channels, webhooks and object storage.

- Private endpoints are refused by default; even when explicitly opened up, loopback, link-local (including cloud metadata addresses) and carrier-grade network ranges are still refused.
- Connect and read timeouts are set.
- A federation return address must match the allow list.
- Geolocation uses an offline database and produces no outbound request.

## Known boundaries

Listed as they are, so that capabilities are not assumed from the default expectations of an "enterprise IAM":

| Boundary | Current state |
| --- | --- |
| KEK / DEK rotation | Not implemented |
| Family revocation on refresh token replay | Not implemented |
| Immediate revocation of an issued JWT | Partially effective: introspection and `/userinfo` honour revocation; third-party resource servers that verify offline against the JWK set are outside that control and must wait for the token to expire naturally |
| IdP-initiated SAML from an upstream provider, inbound encrypted assertions | Not supported |
| SCIM `.search` / `/Me` / ETag | Not implemented |
| Automatic audit retention cleanup | Deliberately not provided |
| Configuration hot reload | Supported in two places only |
| Upstream federation circuit breaking and backup source switching | Not provided by the current implementation |
| Role priority | Does not exist (policies have `priority`, roles do not) |

## Related documents

| Topic | Document |
| --- | --- |
| Deployment-side hardening | [Production hardening checklist](../security/hardening.md) |
| Audit chain | [Audit chain and forensics](../security/audit-chain.md) |
