# System architecture

## Deployment units

One deployment consists of four independently restartable units and two data stores. The units interact only over HTTP and through shared storage; there is no private protocol between them, so any unit can be replaced or scaled on its own.

| Unit | Responsibility | Runtime shape |
| --- | --- | --- |
| `server` | All protocol endpoints, the console and the open API, the sync engine, the policy engine, audit writes | Spring Boot 3.3 / Java 21 single process |
| `console` | Console, user portal, sign-in and registration pages | Static artifact + non-root Nginx |
| `gateway` | Tenant addressing, path routing, source-address restriction of the management endpoints | Nginx, bound to `0.0.0.0` by default, listening on 80 only |
| `docs` | This documentation site | Static artifact + non-root Nginx |
| MySQL 8.4 | Business and protocol data | Separate container or an external instance |
| Redis 7.4 | Sessions, rate-limit counters, distributed locks, policy cache | Separate container or an external instance |

![System architecture](../../img/diagram-architecture.svg))

## Request paths

The backend registers four independent Spring Security filter chains, dispatched by request prefix. The point of the split is that **the authentication method maps one-to-one onto the chain**, rather than several chains being simulated with conditionals inside one:

| Chain | Paths covered | Authentication | State |
| --- | --- | --- | --- |
| Authorisation server chain | `/oauth2/**`, `/userinfo`, `/connect/**`, `/saml2/**`, `/cas/**`, `/forward-auth/**` | Browser session | Stateful |
| Stateless machine chain | `/scim/v2/**` | API key / Bearer | Stateless; error bodies follow RFC 7644 instead of the uniform envelope |
| Open API chain | `/open/v1/**` | An access_token issued by this platform | Stateless; does not reuse the console session |
| Main chain | `/api/v1/**`, `/actuator/**` and static resources | Session or machine credential | Stateful, closed by permission code |

On the main chain, a path that is not registered is rejected outright; a missing rule never results in a pass.

## Backend layering

```
controller   Input validation and response assembly, no business decisions
service      Business rules, transaction boundaries, tenant scope, audit writes
mapper       MyBatis-Plus data access
spi / port   Cross-module collaboration interfaces (quota, authorisation queries, directory, session)
```

Cross-module dependencies always go through an SPI interface, never by referencing an implementation class directly. Two typical cases: `TenantQuotaGuard` is defined by the identity module and implemented by the tenant module; `AuthzQueryService` lets the policy engine read a subject's roles and permission codes without knowing the shape of the user table.

### Tenant isolation

MyBatis-Plus registers only the pagination interceptor and the full-table-attack guard; `TenantLineInnerInterceptor` is **not enabled**. The reason is that many queries must explicitly read platform-level data (`tenant_id = 0`), and blanket injection would filter those reads out as well.

The isolation predicate is written per query in the Service layer, most often as `tenant_id IN (0, :tenantId)`. On insert, the metadata handler fills `tenantId` with the **effective tenant** (the tenant a platform administrator switched into). The audit table deliberately bypasses MyBatis-Plus and writes through JdbcTemplate directly, so that logical delete and tenant interception cannot affect append-write semantics.

## Startup sequence

```
spring.sql.init            Executes db/schema/*.sql in declaration order (all CREATE TABLE IF NOT EXISTS)
SchemaBootstrap @Order(5)  Compares information_schema against the columns the scripts declare, ADD COLUMN for any that are missing
DataBootstrap @Order(10)   Warm the master key -> create tenant -> create root organisation -> create administrator
                           -> seed permission codes and roles -> seed policies -> generate signing keys -> register the OIDC client
```

The order is a hard constraint: seeding writes columns that `SchemaBootstrap` patches in, so the latter must finish first.

Design trade-offs:

- **No versioned migration framework.** The expected schema is defined solely by `db/schema/*.sql`, so that a "migration script" and a "schema script" cannot drift into two competing definitions. The price is that only incremental alignment is supported: column renames, type narrowing and drops are not.
- **Guardrails over convenience.** An `AUTO_INCREMENT` column, or a column that is `NOT NULL` with no default, is never added automatically; the error is recorded and the statement to run by hand is printed, so that implicit zero values are never written into a table that already holds data.
- **Failure means exit.** If any seeding step throws, the process exits with a non-zero status. These steps are not wrapped in a transaction, so continuing would leave a half-built state such as "administrator created, permission catalogue empty"; and because the orchestrator probes only the health endpoint, a healthy database plus Redis makes the probe report healthy and routes traffic into an instance nobody can sign into. Step-by-step idempotency means a restart simply continues from the failure point.

## Key hierarchy

Three key sets, never reused between purposes, answering "keep fields confidential", "make tokens verifiable" and "make passwords checkable":

| Layer | Carrier | Algorithm | Notes |
| --- | --- | --- | --- |
| KEK (bootstrap key) | Environment variable `NEXUSIAM_MASTER_KEY`, or `kek.bin` on the data volume | AES-256 (the configured value is derived with SHA-256) | Used only to wrap tenant DEKs. A file whose length is not 32 bytes causes startup to be refused |
| DEK (data key) | `nxi_master_key.key_cipher` | SM4-128 or AES-256, chosen by `NEXUSIAM_CRYPTO_ALG` | One per tenant, envelope-encrypting the business fields |
| Signing key | `nxi_signing_key` | RS256/384/512, ES256, SM2 | The private key is encrypted by the KEK before being stored; the public key is published through JWKS |

The ciphertext format is `v1:{alg}:{keyId}:{base64(iv || ciphertext)}`. Decryption selects the key by the `keyId` inside the ciphertext rather than by the current tenant context, so historical ciphertext can still be opened from another tenant.

The encrypted fields are: signing key private keys, TOTP secrets, push tokens, service account keys, custom domain private keys, email and SMS channel credentials, Webhook signing secrets, the three identity elements of a tenant contact, the application secret inside upstream identity source configurations, and any system configuration entry flagged as a secret.

Password hashing sits outside that hierarchy: the issuing side allows only three algorithms — `bcrypt` (the default, cost 10), `argon2` and `sm3-pbkdf2`. Six further legacy algorithms can be verified but never issued; they exist for password hashes migrated in from external systems and are upgraded transparently on the next successful sign-in.

## Policy engine

The policy engine is a pure decision component with no knowledge of business tables. The caller (the PEP) submits a subject, a resource, an action and the environment; the engine returns a verdict plus an explainable trace.

```
Candidate load   tenant_id IN (0, :tenantId) AND enabled = 1, ordered by priority ascending
Scope filter     Four-dimension AND over resource / action / subjectType / resourceType; * is treated as a pass
Condition eval   An expression tree compiled from the DSL or from structured JSON
Result merge     A DENY hit short-circuits; an ALLOW hit continues scanning so that a lower-priority DENY still takes effect
                 STEP_UP records the first hit and finally outranks ALLOW
Error handling   Only ALLOW and shadow policies may be skipped; an evaluation error on DENY or STEP_UP is treated as "condition met"
No hit           Falls back to default-effect, which ships as DENY
```

Limits: a single evaluation is capped at 2000 steps, and exceeding the cap yields `INDETERMINATE`; the wall-clock budget defaults to 1000ms. The policy cache TTL is 60 seconds, and publishing or disabling invalidates it immediately.

Integration points: application sign-in (`authorization_mode = POLICY`), step-up authentication in the login chain, the explicit decision API (single and batch), and the delegation-scope decision for non-human identities. The console's own endpoint authorisation does not go through the policy engine; it uses the permission-code snapshot carried by the session.

## Audit writes

```
Write      Serialised under a lock per tenant; seq_no = MAX(seq_no)+1, prev_hash = the previous record_hash
           Up to 5 retries when the unique key uk_audit_chain is hit
Normalise  Timestamps and JSON are truncated to the column precision before writing; otherwise the value read back
           from the database differs from the one used to compute the digest and the chain is bound to break
Verify     record_hash is recomputed row by row and prev_hash checked against it; returns the first break position
           or the chain-head digest
Export     CSV carries a UTF-8 BOM; every field is first neutralised for formula injection, then escaped per RFC 4180
```

The append-only store has no delete path and the platform offers no retention setting: removing rows makes verification fail from the gap onwards. Archiving is done on the database side (partition, export, then `DROP PARTITION`).

## Front-end structure

The console and the portal are one SPA, and the menu is derived from a single route table:

```
routes/modules/*.tsx   Each feature area declares its routes, menu labels, groups, ordering and permission codes
layouts/menu.ts        Filters by permission, sorts by groupOrder and order, builds the sidebar and the command palette entries
pages/**               Page components
theme/                 Theme assembly (see below)
store/                 Session, branding, tenant, tabs, preferences
```

The menu is not a separate configuration file, which is why "a route with no menu entry" or "a menu pointing at a route that does not exist" surfaces at build time. A new page must register its permission code at the same time, otherwise neither the platform administrator nor a tenant administrator can see the entry.

### Theme assembly

The appearance is three layers stacked, lowest priority first:

1. **Built-in presets**: 15 complete Design Token contracts (an algorithm + 487 global keys + 845 component-level keys), looked up by code and **never stored in the database**.
2. **Explicit tenant customisation**: primary colour, corner radius, font, semantic colours. Whether something counts as customised is judged against **the selected preset's own** baseline; otherwise choosing a preset once would pin its primary colour as a tenant override forever.
3. **Accessibility correction**: writes component-level tokens only and never changes `colorPrimary` itself, so the brand colour is not substituted.

The component semantics layer (`classNames` / `styles` on `ConfigProvider`) carries the properties tokens cannot express: `backdrop-filter`, translucent backgrounds, hard shadow offsets, click ripples. The third layer consists of CSS rules that vary with state.

The database stores only the preset code, and a theme snapshot contains no CSS, no JavaScript and no token overrides, so a theme published by an administrator is not an injection channel.

## Deliberate exclusions

The following capabilities are actively excluded, not missing:

| Item | Reason |
| --- | --- |
| Dynamic client registration (RFC 7591) | The endpoint is not advertised. Allowing any party to register a client itself turns the callback allowlist into an attack surface |
| The `password` and `jwt-bearer` grants | The first was removed in Spring Authorization Server 1.0; the second has no provider, and its semantics overlap the platform's own delegation mechanism |
| SAML HTTP-Artifact binding | It would need an extra SOAP endpoint and resolver; the benefit does not justify the implementation surface |
| Family revocation on refresh-token replay | Rotation is implemented (the token changes on every use); "old value replayed -> revoke the whole family" is not |
| Automatic audit retention cleanup | See above; deletion breaks the chain |
| Executing administrator-supplied JavaScript | `custom_js` and `custom_head_html` are stored and delivered by the API only; the platform never writes them into a page |
| Configuration hot reload | Apart from object storage and the per-application sync switch, a configuration change requires a restart, so that two sets of values never coexist at runtime |
