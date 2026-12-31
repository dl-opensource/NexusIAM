# Applications and single sign-on

This group is the console's protocol layer and holds nine pages: applications, signing keys, SAML service providers, CAS services, protocol bridging, reverse proxy routes, upstream identity providers, account linking, and tokens and grants.

## Applications

`/sso/apps`, permission code `app:read`.

An application is the abstraction of a connected system. Each one carries two kinds of information at the same time: how it is presented in the portal, and which protocol it handshakes with.

### Protocols

| Protocol | Handshake | Client credentials required |
| --- | --- | --- |
| `OIDC` | Authorization code + discovery + JWKS | Yes (except public clients) |
| `OAUTH2_PROXY` | OAuth 2.0 for use by oauth2-proxy | Yes |
| `SAML2` | Browser assertion | No |
| `CAS` | Ticket validation | No |
| `JWT` | The platform signs a JWT directly for the business system | No (no client registered, no client_id/secret issued) |
| `PROXY` | The platform manages the session and forwards to the origin | No |
| `FORWARD_AUTH` | Gateway subrequest decision | No |
| `API` | Machine-to-machine calls only | Yes |

### Key fields

| Field | Description |
| --- | --- |
| `code` | Application code, unique within the tenant, pattern `^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$` |
| `client_id` | Protocol client identifier, **globally unique across tenants**; auto-generated with the `nxi_` prefix when left empty |
| `authorization_mode` | `EXPLICIT` / `POLICY` / `ALL`, decides who can sign in |
| `sso_initiation` | `SP` / `IDP` / `BOTH`, controls the initiation direction |
| `visible_in_portal` | Whether the application appears in the portal `我的应用` ("My applications") list |
| `mfa_policy_id` | Overrides the MFA policy for this application only |
| `provisioning_enabled` | Whether accounts are pushed to this application |

### Onboarding templates

The template catalogue is static code and is never stored in the database. It has two layers:

- **Onboarding shapes** (7): single-page application, server-side web application, mobile or desktop client, machine-to-machine, input-constrained device, SAML service provider, CAS service.
- **Named templates** (15): parameter combinations for in-house applications and for common open-source and cloud products.

The callback addresses in a template carry a `{host}` placeholder and **are only a filling hint — they are never written into the allow list automatically**. The reason is to keep template values from being mistaken for authoritative configuration, which would leave the callback address inconsistent with the real domain at deployment time.

![Application management](../../img/console-apps.png))

### Secret rotation

The plaintext of an application credential is returned exactly once, in the response to a successful create; the database stores ciphertext, a hash and a fingerprint. After rotation the old value still validates during the grace period (7 days by default, `nexusiam.app.secret-grace-days`), so callers that have not switched yet are not cut off.

## Signing keys

`/sso/signing-keys`, permission code `key:read`.

| Item | Values |
| --- | --- |
| Algorithm | Key specs `RSA2048` (default) / `RSA4096` / `EC-P256` / `EC-P384` / `SM2`; the JWS algorithms persisted accordingly are `RS256` / `ES256` / `ES384` / `SM2`. A generate request also accepts algorithm names, but `RS256`/`RS384`/`RS512` are all mapped to `RSA2048`: requesting `RS512` still yields a 2048-bit RSA key signed as `RS256`. Pick `RSA4096` when you need 4096 bits |
| Purpose | `SIGNING` / `ENCRYPTION` |
| Ownership | Tenant level; `tenant_id = 0` means platform level |

Lifecycle: **generate → activate → rotate → retire → revoke**. A newly generated key waits for activation and does not sign anything. Activating it demotes the previously active key in the same group (tenant × algorithm × purpose) to retired, and that key keeps verifying signatures through the grace period so already-issued tokens do not fail immediately. A revoked key is removed from every query, from the JWKS document and from the verification set.

Private keys are encrypted as PKCS#8 before storage; public keys are stored in plaintext and shown read-only. Key identifiers and public-key fingerprints are all that ever appear in an API response, a log line or an audit detail.

**With no activated signing key, token issuance falls back to an in-memory stopgap key**: it is not persisted, it dies on restart, and every token signed with it becomes unverifiable. Generating and activating a key on this page is therefore mandatory on first deployment, and the bootstrap flow does this step automatically.

![Signing keys](../../img/console-signing-keys.png))

## SAML service providers

`/sso/saml-sps`, permission code `sso:read`.

The registry of SAML applications the platform issues assertions to in its role as identity provider.

| Configuration | Default | Description |
| --- | --- | --- |
| `sign_assertion` | On | Sign the assertion |
| `sign_response` | Off | Sign the response; enabling it together with assertion signing increases message size |
| `encrypt_assertion` | Off | Encrypt the assertion; the application must supply an encryption certificate |
| `want_authn_requests_signed` | Off | Require the application to sign its authentication requests |
| `name_id_format` | — | Four formats: `unspecified` (username), `emailAddress`, `persistent` (derived from tenant + user + SP), `transient` (one-time random) |
| `attribute_mapping` | Six entries by default | "IAM field → SAML attribute name"; when unconfigured, username, email, display name, phone, organisation name and roles are released |

Signature algorithms supported are RSA-SHA256/384/512 and ECDSA-SHA256/384. `rsa-sha1` is rejected on both the signing and the verifying side.

Metadata addresses: `GET /saml2/metadata` (platform level) and `GET /saml2/{tenant-code}/metadata` (tenant level; the placeholder is the tenant code). When no usable signing key exists the endpoint returns 503 and states the reason.

![SAML service providers](../../img/console-saml-sps.png))

## CAS services

`/sso/cas-services`, permission code `sso:read`.

| Item | Description |
| --- | --- |
| Protocol version | 1.0 (plain-text yes/no), 2.0 (XML), 3.0 (XML with an attribute block); 3.0 is the default |
| Service matching | Full-regex semantics (not prefix matching), with a runtime time budget to guard against catastrophic backtracking |
| Attribute release | Which attributes are returned is decided per service configuration |
| Proxying | Allowed-proxy list plus a proxy-chain depth limit; when the PGT callback fails an ST is still issued but no PGT |
| Signing | Validation responses may optionally be signed |

The page provides a dry-run entry: enter a service URL and it returns whether that service's matching rule is hit and why, so a faulty regular expression is caught before production rather than after.

Validation endpoints: `/cas/validate`, `/cas/serviceValidate`, `/cas/p3/serviceValidate`, `/cas/proxyValidate`, `/cas/proxy`. `format=JSON` is not supported.

![CAS services](../../img/console-cas-services.png))

## Protocol bridging

`/sso/protocol-bridges`, permission code `sso:read`.

For the case where an application only speaks protocol A while the identity source only speaks protocol B. A typical combination: existing CAS clients against an upstream corporate identity source that supports OIDC only. A bridge record defines the two protocols, the mapping between them, and the tenants it applies to.

![Protocol bridging](../../img/console-protocol-bridges.png))

## Reverse proxy routes

`/sso/proxy-routes`, permission code `sso:read`.

Maintains the route table for the `FORWARD_AUTH` and `OAUTH2_PROXY` modes: match prefix or host, upstream address, required scopes and roles, cookie domain, session duration, header mapping, and whether the prefix is stripped.

The page provides a `试算` ("path dry-run") entry: given a request path and a subject it returns which route the request hits, the decision, and the identity headers that would be injected, so a configuration change can be verified before it goes live.

![Reverse proxy routes](../../img/console-proxy-routes.png))

## Upstream identity providers

`/sso/upstream-idps`, permission code `upstream:read`.

Delegates the sign-in action to an external identity system. The difference from an `身份源` ("identity source") is explained in [Core concepts](../start/concepts.md): this one works through a browser redirect and is used for signing in; an identity source works through a server-side pull and is used for moving data.

### Supported types

OIDC, OAuth 2.0, SAML 2.0, CAS, DingTalk, Feishu, WeCom, WeChat, QQ, Weibo, GitHub, Google, Microsoft Entra ID.

LDAP is deliberately excluded and the page states the reason: it is a directory synchronisation protocol and has no browser authorisation flow.

### Common configuration

| Configuration | Description |
| --- | --- |
| `show_on_login_page` | Whether a button appears on the login page |
| `auto_provision` | Create an account automatically on first sign-in (on by default) |
| `jit_enabled` | Refresh managed fields on every sign-in (on by default) |
| `account_link_policy` | `AUTO_BY_EMAIL` / `FIRST_LOGIN_MANUAL` / `FORBIDDEN` / `ADMIN_ONLY` |
| `target_org_id` / `org_landing_mode` | Organisation the created account lands in, and the affiliation-following policy |
| `default_roles` | Roles granted when the account is created |
| `attribute_mapping` | Upstream claim → IAM field |

### What JIT may overwrite

Automatic refresh may overwrite exactly six fields: `email`, `mobile`, `nickname`, `displayName`, `realName`, `avatar`. **Status fields are deliberately excluded**: otherwise a single upstream sign-in could bring a suspended account back to usable. Organisation affiliation and user type are outside the allow list as well.

A failed refresh does not block the sign-in; it only logs a warning.

### Account linking policies

| Policy | Behaviour |
| --- | --- |
| `AUTO_BY_EMAIL` | Link to an existing account by email address; an unverified email may only be linked if it falls inside the trusted domain allow list |
| `FIRST_LOGIN_MANUAL` | On first sign-in the user must claim the account against an existing platform account; the claim token travels in an HttpOnly Cookie and is valid for 600 seconds by default |
| `ADMIN_ONLY` | Accepts only links an administrator established in advance |
| `FORBIDDEN` | Linking is prohibited; sign-in is refused even if a historical link exists |

### Outbound security boundary

Addresses in an upstream configuration are requested from the server side, so they are subject to SSRF constraints: private-network endpoints are refused by default, and even when they are explicitly opened, loopback, link-local (including the metadata address) and carrier-grade network ranges are always refused. The return address must hit the allow list. Anonymous endpoints are rate limited by source IP, and when Redis is unavailable the request is refused rather than allowed through.

![Upstream identity providers](../../img/console-upstream-idps.png))

## Account linking

`/sso/user-links`, permission code `upstream:read`.

Shows the bindings between external identities and platform users, and supports creating and removing them by hand.

The link table uses a discriminator column to tell the origin apart: `ID_SOURCE` (directory synchronisation) and `UPSTREAM_IDP` (sign-in federation). The two kinds of record share the same key space, so without the discriminator column synchronisation and federation would misread each other's rows. The unique key includes the tenant, because the same identity provider can return the same subject identifier for different tenants.

![Account linking](../../img/console-user-links.png))

## Tokens and grants

`/sso/tokens`, permission code `oidc-token:read`.

A token ledger: search issued access token and refresh token records by application, subject, scope and status. Revocation and plaintext viewing are supported, the latter behind its own permission bit and switchable off entirely. Refresh records are classified as rotation rather than revocation, which matches the protocol semantics.

The revocation source is recorded as a distinction: self-service withdrawal by the user, administrator revocation, expiry cleanup, single logout, session-hijack handling, password-change cascade, concurrency policy eviction, automatic alert handling, and so on, so that a later investigation can tell who caused a given invalidation.

![Tokens and grants](../../img/console-tokens.png))

## Related documents

| Topic | Document |
| --- | --- |
| Endpoints, grants and claim configuration | [OIDC and OAuth 2.0](../protocols/oidc.md) |
| Assertion and binding details | [SAML 2.0](../protocols/saml.md) |
| Forward Auth header contract | [Forward Auth gateway integration](../dev/forward-auth.md) |
| The full upstream federation flow | [Upstream identity federation](../protocols/federation.md) |
