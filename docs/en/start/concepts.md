# Core concepts

This page defines the terms NexusIAM uses and the relationships between them. Everything else in the documentation follows what is set out here.

## Object relationships

```
Tenant
├── Org (tree, with an owner)
├── User ──┬── Group (static / dynamic)
│          ├── SubjectRole
│          └── Credential (password, TOTP, passkey)
├── App ───┬── Protocol client (OIDC / OAuth 2.0)
│          ├── SAML service provider
│          ├── CAS service
│          └── AppGrant
├── Role ── Permission
├── Policy (PBAC)
├── UpstreamIdp (sign-in federation)
├── IdentitySource (directory sync)
└── AuditLog (chained per tenant)
```

## Tenant

A tenant is the basic unit of data isolation and branding, and it corresponds to one row of `nxi_tenant`. Every tenant has its own domain, branding, policies, quota, signing keys and audit chain.

`tenant_id = 0` is the **platform tenant**. It holds platform-level data: platform administrator accounts, built-in platform roles and permission codes, platform-level branding defaults, platform-level policies and alert rules. When a tenant reads configuration it falls back through three levels — tenant row → platform row → default in the code — so platform-level data is visible to every tenant.

| Attribute | Meaning |
| --- | --- |
| `code` | Tenant code, used for path and domain identification; after creation it is the addressing key |
| `domain` | Primary domain; a match resolves the request to that tenant |
| `plan` | Plan identifier, display only — it takes part in no limit check |
| `max_users` / `max_apps` / `max_storage_bytes` / `max_api_rpm` | The four enforced quotas; `0` means unlimited |
| `status` | `ACTIVE` / `SUSPENDED` / `ARCHIVED`; the state machine blocks illegal transitions |
| `expire_at` | Expiry moment; expiry and suspension are two different rejection reasons |

### Tenant addressing

The server determines the tenant of a request in a fixed order of priority:

1. The request header `X-Tenant-Code` or `X-Tenant-Id`
2. The path prefix `/t/{tenant-code}/...`
3. A `client_id` on a protocol endpoint, resolving the owning tenant of that application
4. An exact match of the request Host against a registered custom domain
5. The `{tenant-code}.{registered suffix}` prefix of the request Host
6. The platform default tenant (`is_default = 1`)

A request that names a tenant explicitly but cannot be resolved returns 404 outright; it never degrades silently to the default tenant. The default tenant is only used when the domain matches no rule at all.

### Platform administrator and tenant administrator

These are concepts at different levels and must not be conflated:

- `nxi_user.is_platform_admin` is a **flag on the account**, written by the seed. It is not the same thing as any role.
- `PLATFORM_ADMIN` and `TENANT_ADMIN` are **built-in roles**; what they can call is decided by their set of permission codes.
- A platform administrator can "act as a tenant" (`X-Act-As-Tenant`). That mechanism only changes the data scope; it does not change the session identity or where the permissions come from.
- Application access control **does not exempt platform administrators**. By default a platform administrator cannot sign in to a downstream application through single sign-on; an explicit application grant is required. This is a separate rule from platform administrators always passing API authorisation, and the reasoning for each is in the [security model](../../security/model.md).

## Subject

A subject is anything that can be granted permission. There are four types, and they appear in `nxi_subject_role.subject_type` and in the `subjectType` of an authorisation policy:

| Type | Description |
| --- | --- |
| `USER` | A human user; credentials and multi-factor bindings attach to this type |
| `GROUP` | A group of users, either static (members maintained by hand) or dynamic (`rule_expression`, recomputed on a schedule) |
| `SERVICE_ACCOUNT` | A service account: a machine identity whose credentials can be rotated |
| `AGENT` | An agent identity, constrained by trust level, concurrency, rate and a tool allow list |

An organisation (`ORG`) can also be an authorisation subject: granting a role to an organisation is equivalent to granting it to the members of that organisation and of its ancestor chain. That is scope convergence, not a fifth subject type.

## Application and protocol client

An **application** (`nxi_app`) is the abstraction of a business system that connects to NexusIAM. It carries its protocol type, owner visibility, portal presentation and authorisation mode, among other attributes. A **protocol client** is the concrete realisation at the protocol layer. The relationship between the two:

| Application protocol | Protocol-layer object | Notes |
| --- | --- | --- |
| `OIDC` / `OAUTH2_PROXY` / `API` | One row of `oauth2_registered_client` | Synchronised from the application by the registrar; client credentials are required |
| `SAML2` | One row of `nxi_saml_sp` | Registration of a service provider for the times the platform is the identity provider |
| `CAS` | One row of `nxi_cas_service` | Service address matched by regular expression |
| `JWT` / `PROXY` / `FORWARD_AUTH` | None | No standard protocol handshake involved |

`client_id` is **globally unique** (across tenants); an application `code` is unique within its tenant. An application is not simply an OAuth client: only the three protocols that need client credentials create a registration record on the authorization server side, and suspending an application revokes that registration as well.

### Authorisation mode

`authorization_mode` decides "who may sign in to this application":

| Value | Decision |
| --- | --- |
| `EXPLICIT` (default) | A row of application grant must exist; the grantee can be a user, a group, a role or an organisation |
| `POLICY` | Handed to the policy engine, which is accepted only as `ALLOW`; `STEP_UP` has no place to run an extra authentication step at a protocol endpoint, so it is treated as a denial |
| `ALL` | Every effective subject of that tenant may access it |

A value that cannot be recognised is always rejected; nothing is let through silently.

## Roles, permission codes and policies

The three mechanisms answer different questions; do not mix them up:

| Mechanism | Question it answers | Granularity | Where it is evaluated |
| --- | --- | --- | --- |
| Permission code | Can this API be called | `resource-prefix:action` | Snapshot of permission codes in the session + a per-request check in the backend |
| Role | A set of permission codes, inheritable and mutually exclusive | Tenant × application namespace | As above |
| Policy | Under which conditions is it allowed | Four dimensions: resource, action, subject, environment | The policy engine (application sign-in, step-up authentication, the explicit decision API) |

- Permission codes look like `user:read`, `app:grant`, `audit:verify`. There are 158 of them out of the box, derived from 45 module prefixes and an action vocabulary.
- A wildcard is only allowed on the **granted** side: `app:*` covers `app:read`. The request side accepts no wildcard.
- Roles support mutual-exclusion declarations (separation of duties); a conflict is refused at grant time and audited.
- A policy's `effect` is `ALLOW` / `DENY` / `STEP_UP`. `DENY` takes priority and short-circuits, and a lower `priority` number wins.

The console's menus and buttons are shown or hidden by front-end permission codes, but **the server is the only arbiter**: the front-end check only affects visibility.

## Identity source and upstream identity provider

These two are easily confused and have completely different responsibilities:

| | Identity source (`IdentitySource`) | Upstream identity provider (`UpstreamIdp`) |
| --- | --- | --- |
| Purpose | Bring the **people and organisation data** of an external directory into NexusIAM | Delegate the **sign-in act** to an external identity system |
| Interaction | The server pulls or receives a push; no browser involved | The browser is redirected to the upstream authorisation page and returns with an assertion |
| Supported types | LDAP, AD, DingTalk, Feishu, WeCom, SCIM, CSV, database | OIDC, OAuth 2.0, SAML 2.0, CAS, DingTalk, Feishu, WeCom, WeChat, QQ, Weibo, GitHub, Google, Entra ID |
| Where you configure it | Identity sync → Identity sources | Applications and single sign-on → Upstream identity providers |

> [!IMPORTANT]
> LDAP cannot be used for sign-in federation. It is a directory synchronisation protocol; there is no browser redirect authorisation flow. The correct approach when users must sign in with LDAP accounts is to configure LDAP as an identity source, sync the accounts, and have users sign in to NexusIAM with the synced account. If LDAP has to authenticate directly, a separate password verification channel must be configured. This constraint is rejected explicitly when saving an upstream identity source, with a message written in Chinese.

## Sessions, devices and credentials

- A **session** lives in Redis; `nxi_session` is a queryable mirror recording the authentication method, source IP, geography, device and logout reason. The cookie name is split per tenant and looks like `{prefix}_T{tenantId}`, which prevents sessions from being mixed between tenants.
- A **device** is the browser device fingerprint profile, used for trusted-device exemption, compliance checks and risk signals. It is a different table and a different concept from push-authentication devices (`nxi_push_device`).
- A **credential** (`nxi_credential`) stores the password hash and its algorithm identifier, and transparently upgrades it to the currently preferred algorithm once a sign-in has passed verification.

## Audit chain

`nxi_audit_log` is an **append-only** table with no logical delete column. Every record carries:

- `seq_no`: a monotonically increasing sequence number within the tenant; each tenant forms its own chain
- `prev_hash`: the chain hash of the previous record; the genesis value is 64 `0`s
- `record_hash`: `H(prev_hash | seq_no | normalised payload)`

Rewriting, deleting or inserting any record therefore makes `prev_hash` disagree for every record after it, and the verification endpoint returns the first break position. The platform deliberately **offers no** audit retention or purge configuration: deleting rows from the application would destroy the very property the table exists to provide, and archiving is a database operations responsibility.

## Branding, themes and login pages

| Object | What it covers | Storage |
| --- | --- | --- |
| Branding configuration `nxi_brand_config` | Name, logo, colours, radius, footer, background | One row per tenant, falling back to the platform row |
| Theme preset | The whole look (1332 design tokens) | Only the preset code is stored; the token contract lives in the front-end code |
| Login page configuration `nxi_login_page_config` | Layout, elements, copy and sign-in methods, per page type (login / register / recovery / MFA / consent) | One row per tenant per type, with a draft and a published version |

A theme snapshot does **not** include custom CSS, custom JS or token overrides, which is why a theme published by an administrator cannot become a script injection channel.

## Terminology

The left column is the term as it appears in the zh-CN interface and documentation; the right column is how the same thing is written in code and in the APIs.

| Chinese term | As written in code and APIs |
| --- | --- |
| 租户 | `tenant` / `tenantId` / `tenantCode` |
| 应用 | `app` / `appId` |
| 权限点 | `permission` / `permissionCode` |
| 上游身份提供方 | `upstream` / `upstreamIdp` |
| 身份源 | `idsource` / `identitySource` |
| 非人类身份 | `nhi` / `serviceAccount` / `apiKey` / `agent` |
| 临时权限 | `temp-perm` / `tempPermission` |
| 访问审查 | `review` / `accessReview` |
