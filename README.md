# NexusIAM

**Self-hosted identity and access management for humans, services and agents.**

Multi-tenant. Protocol-complete. Auditable by construction.

English | [简体中文](README.zh-CN.md)

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Java](https://img.shields.io/badge/Java-21-orange.svg)](https://openjdk.org/projects/jdk/21/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.3-6DB33F.svg)](https://spring.io/projects/spring-boot)
[![Node](https://img.shields.io/badge/Node-%E2%89%A522.18-339933.svg)](https://nodejs.org/)
[![antd](https://img.shields.io/badge/antd-6-1677FF.svg)](https://ant.design/)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

![NexusIAM sign-in portal](.github/assets/portal-login.png)

---

## What it is

NexusIAM is a single deployable identity platform. It speaks OIDC, OAuth 2.0,
SAML 2.0, CAS and SCIM 2.0 to the applications around it, pulls directory data
from the systems that already hold your people, and records every
authentication and authorisation decision in an append-only chain.

One binary serves many tenants. Each tenant gets its own branding, login page,
policies and quota, while protocol endpoints, signing keys and audit stay
isolated per tenant.

## Highlights

**Protocol coverage in both directions.** NexusIAM is an OIDC provider *and* a
SAML service provider: it can federate upward to an existing corporate IdP while
issuing tokens downstream to your applications. Forward auth lets systems that
cannot be modified sit behind the same login.

**Non-human identity is a first-class citizen.** Agents, service accounts, API
keys and delegations have their own lifecycle, trust levels, tool-level
allow/deny rules, call logs and rate limits — not a shared static secret.

**Audit that can be checked.** The audit log is append-only and hash-chained, so
a removed or altered record is detectable. Token issuance is recorded separately
as a ledger with per-phase events, which answers "which tokens does this user
hold right now" and "where did this authorisation fail".

**Access decisions you can explain.** Roles and permission codes combine with a
policy DSL. Decisions are logged and can be simulated before rollout. Temporary
permissions are approval-gated, time-boxed and expire on their own.

**Directory sync that survives reality.** LDAP, Active Directory, DingTalk,
Feishu, WeCom, SCIM, CSV and JDBC sources. Paged and incremental runs, dry run,
explicit conflict strategies, deletion detection, and reverse push with a retry
ledger.

**Brandable without a fork.** 15 built-in theme presets carry a full design-token
contract, and platform administrators can publish additional themes. Presets are
stored as an enum code — never as arbitrary CSS or JavaScript — so a published
theme cannot become an injection channel.

**Chinese cryptographic standards alongside the usual ones.** SM2 / SM3 / SM4
are available next to RSA / AES / SHA-2, selected by configuration.

## Architecture

```mermaid
flowchart TB
    subgraph clients["Clients"]
        B["Browser"]
        A["Business application"]
        S["SDK / open API caller"]
    end

    subgraph edge["Edge"]
        G["nginx gateway<br/>protocol routing · issuer redirect"]
    end

    subgraph app["NexusIAM server (Spring Boot 3.3 / Java 21)"]
        P["Protocol layer<br/>OIDC · OAuth2 · SAML2 · CAS · SCIM2 · forward-auth"]
        C["Console API<br/>session + XSRF · permission codes"]
        O["Open API<br/>application token · per-dataset grants"]
        E["Policy engine<br/>DSL · AST budget · decision log"]
        Y["Sync engine<br/>paged · incremental · reverse push"]
        N["Non-human identity<br/>agents · keys · delegations · tool rules"]
        U["Audit<br/>append-only hash chain · token ledger"]
    end

    subgraph data["State"]
        M[("MySQL 8.4")]
        R[("Redis 7.4<br/>sessions · locks · rate limits")]
        J["Signing keys<br/>RSA · EC · SM2"]
    end

    B --> G
    A --> G
    S --> G
    G --> P
    G --> C
    G --> O
    P --> E
    C --> E
    O --> E
    P --> U
    C --> U
    O --> U
    E --> M
    Y --> M
    N --> M
    U --> M
    P --> R
    C --> R
    O --> R
    P --> J
```

## Sign-in flow

```mermaid
sequenceDiagram
    participant U as Browser
    participant App as Business app
    participant N as NexusIAM
    participant IdP as Upstream IdP

    U->>App: access protected page
    App->>U: 302 to /oauth2/authorize
    U->>N: authorize (PKCE S256)
    alt upstream federation
        N->>IdP: AuthnRequest / authorize
        IdP-->>N: assertion / code
        N->>N: verify signature, audience, InResponseTo
    else local credentials
        U->>N: password / passkey / TOTP / push
    end
    N->>N: policy decision + risk step-up
    N-->>U: 302 with code
    U->>App: code
    App->>N: POST /oauth2/token (code + verifier)
    N-->>App: id_token + access_token + refresh_token
    App->>N: /userinfo
    N-->>App: claims
    N->>N: append token ledger + audit chain
```

## Protocol support

| Protocol / capability | Status | Notes |
| --- | :---: | --- |
| OIDC / OAuth 2.0 authorization code + PKCE | ✅ | S256 enforced for public clients |
| Refresh token / client credentials | ✅ | refresh tokens rotate on every use |
| Device authorization grant (RFC 8628) | ✅ | user code + consent screen |
| Token exchange (RFC 8693) | ✅ | |
| Introspection / revocation | ✅ | plus an enforced revocation filter |
| Back-channel / front-channel logout | ✅ | per-client `logout_token` |
| SAML 2.0 as IdP | ✅ | signed assertions, optional encryption, metadata |
| SAML 2.0 as SP | ✅ | assertion signature required; optional signed `AuthnRequest` |
| CAS server | ✅ | |
| SCIM 2.0 server (inbound) | ✅ | PATCH, bulk, filter, sort, paging |
| SCIM 2.0 client (outbound) | ✅ | per-application delivery ledger and retry |
| Forward auth / reverse proxy | ✅ | fail-closed |
| Dynamic client registration (RFC 7591) | ⛔ | deliberately not enabled |
| `jwt-bearer` / `password` grant | ⛔ | deliberately not enabled |
| CIBA · PAR · DPoP · JAR | ⬜ | roadmap |
| SAML artifact binding / inbound encrypted assertion | ⛔ | deliberately not implemented |
| SCIM `/.search`, `/Me`, ETag | ⬜ | roadmap |

`⛔` marks a capability that is deliberately not implemented, not an oversight.
The reason is recorded in the code next to the boundary it protects.

## Screenshots

| | |
| :---: | :---: |
| ![Overview](.github/assets/console-overview.png) | ![Users](.github/assets/console-users.png) |
| **Overview** — sessions, risk and resource counters | **Directory** — users, organisations, attributes |
| ![Applications](.github/assets/console-apps.png) | ![Themes](.github/assets/console-themes.png) |
| **Applications** — protocol configuration and grants | **Themes** — 15 built-in presets with live previews |
| ![Policies](.github/assets/console-policies.png) | ![Audit](.github/assets/console-audit.png) |
| **Policies** — DSL editor and decision simulation | **Audit** — append-only hash chain |

Screenshots use local demonstration data.

## Quick start

```bash
git clone https://github.com/dl-opensource/NexusIAM.git
cd NexusIAM/deploy
docker compose -f docker-compose.yml up -d --build
```

The gateway binds to `127.0.0.1:9080`. Open <http://localhost:9080> and sign in
with `admin` / `Nexusiam@2026`.

> **That password is a published default.** The account is flagged for a forced
> password change on first sign-in. Change it before exposing the instance.

Schema creation and reference-data seeding run automatically on first boot; no
manual DDL is needed. An existing database is reconciled additively at startup.

To use an existing MySQL or Redis instance:

```bash
cd deploy
# set SPRING_DATASOURCE_* and SPRING_DATA_REDIS_* in .env first
docker compose -f docker-compose.yml -f docker-compose-external-db.yml up -d
```

Configuration is documented in [`deploy/.env.example`](deploy/.env.example).
Values marked `【必须修改】` must be changed before production use: the master
key, the database password, the public base URL and the bootstrap admin
password.

## Requirements

| Component | Version |
| --- | --- |
| JDK | 21 |
| Maven | 3.9 |
| Node.js | 22.18 or later |
| pnpm | 10, activated through corepack |
| MySQL | 8.4 |
| Redis | 7.4 |

Redis is required at runtime for sessions. Node 22.18 is the minimum because the
console test suite relies on native TypeScript type stripping.

## Building from source

```bash
# server
cd server && mvn test

# Java SDK
cd sdk && mvn test

# console
cd console
corepack enable
corepack pnpm install
corepack pnpm test
corepack pnpm build
```

`corepack` is required: the project pins pnpm 10 through `packageManager` and
enforces it with `engine-strict`, so an older pnpm fails at install time.

Console development server, proxying to a running backend:

```bash
cd console
NEXUSIAM_BACKEND=http://127.0.0.1:8080 corepack pnpm dev
```

Running the server without Docker requires `MYSQL_USER` and `MYSQL_PASSWORD`:
those placeholders have no default, so startup fails fast when they are absent.
The Compose path supplies `SPRING_DATASOURCE_USERNAME` and
`SPRING_DATASOURCE_PASSWORD`, which override them.

## Repository layout

| Path | Contents |
| --- | --- |
| `server/` | Spring Boot application, schema scripts, bootstrap seeding |
| `console/` | React administration console |
| `sdk/` | Java client SDK for the open API |
| `deploy/` | Docker Compose files, nginx and Kubernetes manifests |
| `docs-site/` | Documentation site skeleton |

## Tests

All suites run offline. No MySQL, Redis or network access is required: the server
harness uses an embedded database in MySQL compatibility mode and in-memory
cache templates.

| Suite | Command | Cases |
| --- | --- | --- |
| Server | `cd server && mvn test` | 3046 |
| Java SDK | `cd sdk && mvn test` | 72 |
| Console | `cd console && corepack pnpm test` | 45 |

## Roadmap

- CIBA, pushed authorization requests, DPoP, request objects
- Shared signals / CAEP / RISC
- SCIM `/.search`, `/Me` and ETag concurrency
- Additional outbound directory targets and account merging
- Credential vaulting and session recording for privileged access
- Console body internationalisation (the mechanism exists; page text is not yet
  wired to it)
- Published user manual, deployment guide and integration guide

## Security

Report vulnerabilities privately to **opensource@devloom.cn**. Do not open a
public issue. See [SECURITY.md](SECURITY.md).

Several shipped defaults are unsafe for production and are marked in
`deploy/.env.example`. In particular: never set `CORS_ALLOWED_ORIGINS` to `*`,
and never lose the volume holding a generated master key.

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md)
first — it lists the checks a change must pass, including schema compatibility
on both an empty and an existing database, and permission registration for new
console routes.

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).

## Licence

[Apache License 2.0](LICENSE).

Distributable artefacts bundle third-party components under their own licences,
including a JDBC driver licensed under GPLv2 with the Universal FOSS Exception.
[NOTICE](NOTICE) records the attributions and the basis on which the combination
is distributed.
