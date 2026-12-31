<div align="center">

<img src="docs/img/brand/nexusiam-mark.png" width="96" height="96" alt="NexusIAM">

# NexusIAM

**Self-hosted identity and access management for humans, services and agents.**

[Documentation](https://doc.nxi.devloom.cn) · [Live demo](https://demo.nxi.devloom.cn) · [Quick start](https://doc.nxi.devloom.cn/#/start/quickstart) · [Architecture](https://doc.nxi.devloom.cn/#/start/architecture) · [Report an issue](https://github.com/dl-opensource/NexusIAM/issues)

English | [简体中文](README.zh-CN.md)

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/dl-opensource/NexusIAM/ci.yml?branch=main&label=ci)](https://github.com/dl-opensource/NexusIAM/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dl-opensource/NexusIAM?label=release)](https://github.com/dl-opensource/NexusIAM/releases)
![Java](https://img.shields.io/badge/Java-21-orange.svg)
![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.3-6DB33F.svg)
![React](https://img.shields.io/badge/React-18-149eca.svg)
![Ant Design](https://img.shields.io/badge/antd-6-1677FF.svg)
![MySQL](https://img.shields.io/badge/MySQL-8.4-4479a1.svg)
![PRs](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)

</div>

---

NexusIAM is a single deployable identity platform. It speaks **OIDC, OAuth 2.0,
SAML 2.0, CAS and SCIM 2.0** to the applications around it, federates sign-in to
**13 upstream identity systems**, pulls directory data from the systems that
already hold your people, and records every authentication and authorisation
decision in a **verifiable per-tenant hash chain**.

One process serves many tenants. Each tenant gets its own branding, login pages,
policies and quota, while protocol endpoints, signing keys and audit records
stay isolated per tenant.

![Sign-in portal with upstream federation](docs/img/login-portal.png)

---

## What it looks like

| **Admin console** — users, organisations, applications, policies and audit in one data model. | **Access governance** — roles, permission codes and a PBAC policy engine with dry-run and replayable decisions. | **Branding** — 15 theme presets rendered from real design tokens, publishable custom themes, five page types and four login layouts. |
|:--:|:--:|:--:|
| ![Console overview](docs/img/console-dashboard.png) | ![Policies](docs/img/console-policies.png) | ![Themes](docs/img/console-themes.png) |

---

## Highlights

**Fully open source, no feature tiers.** Protocols, multi-tenancy, the audit
chain, branding, directory sync and governance all ship in one Apache-2.0
artifact. There is no enterprise flag to unlock and no per-seat gate.

**Multi-tenant by construction.** Tenancy is resolved from headers, path
prefixes, client identifiers, custom domains and subdomains, in that order. An
explicitly named tenant that cannot be resolved returns 404 rather than silently
falling back to the default.

**An audit trail that can prove itself.** Every record carries the hash of the
one before it, per tenant. Modification, deletion or insertion anywhere in the
chain is detectable by re-verifying it. The application deliberately exposes no
retention or purge switch — deleting rows from inside would destroy the property
the table exists to provide.

**Protocol coverage that reaches the legacy estate.** Authorization code, device
code and token exchange; SAML in both IdP and SP roles with signed
`AuthnRequest`; CAS 1.0/2.0/3.0 with proxy chains; SCIM 2.0 as a provider;
forward-auth for gateways; and protocol bridges for applications that will only
ever speak the old protocol.

**Brand identity as configuration.** Colours, radius, semantic tokens, login
background, footer, email shell and page copy are managed per tenant, previewed
against the real component tree, versioned, published and rolled back. Admin
supplied scripts are stored but never executed — the login page is a credential
surface.

**Humans, services and agents in one model.** Service accounts, API keys and
agent identities share the same roles, permission codes and policy engine, with
delegation that narrows scope, tool-level allow and deny lists, concurrency and
budget limits, and per-call logs.

**Directory sync that survives real environments.** LDAP, AD, DingTalk, Feishu,
WeCom, SCIM, CSV and JDBC sources; full, incremental and webhook-triggered runs;
field-level conflict strategies; dry runs; and a per-object log carrying the
before and after value of every field it touched.

---

## Architecture

```mermaid
flowchart TB
    subgraph Clients["Access surfaces"]
        A["Applications<br/>OIDC · SAML2 · CAS · JWT"]
        G["Gateways<br/>forward-auth · oauth2-proxy"]
        S["Systems<br/>Open API · Java SDK"]
    end

    subgraph Core["NexusIAM server"]
        P["Protocol layer"]
        E["Policy engine<br/>PDP / PEP"]
        D["Directory & sync engine"]
        N["Non-human identity"]
        U["Audit chain"]
    end

    subgraph Data["State"]
        M[("MySQL<br/>89 tables")]
        R[("Redis<br/>sessions · locks")]
        K[["Signing keys<br/>KEK-protected"]]
    end

    subgraph Fed["Upstream (optional)"]
        I["13 identity systems<br/>OIDC · SAML · CAS · LDAP vendors · social"]
    end

    A --> P
    G --> P
    S --> P
    P --> E
    P --> D
    P --> N
    E --> U
    D --> U
    N --> U
    E --> M
    D --> M
    U --> M
    P --> R
    P --> K
    I -.-> P
```

## Sign-in flow

```mermaid
sequenceDiagram
    participant U as User
    participant A as Application
    participant I as Upstream IdP (optional)
    participant N as NexusIAM

    U->>A: Open a protected page
    A->>N: authorize (PKCE, tenant-scoped)
    N->>U: Login page (tenant branding)
    U->>N: Credentials, OTP, passkey or push
    N->>N: Risk scoring, MFA policy, session
    opt Federated sign-in
        N->>I: Redirect to upstream
        I-->>N: Assertion or code
        N->>N: JIT provision, account link
    end
    N-->>A: Code exchange → tokens
    A->>N: JWKS verification
    A-->>U: Signed in
    N->>N: Append to tenant audit chain
```

---

## Protocol support

| Capability | Status | Notes |
| --- | :---: | --- |
| OIDC / OAuth 2.0 authorization code + PKCE | ✅ | Public clients always require PKCE |
| Refresh token rotation | ✅ | Rotated on every use |
| Device flow (RFC 8628) | ✅ | Opt-in per application |
| Token exchange (RFC 8693) | ✅ | Opt-in; `act` claim emitted |
| Client credentials | ✅ | Machine-to-machine |
| Introspection / revocation | ✅ | Enforced at `/userinfo`, fail closed |
| SAML 2.0 IdP | ✅ | POST and Redirect bindings, signed assertions, encryption, metadata |
| SAML 2.0 SP (upstream) | ✅ | HTTP-POST assertions; signed `AuthnRequest` configurable |
| CAS 1.0 / 2.0 / 3.0 | ✅ | Proxy chains, attribute release, service regex matching |
| SCIM 2.0 server | ✅ | Users, Groups, PATCH, bulk, filter, paging |
| SCIM 2.0 outbound | ✅ | Per-application delivery ledger with retry |
| Forward auth | ✅ | Nginx, Traefik, Envoy, oauth2-proxy |
| Multi-tenant isolation | ✅ | Per-tenant endpoints, keys, branding and audit |
| Dynamic client registration (RFC 7591) | ⛔ | Deliberately not enabled |
| `password` / `jwt-bearer` grants | ⛔ | Deliberately not supported |
| SAML HTTP-Artifact binding | ⛔ | Deliberately not supported |
| PAR · DPoP · JAR · CIBA | ⬜ | Roadmap |
| SCIM `/.search`, `/Me`, ETag | ⬜ | Roadmap |

⛔ marks a decision under the current threat model, not a missing feature.

---

## Documentation

Full documentation lives at **[doc.nxi.devloom.cn](https://doc.nxi.devloom.cn)**
and is maintained in this repository under [`docs/`](docs), so the site and the
repo never diverge.

| Section | Contents |
| --- | --- |
| [开始使用 / Getting started](docs/start/overview.md) | Overview, quick start, core concepts, architecture |
| [控制台导览 / Console tour](docs/console/shell.md) | All 60 grouped console pages plus the top-level dashboard (61 menu routes), by responsibility, with screenshots |
| [品牌与门户 / Branding](docs/brand/theming.md) | Theme presets, custom themes, login page variants, user portal |
| [协议与接入 / Protocols](docs/protocols/oidc.md) | OIDC, SAML, CAS, SCIM, federation, provisioning, bridges |
| [开发者 / Developers](docs/dev/open-api.md) | Open API, service accounts and agents, forward auth, Java SDK |
| [部署与运维 / Operations](docs/deploy/install-script.md) | Installer script, Compose, Kubernetes, configuration, TLS, backup, troubleshooting |
| [安全与合规 / Security](docs/security/model.md) | Security model, audit chain, hardening checklist |

![Documentation site](docs/img/docs-site.png)

---

## Quick start

**One command.** The installer generates a master key and an admin password,
pulls the published images, starts the stack and waits for the gateway.

```bash
curl -fsSL -o install.sh   https://raw.githubusercontent.com/dl-opensource/NexusIAM/main/deploy/install.sh
bash install.sh --base-url http://localhost:9080
```

No version to pick: the installer resolves the newest published release, pulls
its images under the `latest` tag and downloads the matching Compose files, so
the two always come from the same release. Pin with `--version 1.0.4` when you
need a rollback point.

Evaluating features? Add `--with-demo` to seed a fictional org tree, users, groups
and applications, so the audit chain, policy tiering and separation of duties are
clickable immediately. Demo credentials are randomly generated and written to
`.demo-password`; there is no factory demo password, and production installs
should leave the flag off.

Flags worth knowing: `--external-db` (existing MySQL/Redis), `--bind-loopback`
(gateway back to `127.0.0.1`, served by a front proxy), `--with-docs` (local
documentation container), `--registry <repo>` (mirror or self-hosted registry),
`--build` (build from source when images are unreachable). Details in the
[deployment guide](https://doc.nxi.devloom.cn/#/deploy/install-script).

**From source.** The same stack, built locally:

```bash
git clone https://github.com/dl-opensource/NexusIAM.git
cd NexusIAM/deploy
cp .env.example .env
docker compose -f docker-compose.yml pull
docker compose -f docker-compose.yml up -d
```

Images are published to `devloom0/nexusiam-{server,console,docs}` on Docker Hub as
public repositories, so `docker compose pull` needs no login. Every release moves
both `latest` and a numeric tag matching the git ref, and each tag carries
`linux/amd64` and `linux/arm64`. The gateway is stock nginx plus a mounted config,
so no image is published for it.

The gateway binds to `0.0.0.0:9080` by default, so the instance is reachable from
outside the moment the install finishes. That is convenience, not encryption: nginx
inside the container only listens on 80, so the leg is plain HTTP and TLS needs a
home — a cloud load balancer terminating HTTPS and forwarding to `HTTP_PORT`, or the
commented 443 server block in `nginx/nexusiam.conf` with certificates mounted. Pass
`--bind-loopback` to keep the gateway on the host's loopback behind your own proxy.
Open <http://localhost:9080> and sign in as `admin`; with the source path the
password is `Nexusiam@2026`, with the installer it is written to
`.bootstrap-admin-password`.

> [!CAUTION]
> That password is a published default, and the gateway is externally reachable by
> default, so it is attemptable over the public network as soon as the install ends.
> The account is flagged for a forced password change: complete it on the first
> sign-in, as the first step rather than as later hardening.

Schema creation and reference-data seeding run automatically on first boot; no
manual DDL is needed. An existing database is reconciled additively at startup.

To use an existing MySQL or Redis instance:

```bash
cd deploy
# set SPRING_DATASOURCE_* and SPRING_DATA_REDIS_* in .env first
docker compose -f docker-compose.yml -f docker-compose-external-db.yml up -d
```

Configuration is documented in [`deploy/.env.example`](deploy/.env.example).
Values marked as must-change have to be changed before production use: the
master key, the database password, the public base URL and the bootstrap admin
password.

## Requirements

| Component | Version |
| --- | --- |
| JDK | 21 |
| MySQL | 8.4 (or a compatible server) |
| Redis | 7.4 |
| Node.js | ≥ 22.18, with pnpm ≥ 10 via `corepack` |
| Docker Compose | v2.24.4+ for the external-database overlay |

## Building from source

```bash
# server
cd server && mvn clean package -DskipTests

# Java SDK
cd ../sdk && mvn install

# console
cd ../console && corepack pnpm install && corepack pnpm build

# documentation site
cd ../docs-site && corepack pnpm install && corepack pnpm build
```

## Repository layout

| Path | Contents |
| --- | --- |
| `server/` | Spring Boot application: protocols, identity, policy, sync, audit, branding |
| `sdk/` | Java client for the Open API, with Spring Boot auto-configuration |
| `console/` | React + Ant Design console, portal and login pages |
| `docs/` | Documentation source and images |
| `docs-site/` | Static documentation site built from `docs/` |
| `deploy/` | Compose files, Kubernetes manifests, Helm chart, nginx configuration, environment template |

## Tests

```bash
cd server && mvn test
cd ../sdk && mvn test
cd ../console && corepack pnpm test
```

The server suite covers protocol endpoints, policy evaluation, the audit chain,
tenant isolation, credential handling and the bootstrap sequence. The SDK suite
pins the contract against the backend catalogue so a renamed field fails the
build instead of surfacing as a null at runtime. The console suite asserts
permission matching, tenant path handling and menu derivation.

## Roadmap

Active areas:

- Advanced authorisation: PAR, DPoP, JAR, CIBA and Rich Authorization Requests
- SCIM `/.search`, `/Me` and ETag concurrency
- Additional outbound directory targets
- Session-bound revocation for JWT access tokens
- Key rotation for the data-encryption master key
- Broader deployment guidance and a user manual

Deliberately out of scope: dynamic client registration, the ROPC and
JWT-bearer grants, SAML Artifact binding, and any admin-supplied script
execution.

## Security

Please report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md) rather than opening a public issue. Design decisions
that affect the security posture are documented in
[docs/security/model.md](docs/security/model.md).

## Contributing

Start with [CONTRIBUTING.md](CONTRIBUTING.md) — it lists the checks a change
must pass, including schema compatibility for existing databases and permission
seeding for every new console route.

## A note from the authors

The identity layer is the entry point of every system, and it is also the layer
most often split into "community" and "enterprise". We chose not to. Everything
in NexusIAM — protocols, tenancy, the audit chain, branding, synchronisation and
governance — is in this repository, under Apache-2.0, and the artifact you build
is the whole product.

Read the source. Change any line. Run it on a machine in your own data centre
and maintain it there for years if that is what your organisation needs.

We ask for one thing in return: write it as if it were the system you would want
to inherit at three in the morning when logins are broken and someone is
waiting. Errors that name their cause. Configuration with sane defaults.
Behaviour that can be proven from the audit trail afterwards.

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
