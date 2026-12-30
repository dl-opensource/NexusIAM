# NexusIAM

Identity and access management platform. Multi-tenant, self-hostable, with
OIDC / OAuth 2.0, SAML 2.0, CAS, SCIM 2.0 and forward-auth support.

## Status

Version 1.0.0. Interfaces and database schema may still change between minor
versions. Review the changelog before upgrading.

## Capabilities

**Protocols**
- OIDC / OAuth 2.0: authorization code with PKCE (S256), refresh token,
  client credentials, device authorization grant, token exchange (RFC 8693),
  introspection and revocation. Back-channel and front-channel logout.
- SAML 2.0 as identity provider and as service provider. Signed assertions,
  optional assertion encryption, metadata exchange in both directions.
- CAS server, SCIM 2.0 server (inbound provisioning) and SCIM client
  (outbound provisioning to downstream applications).
- Forward auth and reverse-proxy integration for applications that cannot be
  modified.

**Identity lifecycle**
- Users, organisations, groups, custom attribute schemas, invitation codes,
  registration policies, password policies.
- Directory sync from LDAP, Active Directory, DingTalk, Feishu, WeCom, SCIM,
  CSV and JDBC sources. Incremental, paged and full refresh; dry run;
  conflict strategies; reverse push with a retry ledger.

**Access control**
- Roles and permission codes, a policy engine with a DSL, per-application
  grants, temporary permissions with approval gating and automatic expiry,
  access reviews.

**Authentication**
- Password, TOTP, WebAuthn / passkeys, push approval, recovery codes, magic
  links, trusted devices, upstream federation, risk-based step-up.

**Non-human identity**
- Agents, service accounts, API keys, delegations, tool-level allow/deny
  rules, call logging, rate and concurrency limits.

**Operations**
- Append-only audit log with a hash chain, token ledger and phase events,
  alerts and baselines, multi-tenant quotas, brand and login-page
  configuration with built-in theme presets.
- SM2 / SM3 / SM4 support alongside RSA / AES / SHA-2.

## Requirements

| Component | Version |
| --- | --- |
| JDK | 21 |
| Maven | 3.9 |
| Node.js | 22.18 or later |
| pnpm | 10 (activate with corepack) |
| MySQL | 8.4 |
| Redis | 7.4 |

Redis is required at runtime for sessions. Node 22.18 is the minimum because
the console test suite relies on native TypeScript type stripping.

## Quick start with Docker

```bash
cd deploy
docker compose -f docker-compose.yml up -d --build
```

The gateway listens on `127.0.0.1:9080`. Open <http://localhost:9080> and sign
in with `admin` / `Nexusiam@2026`. That password is a published default: the
account is flagged for a forced password change on first sign-in.

Schema creation and reference-data seeding run automatically on first boot.
No manual DDL is required.

To use an existing MySQL or Redis instance, set the `SPRING_DATASOURCE_*` and
`SPRING_DATA_REDIS_*` variables and add the overlay:

```bash
docker compose -f docker-compose.yml -f docker-compose-external-db.yml up -d
```

Configuration is documented in `deploy/.env.example`. Values marked
`【必须修改】` must be changed before production use: the master key, the
database password, the public base URL and the bootstrap admin password.

## Building from source

```bash
git clone https://github.com/dl-opensource/NexusIAM.git
cd NexusIAM
```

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

The console development server proxies to the backend:

```bash
cd console && corepack pnpm dev
```

Set `NEXUSIAM_BACKEND` to point at a running server.

### Running the server without Docker

`mvn spring-boot:run` and `java -jar` require `MYSQL_USER` and
`MYSQL_PASSWORD` to be set: those placeholders have no default, so startup
fails fast when they are absent. The Compose path supplies
`SPRING_DATASOURCE_USERNAME` and `SPRING_DATASOURCE_PASSWORD` instead, which
override them. Redis must be reachable; there is no in-memory fallback outside
the test harness.

## Repository layout

| Path | Contents |
| --- | --- |
| `server/` | Spring Boot application, schema scripts, bootstrap seeding |
| `console/` | React administration console |
| `sdk/` | Java client SDK for the open API |
| `deploy/` | Docker Compose files, nginx and Kubernetes manifests |
| `docs-site/` | Documentation site skeleton |

## Tests

The suites run offline. No MySQL, Redis or network access is needed: the
server harness uses an embedded database in MySQL compatibility mode and
in-memory cache templates.

## Documentation

The user manual, deployment guide and integration guide are not yet
published. `deploy/.env.example` and the in-console help text are the current
configuration references.

## Security

Report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

Apache License 2.0. See [LICENSE](LICENSE).

This product bundles third-party components under their own licences,
including a JDBC driver licensed under GPLv2 with the Universal FOSS
Exception. See [NOTICE](NOTICE) for the full attribution and the basis on
which the combination is distributed.
