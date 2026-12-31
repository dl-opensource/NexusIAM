# Quick start

This page gets you a NexusIAM instance that can be signed into and can issue tokens, in the shortest possible time.

Pick one of two paths:

| Path | Requires | Notes |
| --- | --- | --- |
| Installer script | Docker only | One command; keys and passwords are generated for you |
| Compose from source | Docker, plus Maven and npm network access at build time | Full control over the build artifacts |

## Requirements

| Component | Version | Notes |
| --- | --- | --- |
| JDK | 21 | Only needed when building from source |
| Docker and Docker Compose | Compose v2.24.4 or later | The external-database overlay needs `!reset` tag support |
| MySQL | 8.4 | Started by compose, or point at an instance you already run |
| Redis | 7.4 | Sessions, rate-limit counters and distributed locks depend on it; not optional |
| Node.js | 22.18 or later | Only needed when building the front end from source |

## Live demo

[demo.nxi.devloom.cn](https://demo.nxi.devloom.cn) is a pre-seeded instance: the organisation tree, users, groups and applications are already in place, so sign-in, token issuance, audit-chain verification, policy tiering and separation of duties can be exercised immediately.

Demo credentials are a **published convention** and are identical across demo instances:

| Role | Username | Password |
| --- | --- | --- |
| Platform administrator | `admin` | `Demo@2026` |
| End users | `demo.alice`, `demo.bob`, `demo.carol`, `demo.dave` | `Demo@2026` |
| Identity administrator | `demo.erin` | `Demo@2026` |
| Security auditor | `demo.auditor` | `Demo@2026` |

`demo.erin` and `demo.auditor` are deliberately separate accounts: holding `USER_ADMIN` and `AUDITOR` on one subject is rejected by the separation-of-duties matrix, and that is behaviour you can observe directly.

> [!WARNING]
> These credentials are published in this repository, so anyone who learns the address can sign in. A demo instance must therefore carry no real identity-provider secrets (DingTalk / WeCom / Feishu corpId and secret), no production SMTP, self-registration disabled, and no real tenant data. Pointing these credentials at real data is equivalent to exposing the system to the internet.

> [!NOTE]
> Demo data is **not purged automatically**. `nxi_audit_log` is a hash chain and the platform deliberately offers no retention window or delete path — removing rows from the application breaks `verifyChain` from the gap onwards. Reset by destroying the data volumes and reseeding:
>
> ```bash
> cd /opt/nexusiam-demo && docker compose down -v
> bash install.sh --base-url https://demo.nxi.devloom.cn --dir /opt/nexusiam-demo >   --instance demo --http-port 10080 --server-port 10081 --local --with-demo
> ```
>
> If you need periodic restoration, schedule that with cron rather than adding a delete API.

## Path one: the installer script

```bash
curl -fsSL -o install.sh \
  https://raw.githubusercontent.com/dl-opensource/NexusIAM/main/deploy/install.sh
bash install.sh --base-url http://localhost:9080
```

The script generates a random master key and administrator password, pulls the published images, starts the containers and waits for the gateway to become ready, then prints the access address and where the password was written. **You never have to enter a version number**: the images follow `latest`, and the compose files and `.env` template are downloaded from the most recent published tag, so both come from the same release. The parameters, how the environment file is generated, and the configuration of an external database, custom domains and a reverse proxy are covered in [Installer script deployment](../deploy/install-script.md).

`--base-url` is the address users actually see in their browser. `http://localhost:9080` is fine for local verification; to serve anything beyond your own machine it has to become a real domain.

When you are evaluating features, add `--with-demo`: it additionally seeds a fictional organisation tree, users, groups and applications, so the audit chain verification, policy tiering and separation of duties can be tried on the spot. For a public demo instance the passwords are a published convention (`Demo@2026`, see [Live demo](#live-demo)) and must be set explicitly; `install.sh` itself generates random ones and writes them to `.demo-password`. Do not enable the flag for a production install; details are in the demo data section of [Installer script deployment](../deploy/install-script.md).

## Path two: Compose from source

```bash
git clone https://github.com/dl-opensource/NexusIAM.git
cd NexusIAM/deploy
cp .env.example .env
docker compose -f docker-compose.yml pull
docker compose -f docker-compose.yml up -d
```

The official images live on Docker Hub under `devloom0/nexusiam-{server,console,docs}` and are public, so this path **does not build anything** — `pull` needs no login. Reach for `up -d --build` only when the registry is unreachable: that downloads Maven and npm dependencies, takes as long as your network allows, and produces a locally compiled image rather than the published one.

The start order is constrained by health checks: `server` waits for MySQL and Redis to be healthy before starting, and the gateway waits for `server` and `console`. The documentation site does not start by default; add `--profile docs` when you need offline documentation locally.

## Access

| Surface | Address | Notes |
| --- | --- | --- |
| Console and login pages | <http://localhost:9080> | Gateway port `HTTP_PORT`; bound to `0.0.0.0` by default, so it is reachable from outside |
| Documentation site | <http://localhost:9082> | Separate static container, not started by default |
| Server directly | <http://localhost:9081> | Port `SERVER_PORT`, bound to `127.0.0.1` only, for health checks and debugging inside the network |

The gateway binds to `0.0.0.0` by default, so it is reachable from outside as soon as the install finishes. nginx inside the container only does `listen 80`, though, so that leg is plain HTTP, and serving traffic externally requires TLS one of two ways: a cloud load balancer terminates HTTPS and forwards to `HTTP_PORT`, or the commented 443 server block in `nginx/nexusiam.conf` is enabled. With a reverse proxy already on the host, pull `HTTP_BIND` back to `127.0.0.1` (add `--bind-loopback` to the installer) — see [Reverse proxy and TLS](../deploy/reverse-proxy.md)). Note that `--base-url http://localhost:9080` only sets the issuer and the callback addresses; it does not narrow the port binding.

## First sign-in

Credentials of the seeded administrator account:

| Field | Value |
| --- | --- |
| Username | `admin` (`BOOTSTRAP_ADMIN_USERNAME`) |
| Password | Installer script: written to `.bootstrap-admin-password`; source deployment: `Nexusiam@2026` |

> [!CAUTION]
> `Nexusiam@2026` is a default password published in the repository, and the gateway binds to `0.0.0.0` by default: from the moment the install finishes, that password is attemptable from the public network, and whoever gets there first takes over the `admin` account and sets it to their own password. The account carries a forced password change flag, so the first sign-in must complete the change immediately — this step is not optional hardening, it is the first thing to do. The random password written by the installer (see `.bootstrap-admin-password`) is not affected; `BOOTSTRAP_ADMIN_PASSWORD` only applies when the account is created, and a deployment that has already changed its password is not asked to change it again.

The interface after signing in:

![Console dashboard](../../img/console-dashboard.png))

## Schema and reference data

Both complete automatically when the service starts; no SQL has to be run by hand:

- **Empty database**: 89 tables are created (86 `nxi_*` business tables and the 3 Spring Authorization Server tables), and the factory permission codes, built-in roles, signing keys, the console OIDC client, default branding and notification templates are seeded.
- **Existing database**: missing columns are added incrementally. The bootstrap only runs `ADD COLUMN`; it does not change types, drop columns, or touch indexes and data. A `NOT NULL` column without a default is never added automatically — the error is recorded instead, together with the statement you have to run by hand.

Seeding is idempotent step by step. If any step fails the process exits with a non-zero status rather than continuing on an incomplete initialisation; fix the configuration and restart to continue from the failure point.

## Values that must change in production

These are the items marked 【必须修改】 in `.env.example`. Keeping the default value makes data undecryptable, leaves accounts publicly reachable, or breaks callback validation. When you use the installer script these are generated or derived automatically, so there is nothing to do by hand.

| Configuration key | Consequence |
| --- | --- |
| `NEXUSIAM_MASTER_KEY` | Derives the field encryption master key. Left empty, it is generated on first start and written to the data volume; if that volume is lost, the ciphertext already in the database can never be decrypted again |
| `MYSQL_ROOT_PASSWORD` | The default value is public information |
| `NEXUSIAM_BASE_URL` | Determines the issuer, the SAML entity identifier and the callback addresses |
| `FRONTEND_LOGIN_URL` | The path must end in `/login`, otherwise you get a double redirect wrapper |
| `FRONTEND_CONSOLE_URL` | The console links in email and in-app messages are built from it |
| `CORS_ALLOWED_ORIGINS` | `*` is not allowed; the first entry is written into the callback address of the console OIDC client |
| `WEBAUTHN_RP_ID` | Must equal the domain users actually visit; changing it later invalidates every registered passkey |
| `BOOTSTRAP_ADMIN_PASSWORD` | See above |

The full semantics of every value are in the [configuration reference](../deploy/configuration.md)).

## Using an existing MySQL and Redis

```bash
cd deploy
# set SPRING_DATASOURCE_* and SPRING_DATA_REDIS_* in .env first
docker compose -f docker-compose.yml -f docker-compose-external-db.yml up -d
```

Once `SPRING_DATASOURCE_URL` is set it takes over the connection string completely: `MYSQL_DATABASE` is no longer appended and the database is not created for you, so the database and the account have to exist first. A remote Redis must be given a password explicitly.

The equivalent for the installer script is `--external-db --no-start`: fill in the connection details first, then drop those two parameters and start again — see [Installer script deployment](../deploy/install-script.md).

## Stopping

```bash
docker compose down          # stop, keep the data volumes
docker compose down -v       # stop and delete the data volumes, unrecoverable
```

The `nexusiam-data` volume removed by `down -v` holds the master key, the uploaded files and the file logs at the same time. How to judge and recover from an accidental deletion is in the "Startup and deployment" section of [Troubleshooting](../deploy/troubleshooting.md)).

## Next steps

| Goal | Document |
| --- | --- |
| Script parameters and the environment file | [Installer script deployment](../deploy/install-script.md) |
| Understand how tenants, applications, subjects and policies relate | [Core concepts](../start/concepts.md) |
| Connect your first OIDC application | [OIDC and OAuth 2.0](../protocols/oidc.md) |
| Configure the domain and reverse proxy | [Reverse proxy and TLS](../deploy/reverse-proxy.md)) |
| Back up data and keys | [Backup, upgrade and rollback](../deploy/backup-upgrade.md)) |
