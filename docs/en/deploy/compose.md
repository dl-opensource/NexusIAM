# Docker Compose deployment

The repository ships three compose files, combined according to the scenario.

| File | Purpose |
| --- | --- |
| `deploy/docker-compose.yml` | The full stack: MySQL, Redis, server, console, gateway, plus an optional docs |
| `deploy/docker-compose-infra.yml` | MySQL and Redis only, for a local development machine to connect to |
| `deploy/docker-compose-external-db.yml` | Overlay that makes the full stack use an external database |

For a first deployment the [installer script](install-script.md) is recommended: it does the master key generation, password generation and address alignment for you. This page documents the underlying files and values.

## Where the images come from

The three application images are published on Docker Hub as public repositories, so they can be pulled anonymously without building anything locally. The default tag in `.env` is `latest`, following the most recent release, so an upgrade does not require editing this file:

```text
devloom0/nexusiam-server:latest
devloom0/nexusiam-console:latest
devloom0/nexusiam-docs:latest      # only when the docs profile is enabled
```

Every release also carries a numeric tag with the same name as the git tag, so to pin a version replace the tag directly:

```properties
SERVER_IMAGE=devloom0/nexusiam-server:1.0.6
CONSOLE_IMAGE=devloom0/nexusiam-console:1.0.6
DOCS_IMAGE=devloom0/nexusiam-docs:1.0.6
```

The value of `latest` is only re-resolved when `docker compose pull` runs. If that tag already exists locally, running `up -d` alone does not compare with the remote — which is exactly why an upgrade can look like it "did nothing". For a long-running instance a pinned numeric tag is advisable; the reasoning is in the upgrade section of [Installer script deployment](install-script.md).

To move to another organisation namespace (for example `nexusiam`) or to a self-hosted registry, change the
`SERVER_IMAGE` / `CONSOLE_IMAGE` / `DOCS_IMAGE` prefixes in `.env`; the component name `nexusiam-<component>` stays as it is.
The gateway uses stock `nginx:1.27-alpine` plus a mounted configuration, so no image is published for it.

```bash
docker compose pull            # pull the published images (this is also the only step that updates latest)
docker compose up -d           # images already exist, so no build is triggered
```

To switch to building locally, use `up -d --build`. The compose build context then points at `server/`, `console/` and the repository root, so the command has to be run inside the source tree.

> [!WARNING]
> `server`, `console` and `docs` each carry both an `image:` and a `build:` section, so what `up -d` actually does depends on what is available locally and in the registry:
>
> | Condition | Behaviour |
> | --- | --- |
> | Image present locally | Used as is — neither pulled nor built |
> | Image absent locally, resolvable in the registry | Pulled |
> | Image absent locally and not resolvable (namespace never published, no network, login required) | **Silently falls back to building from source** |
> | Explicit `--build` | Always builds |
>
> The third row is the one to watch: the build does not fail loudly. It runs for fifteen minutes and produces an image carrying the official tag with locally compiled contents, which every later `up -d` without a `pull` keeps reusing. This has happened here before: the v1.0.0 default namespace `nexusiam/` was never published, so the pull always failed and everybody built locally; after the switch to `devloom0/` the same command pulls instead.
>
> Always deploy in the order `pull` → `up -d`. To confirm where an image came from, run `docker inspect --format='{{.RepoDigests}}' nexusiam-server`: an `@sha256:` entry means it was pulled from the registry, an empty value means it was built locally.

## The full stack

```bash
cd deploy
cp .env.example .env
docker compose -f docker-compose.yml pull
docker compose -f docker-compose.yml up -d
```

### Multiple instances on one machine

`NEXUSIAM_INSTANCE` decides the compose project name and the container name prefix (`nexusiam` by default). When a second installation shares the same host, change it and change `HTTP_PORT` / `DOCS_PORT` along with it; the data volumes and networks are isolated automatically by compose through the project name.
The equivalent installer script parameter is `--instance`; the details are in the "second instance on the same machine" section of [Installer script deployment](install-script.md).

### Ports and exposure

| Service | Host port | Binding | Configurable |
| --- | --- | --- | --- |
| gateway | `HTTP_PORT` (9080) | `0.0.0.0` by default (all interfaces) | `HTTP_BIND` |
| server | `SERVER_PORT` (9081) | fixed to `127.0.0.1` | nothing (deliberately not offered) |
| docs | `DOCS_PORT` (9082) | all interfaces by default | `DOCS_BIND` |
| mysql / redis | not published | reachable inside the container network only | none |

The gateway binds to `0.0.0.0` by default, which means the instance is reachable from outside the moment `docker compose up -d` finishes. This default was loosened on purpose: the goal is a lower barrier on the first deployment, so the stack is usable as installed without putting an nginx in front of it first. The price is that responsibility for TLS is handed explicitly to whoever deploys the instance. nginx inside the container only does `listen 80`, and Compose does not publish 443 — nothing listens on 443 inside the container, so publishing it would only produce a dead mapping that refuses connections. The default shape is therefore plain HTTP exposed directly, not an encrypted entry point.

A fresh install is reachable straight away, but TLS then has to be added, one of two ways: let a cloud load balancer terminate HTTPS and forward to `${HTTP_PORT}`, or enable the commented 443 server block in `nginx/nexusiam.conf`, put the certificates in `deploy/nginx/certs/` and add the 443 mapping yourself. `SESSION_COOKIE_SECURE` (default `false`) follows wherever TLS terminates: set it to `true` only when the browser really is on https, and leave it `false` on an http origin, otherwise the `Secure` flag conflicts with http and the browser drops the session cookie — the symptom and how to locate it are in the "front proxy and external address" section of [Troubleshooting](./troubleshooting.md)).

When the host already has a front nginx or load balancer, pull `HTTP_BIND` back to `127.0.0.1` and let that layer terminate 443 and hold the certificates, reverse-proxying to `${HTTP_PORT}`. The installer parameter for it is `--bind-loopback`, and the shapes are laid out in [Reverse proxy and TLS](./reverse-proxy.md)).

The server port offers no binding switch: publishing the backend directly makes the gateway's source-address allow list for `/actuator/` meaningless.

Why the server's direct port is bound to loopback: the gateway restricts `/actuator/` to internal source IPs, and if the backend were published on every interface, a caller could simply bypass that restriction.

### Volumes

| Volume | Mount point | Contents |
| --- | --- | --- |
| `nexusiam-mysql-data` | `/var/lib/mysql` | Database |
| `nexusiam-redis-data` | `/data` | Redis persistence (AOF off by default) |
| `nexusiam-data` | `/var/lib/nexusiam` | **The KEK file**, local object storage, application logs |
| `nexusiam-gateway-logs` | `/var/log/nginx` | Gateway logs |

`nexusiam-data` is what makes backup and migration work — see [Backup, upgrade and rollback](./backup-upgrade.md)).

### Dependencies and health checks

`server` hard-depends on MySQL and Redis reaching a healthy state; the gateway depends only on `server` and `console` (its upstream list contains no docs, and adding it as a dependency would only stretch out startup).

The documentation site carries `profiles: ["docs"]` and therefore does not take part in `up` by default. Enable it explicitly when you need offline documentation locally:

```bash
docker compose --profile docs pull
docker compose --profile docs up -d
```

The server health check uses `bash` rather than `sh` (dash in the image does not support `/dev/tcp`), and it inspects the HTTP status line instead of searching for `"UP"` — when the stack as a whole is unhealthy, each component still reports UP on its own.

### Resources

There is exactly one resource limit in the whole stack: `mem_limit` (1536m by default), applied to server, which is also the basis the JVM uses for its percentage-based heap. On the MySQL side a buffer pool and a maximum connection count are set; on the Redis side a maximum memory and an eviction policy are set.

## Using an external database

```bash
docker compose -f docker-compose.yml -f docker-compose-external-db.yml up -d
```

Requires Compose v2.24.4 or later (the overlay uses `!reset` to remove the dependency).

Once `SPRING_DATASOURCE_URL` is filled in it takes over the connection string completely: the database name is no longer appended and the database is not created automatically, so the database and the account must exist first.

The equivalent switch on the Kubernetes side is the chart's `datastore.bundled=false` together with `external.*` — see [Kubernetes deployment](./kubernetes.md)).

## Local development

```bash
# Terminal 1: data layer only
docker compose -f docker-compose-infra.yml up -d

# Terminal 2: run the backend locally. The database account must be given explicitly:
# MYSQL_USER / MYSQL_PASSWORD in application.yml have no default, so a missing value fails with
# Could not resolve placeholder 'MYSQL_PASSWORD'. The infra stack only creates the root account
# (password taken from MYSQL_ROOT_PASSWORD, nexusiam by default) and never a separate application account.
cd server && MYSQL_USER=root MYSQL_PASSWORD=nexusiam mvn spring-boot:run

# Terminal 3: run the front end locally, proxied to the backend
cd console && corepack pnpm install && NEXUSIAM_BACKEND=http://127.0.0.1:8080 corepack pnpm dev
```

The development data layer publishes its ports on the loopback address (MySQL 3306, Redis 6379). Redis has no password by default, so it **must** keep the loopback binding.

## Common problems

| Symptom | Cause |
| --- | --- |
| The gateway will not start and the log says an upstream hostname cannot be resolved | `server` or `console` is not ready |
| The backend restarts repeatedly and the log shows a seeding failure | The database account lacks privileges or the connection string is wrong; fix it and restart to continue from the failure point |
| The front-end build fails with `ERR_PNPM_UNSUPPORTED_ENGINE` | The local pnpm version does not match `packageManager`; use `corepack pnpm` |
| `up --build` fails on a memory-limited host | During the build the backend container still occupies the whole memory limit; run `stop server gateway` first, then build |

## Related documents

| Topic | Document |
| --- | --- |
| What every configuration item means | [Configuration reference](./configuration.md)) |
| Serving traffic externally | [Reverse proxy and TLS](./reverse-proxy.md)) |
| Kubernetes | [Kubernetes deployment](./kubernetes.md)) |
