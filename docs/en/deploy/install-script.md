# Installer script deployment

`deploy/install.sh` locks in the steps of a first deployment that are easy to get wrong: generating the master key, generating an administrator password that satisfies the password policy, aligning the issuer with the callback addresses, pulling the images and waiting for the gateway to become ready. It does not change the runtime topology — underneath it is exactly the same set of containers as a manual Compose deployment, so the upgrade, backup and scaling paths are identical.

## Getting and running it

The script is only a file download; it performs no privileged operation beyond executing the downloaded code, and **you do not need to know the version number in advance**.

**Review it before running it** (recommended):

```bash
curl -fsSL -o install.sh \
  https://raw.githubusercontent.com/dl-opensource/NexusIAM/main/deploy/install.sh
less install.sh
bash install.sh --base-url https://iam.example.com
```

**Piping straight into bash**:

```bash
curl -fsSL https://raw.githubusercontent.com/dl-opensource/NexusIAM/main/deploy/install.sh \
  | bash -s -- --base-url https://iam.example.com
```

The piped form skips the review step, and if the download address is substituted by a network device in the middle you get no indication of it. For production, prefer the write-to-disk form above.

> [!NOTE]
> The address above is pinned to `main`, so what you fetch that way is only the orchestration logic itself. The images and the configuration files come from elsewhere: the script first resolves the most recent release (querying GitHub Releases for `latest`, falling back to the first entry of the repository tag list), then downloads `docker-compose.yml` and `.env.example` from **that tag**, and uses the `latest` image tag. One installation therefore always yields three artifacts from the same release, with no version to fill in anywhere.
>
> When resolution fails, the deployment files fall back to `main` and a warning is printed; at that point the images and the files are no longer guaranteed to be from the same release — this is the only error branch where the script changes its behaviour. Three causes can make resolution fail: `api.github.com` being unreachable, the repository having published no release yet, and a shared egress IP hitting the anonymous rate limit (GitHub allows 60 requests per hour per source IP for unauthenticated calls, which office networks and proxy exits run into easily). When you see that warning, add `--version <ver>` and run again to pin one release exactly.

## Parameters

| Parameter | Default | Description |
| --- | --- | --- |
| `--version <ver>` | Not set; follows the newest release | Pins both the image tag and the tag the deployment files come from |
| `--dir <path>` | `/opt/nexusiam` | Installation directory |
| `--instance <name>` | `nexusiam` | Instance prefix, used when a second installation shares the same host — see the section below |
| `--http-port <port>` | 9080 in the template | The gateway's external port; a second instance on the same host must change it |
| `--server-port <port>` | 9081 in the template | The backend's direct port; a second instance on the same host must change it |
| `--docs-port <port>` | 9082 in the template | The documentation site port; a second instance on the same host must change it |
| `--local` | Off | Use the deployment files next to the script itself, with no download at all |
| `--base-url <url>` | Asked interactively | The public access address; determines the issuer, the callbacks and the email links |
| `--registry <repo>` | `devloom0` | Image repository prefix; include the hostname for a self-hosted or cloud registry |
| `--with-docs` | Off | Additionally starts the local documentation site container |
| `--with-demo` | Off | Seeds a demo organisation, users, groups and applications — see the next section |
| `--bind-loopback` | Off | Binds the gateway to `127.0.0.1` only; a reverse proxy or load balancer on the host serves it externally and provides TLS |
| `--bind-public` | Off | A no-op kept for compatibility with published commands: the default is already `0.0.0.0` |
| `--external-db` | Off | Does not start MySQL and Redis; uses external instances instead |
| `--build` | Off | Checks out the source and builds locally, for when the images are not published yet or cannot be pulled |
| `--force-env` | Off | Overwrites an existing `.env` |
| `--no-start` | Off | Prepares files and configuration only; no pull, no start |
| `--check` | Off | Performs no installation action at all; runs a self-check against the deployed instance and exits. It verifies that the gateway is reachable, that the discovery document's issuer matches, that JWKS has a usable public key, that the management endpoints are not anonymously readable from outside, and that the backend container is running; any failed item exits with status 1. The address comes from `NEXUSIAM_BASE_URL` in the installation directory's `.env`, or can be given with `--base-url` |

## Demo data

A production deployment does not need it. `--with-demo` seeds a fictional set of organisations, users, groups and applications so that an evaluation can see, on the spot, the capabilities that screenshots cannot convey: the hash-chained audit, policy tiering, separation of duties, and selecting people by rule.

```bash
bash install.sh --base-url https://iam.example.com --with-demo
```

| Category | Count | Contents |
| --- | --- | --- |
| Organisations | 6 | A R&D centre (with a backend group and a frontend group), a QA group, a product department, a general administration department |
| Users | 6 | `demo.alice` and so on, all with `@example.com` addresses; bound to `USER_ADMIN` and `AUDITOR` respectively |
| Groups | 2 | A static "core members" group, and a dynamic "engineering and quality" group (members selected by primary organisation code) |
| Applications | 2 | An OIDC public client (PKCE, ready to integrate against) and one `API` protocol application |

Four boundaries:

1. **Passwords are randomly generated; there is no factory default.** The demo passwords are written to `.demo-password` (permissions `600`).
   Publishing a fixed demo password in the repository would leave a master key behind on every instance whose operator forgot to switch the flag off, so when
   `BOOTSTRAP_DEMO_PASSWORD` is left empty the whole seeding step is skipped; it never falls back to a built-in value.
2. **Public demo instances are the exception and use a convention.** A demo opened to readers has to be sign-in-able from the address alone, so that instance
   sets `BOOTSTRAP_ADMIN_PASSWORD` and `BOOTSTRAP_DEMO_PASSWORD` to the `Demo@2026` value published on the documentation site. Those literals belong to that one
   machine and change no installer default; the moment real data enters the instance, a published password is an open door.
3. **No one-time credentials are seeded.** The plaintext of an application secret, a service account key or an API key appears exactly once, in the creation response;
   putting it into a log is the same as putting it into the data volume, where a log collector may carry it away. When the demo API application needs a credential, rotate and view it in the console.
4. **Seeding is idempotent, removal is manual.** Every start runs it, but any object that already exists is skipped, so repeated starts create no duplicates and data an administrator has since changed is not overwritten. To clean up, work through the console using the `DEMO_` code prefix and the "demo data, safe to delete" note.

The corresponding configuration keys are `BOOTSTRAP_DEMO_DATA` and `BOOTSTRAP_DEMO_PASSWORD`. `--with-demo` writes those two keys only when it
generates `.env`: if `.env` already exists the script keeps the original file and prints a warning, and you have to add the keys yourself and restart the backend.

Keep it off in production: the extra accounts and groups enter tenant quota accounting, directory sync comparison and audit search.

> [!IMPORTANT]
> By default the script downloads the compose files and the template from `raw.githubusercontent.com`, a domain that is frequently unreachable from mainland Chinese servers
> (it shows up as a 60 second zero-byte timeout). **When you run from a source clone, add `--local`** to use the files in the `deploy/` directory instead; the whole run then needs no internet access:
>
> ```bash
> cd /path/to/nexus-iam/deploy
> bash install.sh --base-url https://demo.example.com --dir /opt/nexusiam-demo >   --instance demo --http-port 10080 --server-port 10081 --local --with-demo
> ```
>
> Pass the ports as explicit parameters rather than environment variables: an `HTTP_PORT=10080` written on its own line is not `export`ed,
> so it never reaches the `bash install.sh` child process, and the script silently checks and writes the default value.

## Prerequisites

| Item | Requirement |
| --- | --- |
| Docker Engine | Installed, and the current user can reach the daemon |
| Docker Compose | v2; with `--external-db` you need v2.24.4 or later (the overlay relies on `!reset`) |
| curl or wget | To download the deployment files |
| git | Only needed by `--build` |
| Ports | `9080` (gateway) by default, plus optionally `9082` (documentation site) |

## A second instance on the same machine

With the default configuration **two installations cannot run on one host**: the compose project name and the six `container_name` values are all hard-coded as
`nexusiam-*`, and container names are globally unique on a host. Add `--instance` to change the prefix, and the ports must change with it:

```bash
HTTP_PORT=10080 DOCS_PORT=10082   bash install.sh --base-url https://demo.example.com                   --dir /opt/nexusiam-demo --instance demo --with-demo
```

How the isolation holds:

| Resource | How it is isolated |
| --- | --- |
| Container names | `${NEXUSIAM_INSTANCE}-<service>`, decided by `--instance` |
| Data volumes, networks | Declared without an explicit `name:`, so compose prefixes them with the project name |
| Ports | `--http-port` / `--server-port` / `--docs-port` take another set; the script checks for a conflict before writing `.env`, and the two values stay the same |
| Master key | Generated randomly for each installation, **never reused from a production value** |
| Database | Each has its own container and volume; when pointing at an external database, `SPRING_DATASOURCE_URL` must name separate databases |

Two traps:

1. **Do not change `BOOTSTRAP_CONSOLE_CLIENT_ID`**. It looks like a container name, but it is really the console's own
   OIDC client ID string; changing it breaks the login callback.
2. The nginx upstreams use **service names** (`server:8080`, `console:8080`), resolved inside each project's own
   network, so adding an instance prefix needs no gateway change.

The ports can also travel through environment variables, but they must be on the same line as the command or `export`ed first: an `HTTP_PORT=10080`
written on its own line is only a shell variable, it is not passed to the `bash install.sh` child process, and the script silently checks and writes the default value,
which shows up as "I did specify a port and it still reports a conflict". Explicit parameters have no such ambiguity.

A demo instance carries one more security boundary: no real identity source credentials, no production SMTP, self-registration switched off,
and a statement on the login page that the data may be wiped at any time. Publishing an IAM without those measures is the same as opening a credential harvesting endpoint.

## The environment file

### Where it comes from

`.env` is derived from `.env.example`. Three ways to get it:

| Method | Command | Use when |
| --- | --- | --- |
| Generated by the script | Default behaviour | First deployment |
| Download the template by hand | `curl -fsSL -o .env https://raw.githubusercontent.com/dl-opensource/NexusIAM/main/deploy/.env.example` | You want full control over every value |
| Copy from the source tree | `cp deploy/.env.example deploy/.env` | Deploying from source |

The template itself is readable in the repository; every item has a comment explaining its range of values and what breaks if you leave it alone.

### What the script writes for you

| Key | How it is generated |
| --- | --- |
| `NEXUSIAM_MASTER_KEY` | Hex string of 32 random bytes |
| `MYSQL_ROOT_PASSWORD` | Random value |
| `BOOTSTRAP_ADMIN_PASSWORD` | Random value, guaranteed to satisfy the factory password policy (length, four character classes) |
| `NEXUSIAM_BASE_URL` | Derived from `--base-url` |
| `FRONTEND_LOGIN_URL` | `<base-url>/login` |
| `FRONTEND_CONSOLE_URL` | `<base-url>/dashboard` |
| `CORS_ALLOWED_ORIGINS` | `<base-url>` (the first entry is written into the console client's callback, so put only this one) |
| `WEBAUTHN_RP_ID` | The hostname of `<base-url>` |
| `SPRING_PROFILES_ACTIVE` | `prod` |
| `SESSION_COOKIE_SECURE` | Set to `true` when `--base-url` is https |
| `SERVER_IMAGE` and the other two | `<registry>/nexusiam-<component>:<tag>`; `latest` when `--version` is not given |

The generated `.env` has permissions `600`. The administrator password is also written to `.bootstrap-admin-password` in the same directory, also `600`. The installation directory keeps `install.sh` (`700`) plus the downloaded `docker-compose.yml` and `nginx/`, so an upgrade can simply re-run them.

### Location and when it takes effect

`.env` must sit in the same directory as `docker-compose.yml` (for a pulled deployment, the `--dir` directory; for a source build, `<dir>/src/deploy`). Compose reads it for variable interpolation at startup, **and a change only takes effect after the containers are recreated**:

```bash
docker compose up -d --force-recreate server
```

The platform has no general configuration hot-reload, with two exceptions only: object storage and the per-application sync switch.

### Do not commit it

`.env` contains real passwords and the master key. The repository's `.gitignore` already excludes `deploy/.env`; when working from source, do not route around it.

## The minimum configuration

If you only use script parameters and never touch `.env`, four things need a decision:

| Item | How to decide |
| --- | --- |
| `--base-url` | The address users actually see in their browser, not the address inside the container |
| `NEXUSIAM_MASTER_KEY` | Already generated randomly by the script. **Back it up** — see [Backup, upgrade and rollback](../../deploy/backup-upgrade.md) |
| How the gateway is exposed | Bound to `0.0.0.0` by default, reachable from outside as soon as it is installed, but plain HTTP only — TLS has to be added; with a front reverse proxy on the host, add `--bind-loopback` |
| Where the database comes from | The built-in container or an external instance (`--external-db`) |

Every other value (ports, memory limit, algorithm choices, seeding switches) works at its default.

## Configuring an external database and Redis

```bash
bash install.sh --base-url https://iam.example.com --external-db --no-start
```

`--no-start` lets you fill in the connection details first. Edit the generated `.env`:

```properties
SPRING_DATASOURCE_URL=jdbc:mysql://db.internal:3306/nexusiam?useUnicode=true&characterEncoding=utf8&serverTimezone=Asia/Shanghai
SPRING_DATASOURCE_USERNAME=nexusiam
SPRING_DATASOURCE_PASSWORD=...
SPRING_DATA_REDIS_HOST=redis.internal
SPRING_DATA_REDIS_PORT=6379
SPRING_DATA_REDIS_PASSWORD=...
SPRING_DATA_REDIS_DATABASE=0
```

Four constraints you have to know:

1. **The database must already exist.** Once `SPRING_DATASOURCE_URL` is set it takes over the connection string completely; the database name is no longer appended and no database is created for you.
2. **Character set and collation.** Create the database with `utf8mb4`, otherwise Chinese names and slogans fail to be written or turn into question marks.
3. **A remote Redis must have a password.** Sessions, rate-limit counters and distributed locks all live in Redis; a reachable Redis without a password hands "who is signed in" to anyone on the network.
4. **The account needs DDL privileges.** The first start creates 89 tables; an existing database additionally needs `ALTER` to add columns. With the privilege missing the bootstrap prints the statements you have to run by hand and continues starting, but "column does not exist" errors may appear later at runtime.

Drop `--no-start` and run it again to start:

```bash
bash install.sh --base-url https://iam.example.com --external-db
```

## Configuring the domain

The domain has to be consistent in three places; a mismatch in any one of them shows up as "the page opens but sign-in fails":

| Place | Value |
| --- | --- |
| DNS | The domain resolves to the deployment host |
| Certificate | Covers that domain (single-domain or multi-domain certificate) |
| `.env` | `NEXUSIAM_BASE_URL`, `FRONTEND_LOGIN_URL`, `FRONTEND_CONSOLE_URL`, `CORS_ALLOWED_ORIGINS`, `WEBAUTHN_RP_ID` |

The path of `FRONTEND_LOGIN_URL` **must end in `/login`**. Filling in the site root produces a double redirect wrapper, and the startup log prints a warning.

`WEBAUTHN_RP_ID` must equal the hostname users actually visit. Changing it after go-live invalidates every registered passkey, and users have to enrol again.

### A tenant's own domain

To have one tenant reach the login page through its own domain:

1. Point DNS at the same entry and cover the domain with a certificate.
2. Register and verify it in the console under 「品牌与登录体验 → 自定义域名」, with the purpose set to login, API or console.
3. Create a separate server block for that domain in the front layer, pointing at the gateway.

## Configuring the reverse proxy

### Case one: there is a front nginx or load balancer

TLS is terminated in the front layer and the gateway is pulled back to the host's loopback address. This is not the default shape, so `--bind-loopback` has to be given explicitly:

```bash
bash install.sh --base-url https://iam.example.com --bind-loopback
```

The parameter writes `HTTP_BIND=127.0.0.1` into `.env`, and the front layer on the host then reverse-proxies to `127.0.0.1:9080`:

```nginx
server {
    listen 443 ssl http2;
    server_name iam.example.com;

    ssl_certificate     /etc/nginx/certs/iam.example.com.pem;
    ssl_certificate_key /etc/nginx/certs/iam.example.com.key;

    location / {
        proxy_pass http://127.0.0.1:9080;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host  $host;
    }
}
```

All four headers must be passed: `Host` is what resolves the tenant by domain; `X-Forwarded-Proto` determines the redirect protocol and the `Secure` cookie; `X-Forwarded-For` / `X-Real-IP` feed the audit and the risk signals; `X-Forwarded-Host` preserves the original host when several domains share one upstream.

Also set `SESSION_COOKIE_SECURE` to `true` in `.env`.

Details in [Reverse proxy and TLS](../../deploy/reverse-proxy.md).

### Case two: no front layer, the gateway is exposed directly (default)

```bash
bash install.sh --base-url https://iam.example.com
```

Running it without a binding parameter gives this shape: `HTTP_BIND` takes `0.0.0.0`, the gateway binds `0.0.0.0:9080`, and the instance is reachable from outside as soon as the installation ends. `--bind-public` remains as a no-op for compatibility with published commands — with it or without it, the result is the same.

Being reachable is not being encrypted. nginx inside the container only does `listen 80` and Compose does not publish 443, so this leg is plain HTTP and TLS needs somewhere to terminate:

| Option | How |
| --- | --- |
| Cloud load balancer / CDN terminates HTTPS | Forward to `9080`, keep `--base-url` as https, and set `SESSION_COOKIE_SECURE` to `true` |
| The container gateway terminates it itself | Enable the commented 443 server block in `deploy/nginx/nexusiam.conf`, put the certificates in `nginx/certs/`, and additionally map port 443 |

Until one of those two is in place, the session cookie and the sign-in password travel on an unencrypted channel over the public network, and `WEBAUTHN_RP_ID` with passkeys is unavailable on an http origin. The installer prints a "gateway binding" line in its closing summary that states the plain-HTTP exposure outright; once TLS is in place, realign `.env` with the three items listed in [Reverse proxy and TLS](../../deploy/reverse-proxy.md).

### Case three: internal network only

Add `--bind-loopback`, which is the same as writing `HTTP_BIND=127.0.0.1` in `.env`. Nothing outside can then reach it; use an SSH tunnel or an internal jump host. This is also the shape a `--base-url` of `http://localhost:9080` implies.

## Verifying the deployment

| Check | Method | Expected |
| --- | --- | --- |
| Service state | `docker compose ps` | Every container healthy |
| Gateway reachable | `curl -I <base-url>/` | 200 |
| Discovery document | `curl -s <base-url>/.well-known/openid-configuration` | The issuer is exactly the `--base-url` |
| Key set | `curl -s <base-url>/oauth2/jwks` | At least one key, with a `kid` matching the signing keys page |
| First sign-in | Open `<base-url>` in a browser | Sign in with the value in `.bootstrap-admin-password`, and be asked to change the password |
| Management endpoints not exposed | `curl <base-url>/actuator/health` from the public network | 403 or 404, not 200 |

When the issuer in the discovery document differs from the access address, **do not start looking at proxy headers**: the issuer comes from `nexusiam.issuer` and falls back to `nexusiam.base-url` when unset, independently of any request header. First check whether those two entries in `.env` equal the origin in the user's address bar. Proxy headers affect tenant resolution by domain, the redirect protocol and the `Secure` cookie; their symptom is a login redirect landing somewhere wrong, not an issuer mismatch.

## Upgrading

In the default shape, an upgrade is simply running the installation command again, with no version number to fill in:

```bash
cd /opt/nexusiam
cp .env .env.bak
bash install.sh --base-url https://iam.example.com
```

The script re-resolves the most recent release: the deployment files are downloaded under the new tag, `docker compose pull` fetches the new `latest` images, and `up -d` recreates only the containers whose image or configuration changed. An existing `.env` is used as it is, and the master key and passwords are untouched. The database schema is aligned incrementally when the process starts.

Re-running works only while the script is still there: during installation it copies itself into the installation directory (permissions `700`), so an upgrade needs no new download. When you piped the script into bash there is no script file to keep, this step is skipped, and an upgrade has to fetch it again from the address above.

To change only the images and leave the deployment files alone, use the underlying commands:

```bash
docker compose pull && docker compose up -d
```

`latest` only takes effect at the moment of `pull`. If the tag already exists locally, running `up -d` on its own does not re-resolve the remote, which shows up as "I upgraded but the version did not change" — an upgrade must include `pull`.

### Pinning a tag in production

`latest` has no rollback point: when a rolling update goes wrong there is nothing to point back to except a backup. For a long-running instance, pin the three image tags to a concrete version and then state the version explicitly on every upgrade:

```bash
bash install.sh --version 1.0.4 --base-url https://iam.example.com
```

`--version` changes two places at once: the image tags become `:1.0.4`, and the deployment files are downloaded from `v1.0.4` as well, so unreleased changes cannot slip in. Rolling back means setting the three `*_IMAGE` values back to the previous tag and running `up -d`, provided that release's database changes were backward compatible (see [Backup, upgrade and rollback](../../deploy/backup-upgrade.md)).

The pre-upgrade checklist is in [Backup, upgrade and rollback](../../deploy/backup-upgrade.md).

## Stopping and uninstalling

```bash
cd /opt/nexusiam
docker compose down              # stop, keep the data volumes
docker compose down -v           # stop and delete the data volumes, unrecoverable
```

Before deleting the data volumes, make sure the database and the master key are backed up. The `nexusiam-data` volume holds the KEK, the uploaded files and the logs at the same time, so removing it loses all three.

## Common problems

| Symptom | Cause and remedy |
| --- | --- |
| `docker cannot connect to the daemon` | The service is not running, or the current user is not in the `docker` group |
| A message that Compose v2.24 is required | The version requirement of `--external-db`; upgrade Docker Engine |
| Download failed | The origin address is unreachable. Switch to the source path: after `git clone`, run `bash deploy/install.sh --build` |
| Warning that the newest release tag cannot be resolved | `api.github.com` is unreachable, or the repository has published no release. Specify one explicitly with `--version <ver>` |
| The gateway is not ready after 5 minutes | `docker logs nexusiam-server` to see whether seeding failed. Insufficient database privileges or a wrong connection string are the most common causes |
| Sign-in succeeds and then lands back on the login page | The front layer does not pass `X-Forwarded-Proto`, or `SESSION_COOKIE_SECURE` does not match the real protocol |
| Pulling images times out | Point `--registry` at a reachable repository prefix, or build locally with `--build` |

If you changed `.env` and see no effect, first follow the "silent failure" section of [Troubleshooting](../../deploy/troubleshooting.md) to confirm the variables are actually forwarded by compose.

## Related documents

| Topic | Document |
| --- | --- |
| Manual Compose deployment and the file layout | [Docker Compose deployment](compose.md) |
| The semantics of every configuration item | [Configuration reference](../../deploy/configuration.md) |
| What to back up and what to check before upgrading | [Backup, upgrade and rollback](../../deploy/backup-upgrade.md) |
| Production hardening items | [Production hardening checklist](../../security/hardening.md) |
