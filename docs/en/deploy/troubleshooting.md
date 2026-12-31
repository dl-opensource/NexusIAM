# Troubleshooting

Locate a fault from its symptom. Every entry gives the cause, how to confirm it, and the remedy. The items in the first section **produce no error**: the configuration was changed, the endpoint answers, the page looks normal, and yet nothing takes effect. The only way to find them is to compare where a setting comes from against what the system actually does.

## Silent failures

### Variables compose does not forward

`server/src/main/resources/application.yml` references more than 90 environment variables as `${VAR:default}`, but `server.environment` in `deploy/docker-compose.yml` lists only some of them. **A variable that is not on that list, written into `deploy/.env` and restarted, never reaches the JVM, and the behaviour is identical to leaving it unset** — neither the log nor the interface says anything.

The only reliable way to check whether a variable is forwarded:

```bash
cd deploy
docker compose config | sed -n '/^  server:/,/^  console:/p'   # the environment section in the output is the full set the container can read
docker exec nexusiam-server env | grep -i SESSION_TIMEOUT      # empty output = not forwarded
```

The following variables are referenced in `application.yml` but are not forwarded by compose:

| Area | Variables not forwarded |
| --- | --- |
| Captcha | `CAPTCHA_ENABLED`, `CAPTCHA_LIMIT_IP`, `CAPTCHA_LIMIT_TENANT` |
| MFA and sign-in credential lifetimes | `MFA_PENDING_TTL`, `MFA_TRUSTED_DEVICE_BYPASS`, `LOGIN_OTP_TTL`, `REGISTER_CODE_TTL` |
| Sessions | `SESSION_TIMEOUT` |
| LDAP | `LDAP_CONNECT_TIMEOUT_MS`, `LDAP_READ_TIMEOUT_MS`, `LDAP_PAGE_SIZE` |
| Identity sources and geo database | `IDENTITY_SOURCE_ALLOW_PRIVATE_ENDPOINTS`, `IDENTITY_SOURCE_CSV_BASE_DIR`, `GEO_OFFLINE_ENABLED`, `IP2REGION_XDB_PATH` |
| Federation endpoint rate limits | `FEDERATION_ANONYMOUS_AUTHORIZE_LIMIT`, `FEDERATION_ANONYMOUS_ACS_LIMIT`, `FEDERATION_ANONYMOUS_METADATA_LIMIT` |
| Logging and development switches | `LOG_FILE`, `LOG_LEVEL_APP`, `LOG_LEVEL_SECURITY`, `SQL_INIT_MODE`, `THYMELAF_CACHE`, `HOSTNAME` |

| Symptom | Cause | How to confirm | Remedy |
| --- | --- | --- | --- |
| Session-timeout, MFA or LDAP parameters changed in `.env`, nothing differs after a restart | The variable is not on compose's `server.environment` list | `docker exec nexusiam-server env \| grep <variable-name>` returns nothing | Inject the standard Spring property name through `SPRING_APPLICATION_JSON`, see below |
| `MYSQL_HOST`/`MYSQL_USER`/`MYSQL_PASSWORD`/`REDIS_HOST` repointed at an external database, the container still connects to the built-in one | Those variables only feed the default-value concatenation in `application.yml`; compose injects `SPRING_DATASOURCE_URL`, `SPRING_DATA_REDIS_HOST` and the like, and a non-empty value takes the whole entry over | `SPRING_DATASOURCE_URL` has a value in the `docker compose config` output | Change `SPRING_DATASOURCE_*` and `SPRING_DATA_REDIS_*`, or overlay `docker-compose-external-db.yml` |
| `SPRING_APPLICATION_JSON` works but the individual variable looks eaten | It is a native Spring property source, ranked above the individual environment variables compose injects and above `application.yml` — the opposite of operational intuition | Write different values for one property in both places; after a restart the JSON side is what you get | Configure a property in one place only; keep in the JSON only the knobs that have no individual variable |
| Custom JS/HTML saved on the branding page and the page does not react at all | `customJs`, `customHeadHtml`, `customHtmlTop` and `customHtmlBottom` are only stored and delivered with the configuration; the front end deliberately neither injects nor executes them (running an in-database script on a password page opens a credential-phishing channel to anyone holding `login-page:write`) | No matching node in the page source; the console already states this next to the field | Script injection has to happen at the reverse proxy layer; the platform does not support it |
| Custom CSS works in the portal but not in the console | `customCss` is injected only into the sign-in portal and the server-rendered pages (authorisation error page, consent page), never into the console — this is a design constraint | Working in the portal while doing nothing in the console is the expected result | Console appearance goes through theme presets and the light/dark setting, see [Branding configuration](../brand/configuration.md) |
| `plan=ENTERPRISE` set on a tenant, quota unchanged | `plan` only travels between entity, DTO and VO for display purposes; no check reads it. What actually applies is the four values `max_users`, `max_apps`, `max_storage_bytes` and `max_api_rpm` (`0` = unlimited) | Set `max_users=1` and creating a second user is rejected with `QUOTA_EXCEEDED`; changing `plan` is not | Express limits through the four quota fields, treat `plan` as a label |
| `docker compose up -d` to upgrade the images looks like a no-op | The three application images default to the tag `latest`; `up` on its own does not re-resolve the remote tag | `docker inspect --format '{{.Image}}' nexusiam-server` disagrees with the new digest in the repository | `docker compose pull && docker compose up -d` |
| A "column does not exist" error after upgrading, although the service had been running fine | A failed `SchemaBootstrap` column patch only logs ERROR and prints the `ALTER` to run by hand, **it does not block startup**; and it recognises `KEY`/`INDEX`/`PRIMARY KEY`/`CONSTRAINT` lines as constraints rather than columns, so it only runs `ADD COLUMN`, and indexes are produced only by `CREATE TABLE` on an empty database | Search the backend log for 「存量库补列」 (patching columns on an existing database); compare `information_schema.COLUMNS` against `db/schema/*.sql` | Run the SQL from the log with an account that has `ALTER`; create the missing indexes by hand |

## Sign-in and protocols

### Front proxy and the public address

| Symptom | Cause | How to confirm | Remedy |
| --- | --- | --- | --- |
| The `issuer` in the discovery document is not the same origin as the browser address bar | `issuer` comes from configuration, not from the request: `nexusiam.issuer` is copied verbatim, and when unset the `nexusiam.base-url` value with its trailing slash removed, independent of the `Host` header | `curl -s http://127.0.0.1:9080/.well-known/openid-configuration \| grep issuer`, compared with `NEXUSIAM_BASE_URL` in the container | Set `NEXUSIAM_ISSUER` explicitly to the external origin; on the application side, clear the discovery cache and retry |
| The page opens, but a successful sign-in lands back on the sign-in page | One of three things: `issuer`/`FRONTEND_LOGIN_URL` is not the same origin as the address in use; the session Cookie is dropped because `Secure` conflicts with http; the front layer does not forward `X-Forwarded-Proto` | Check in order: the discovery document, the `Set-Cookie`, the Secure bit of the Cookie in DevTools | See [Reverse proxy and TLS](reverse-proxy.md): forward `Host` and `X-Forwarded-Proto`, and set `SESSION_COOKIE_SECURE=true` when https terminates in front |
| A tenant subdomain resolves into the default tenant | Tenants are identified by hostname (`TenantResolveFilter` reads `request.getServerName()`); when the front layer does not rewrite `Host`, the backend only ever sees the upstream hostname | Whether the serverName seen inside the container is something like `nginx`; whether the tenant code returned by the API is always `default` | The front layer must send `proxy_set_header Host $host;` (`deploy/nginx/proxy-common.inc` already does), and extra suffixes go in `NEXUSIAM_TENANT_DOMAIN_SUFFIXES` |
| On an https deployment, short-lived Cookies whose `Secure` flag is derived from the request (link tokens, for example) are dropped by the browser | The inner gateway only listens on 80, and if `$scheme` overwrites `X-Forwarded-Proto`, the https fact terminated in the outer layer is erased, so `request.isSecure()` is always false | Whether `X-Forwarded-Proto` still says `http` when it reaches the backend | Keep an existing value and fall back only when absent (the `$nexusiam_forwarded_proto` form); do not overwrite unconditionally |
| After a domain change, everyone's Passkey stops working | `WEBAUTHN_RP_ID` must equal the host users actually visit (when empty it is derived from the hostname of `NEXUSIAM_BASE_URL`, i.e. the parent domain); registered credentials are bound to that value | The credential is still listed under "my devices", yet the assertion is rejected | Settle on the value before go-live; do not enter a single tenant subdomain, that disconnects every other subdomain |
| An unauthenticated visitor is sent to the SPA home page and redirected a second time on the way back | The path in `FRONTEND_LOGIN_URL` is not `/login`, so the return address is wrapped twice | The startup log carries a WARN reading `nexusiam.frontend.login-url=... 的路径不是登录页 /login` | End the value with `/login`, and do not add a `tenant` parameter yourself |

### Sign-in

| Symptom | Likely cause | Check |
| --- | --- | --- |
| Sign-in reports 「用户名或口令错误」 (wrong username or password) although the account exists | The account is pending activation or already disabled; the login-name resolution order is username, then email, then phone number | The status field on the user detail page; the sign-in failure record in the audit log |
| A message that the account is locked | Failed attempts reached the threshold (by default 5 attempts locks for 30 minutes) | The lock expiry column in the user list; the threshold in the password policy |
| Password change demanded immediately after signing in | The account carries the forced password change flag (from seeding or an administrator reset) | The portal prompt is itself the cause; it disappears after the change |
| Sign-in succeeds and lands back on the sign-in page | The Cookie was not written: domain mismatch, `Secure` conflicting with http, or the front layer dropped `X-Forwarded-Proto` | In the browser's storage, the session Cookie name should be `{prefix}_T{tenantId}` |
| `SESSION_COOKIE_DOMAIN` set, yet every visit requires signing in again | The value is not a suffix of the host actually visited, so the browser does not send it back. The leading-dot form **is normalised at the entry point** (`.example.com` → `example.com`) and is no longer a fault source | Whether the Cookie exists in DevTools and what its `Domain` column says |
| Sessions of different tenants replace one another | A parent-domain Cookie domain was configured | Session Cookies are meant to be split per tenant; widening to a parent domain trades mutual trust between subdomains and must be used together with `SESSION_COOKIE_SECURE=true` |
| Second-factor email never arrives | An empty `MAIL_HOST` switches email off | The send log and the email channel status |

### Protocols

| Symptom | Likely cause | Check |
| --- | --- | --- |
| Authorisation reports a redirect_uri mismatch | Callbacks are compared as an **exact full-string match**, and an entry containing `*.` is stripped out | The callback list in the application configuration |
| A token cannot be verified | The signing key was rotated or revoked, or seeding the keys failed on first start | The status and activation time on the signing keys page; whether JWKS contains that `kid` |
| Every old token is invalid after a restart | Signing keys were never persisted, and an in-memory fallback key has been in use all along | Whether the signing key table has any rows |
| A SAML upstream reports `Invalid audience` after the return hop | The entity identifier in the metadata is not the value the actual login path uses | Compare the issuer directly against the same URL you used to fetch the metadata |
| SAML metadata returns 503 | No signing key is activated | Generate and activate one RS256 key for the signing purpose |
| CAS validation returns no attributes | The 2.0 endpoint was used (it has no attribute block), or that service has no attribute release configured | Switch to `/cas/p3/serviceValidate`; review the service configuration |
| The open API returns a block of HTML | The gateway lacks an explicit forward for `/open/`, so the request fell into the SPA | The gateway configuration inside the container |

### Protocol assumptions when migrating from another IdP

These are not faults but **capabilities the platform deliberately does not provide**. Configuring a counterparty against the old IdP's contract reveals the gap only at the first real call.

| Direction | Assumption that does not hold | Actual behaviour | How to confirm |
| --- | --- | --- | --- |
| OIDC | The `password` grant type | Rejected: its provider was removed in SAS 1.0, and saving it on the application side is refused outright | `password` cannot be selected in the application's grant type list |
| OIDC | `urn:ietf:params:oauth:grant-type:jwt-bearer` (RFC 7523) | Same: saving it only ever yields `unsupported_grant_type`; unrelated to the `JWT_BEARER` credential form used for non-human identities | Saving a legacy configuration errors out and lists the available values |
| OIDC | RFC 7591 dynamic client registration | Deliberately not enabled; the discovery document does not advertise `client_registration_endpoint` | `curl -s .../.well-known/openid-configuration \| grep registration` prints nothing |
| OIDC | Refresh-token replay detection / family revocation | Refresh is rotation and the old value expires immediately after rotation, but **a replay does not revoke the rest of the authorisation chain** (SAS returns only a generic error) | In the token ledger the behaviour is recorded as 「轮换」 (rotation) rather than 「吊销」 (revocation) |
| OIDC | A separate `idTokenTimeToLive` setting | There is none; the id_token follows the access token lifetime | Neither `application.yml` nor the `TokenSettings` constructor contains it |
| SCIM | `POST /Users/.search`, `/Me`, ETag / `If-Match` | None of the three exist: only `GET/POST /Users`, `GET/PUT/PATCH/DELETE /Users/{id}`, plus Groups, Bulk and the discovery document; `ServiceProviderConfig` advertises `etag.supported=false` | `curl -s .../scim/v2/ServiceProviderConfig` and read `etag` |
| CAS | `format=JSON` | Not supported; `/validate` returns plain text and the others return XML | The only endpoints under `/cas` are `validate`, `serviceValidate`, `p3/serviceValidate`, `proxyValidate`, `proxy` |
| SAML | The `rsa-sha1` signature algorithm | Rejected in both directions: never used when signing, and the verification allowlist `REDIRECT_SIG_ALGS` does not contain it | A request carrying `SigAlg=...rsa-sha1` is rejected |
| SAML | The HTTP-Artifact binding | Not enabled (there is no SOAP `ArtifactResolutionService`); a hit returns an explicit error page | An IdP offering only the Artifact binding is rejected during metadata parsing |
| SAML | Encryption of inbound assertions | Nothing is decrypted: an upstream `EncryptedAssertion` is rejected outright | The federation login failure log entry `rejectEncryptedAssertion` |
| Forward Auth | Whether a failed decision lets the request through | **fail-closed**: a route not found or a dependency unavailable returns 503, an unmatched path returns 403, and it never returns 2xx | See [Forward Auth gateway integration](../dev/forward-auth.md): on the Traefik/nginx side this surfaces as 502/500 or the whole site being refused, never as a false allow |

## Startup and deployment

| Symptom | Cause | How to confirm | Remedy |
| --- | --- | --- | --- |
| Encrypted fields intermittently fail to open, and with several replicas the same data works or not | An empty `NEXUSIAM_MASTER_KEY` means every replica generates its own random KEK on first start and writes it to `kek.bin` inside the container | The startup log carries the WARN `KEK not configured, generated a random one` | Give every replica the same master key (derived with SHA-256, any non-empty string works, but **it cannot be changed afterwards**) |
| The process exits on start with `KEK file ... has invalid length` in the log | `kek.bin` must be exactly 32 bytes; on a length mismatch the program **refuses to start instead of overwriting**, because overwriting makes every ciphertext permanently undecryptable | The file's byte count; whether the mount path points at another service's data | Restore the original file; if the key genuinely has to be rebuilt, follow the backup and rollback procedure to recreate the tenant and clear the encrypted columns |
| After changing the master key or rebuilding `kek.bin`, no historical ciphertext can be read | Once the KEK-derived value changes, the DEKs behind every `*_cipher` column in the database are sealed for good; there is no recovery path | Reproduce it by trying to decrypt one row from a backup database | Rewriting the data is the only remedy; put the master key under backup and change review |
| After a `docker compose down -v`, configuration, attachments and logs are all gone | The `nexusiam-data` volume mounts all of `/var/lib/nexusiam`, which holds `kek.bin`, `storage/` (local object storage) and `logs/` at the same time | `docker volume inspect nexusiam-data` and look at the mount point contents | Do not use `down -v`; volume backup and recovery are in [Backup, upgrade and rollback](backup-upgrade.md) |
| The backend shows `Exited(1)` / k8s `CrashLoopBackOff`, but the probe keeps reporting UP | A failed seed deliberately exits non-zero: `/actuator/health` probes only the database and Redis (the LDAP and mail probes are off), so the orchestrator routes traffic to a replica nobody can sign into | The log contains `NexusIAM 初始化失败，拒绝以不完整数据启动` | Fix the database privileges or the connection string and restart; seeding is idempotent and continues from the failure point |
| `BOOTSTRAP_ENABLED=false` set to "harden" the instance, and a new database never initialises | That switch skips the whole initialisation: the permission code catalogue, the built-in roles, the signing keys and the registered client are all not created, so the console cannot be signed into | `nxi_permission` is empty in the database | Keep it `true`; what should change are the factory credential values such as `BOOTSTRAP_ADMIN_PASSWORD` |
| An external database fails to be created on first start, or simply never appears | The `SPRING_DATASOURCE_URL` compose injects is a complete JDBC URL and does **not** carry `createDatabaseIfNotExist` (managed databases usually withhold the create privilege) | Compare the URL from `docker compose config` with the local default in `application.yml` | Create the database by hand before starting |
| Chinese text turns into `?` after being written | The URL and the database/table character set are not `utf8mb4`; the built-in MySQL pins `utf8mb4` in its startup arguments, but nobody does that for an external database | `SELECT @@character_set_database, @@collation_database` | Switch the database and tables to `utf8mb4`, and keep `useUnicode=true&characterEncoding=UTF-8` in the URL |
| Insufficient privileges on first start / columns missing after an upgrade | First start creates 89 tables with `CREATE TABLE IF NOT EXISTS`, and upgrading an existing database additionally needs `ALTER TABLE ... ADD COLUMN` | The privileges of the application account; the failure log of `SchemaBootstrap` | Grant DDL privileges during initialisation and revoke them once the instance runs steadily |
| `docker compose -f docker-compose.yml -f docker-compose-external-db.yml up -d` reports `unknown tag !<` | That overlay file uses `!reset` to clear `server.depends_on`, which requires Compose v2.24.4 or later | `docker compose version` | Upgrade Docker Desktop / the Compose plugin |
| Adding `--build` fails with a file-not-found message | The build contexts point at `../server`, `${CONSOLE_CONTEXT:-../console}` and the repository root respectively, so copying the `deploy/` directory alone is not enough | The `build.context` values in `docker compose config` | Run from the root of a complete source tree; the documentation site's context must be the repository root (it imports `docs/` at build time via `?raw`, narrowed by the root `.dockerignore`) |
| Every container reports healthy, but external access times out | The gateway already defaults to `${HTTP_BIND:-0.0.0.0}:${HTTP_PORT:-9080}`, so it is externally reachable and the timeout usually is not about the binding: either the install passed `--bind-loopback` (or `.env` says `HTTP_BIND=127.0.0.1`), which pulled the gateway back to loopback; or the host firewall or cloud security group has not opened `HTTP_PORT`. The backend, by contrast, is always `127.0.0.1:${SERVER_PORT:-8080}` (`9081` in `.env`) with no switch, and the health probe checks `127.0.0.1` inside the container, so the orchestrator's view is entirely healthy | On the host, `ss -ltnp \| grep 9080` to see whether the listening address is `0.0.0.0` or `127.0.0.1`; `grep HTTP_BIND .env`; from another machine, whether `curl` times out | To serve externally, drop `--bind-loopback` (set `HTTP_BIND` back to `0.0.0.0`) and open the firewall, noting that this leg is then plain HTTP and TLS must be added along the two routes in [Reverse proxy and TLS](reverse-proxy.md); if it still fails with the listener on `0.0.0.0`, it is the firewall or security group. The documentation site is the opposite case: `DOCS_BIND` defaults to `0.0.0.0`, so narrowing it for internal-only use has to be explicit |

## Permissions and tenancy

| Symptom | Cause | How to confirm | Remedy |
| --- | --- | --- | --- |
| A newly added query reads another tenant's data | Tenant isolation is **written out query by query** as `tenant_id IN (0, :tenantId)` (the platform tenant 0 alongside the current tenant); the project deliberately does not enable MyBatis-Plus `TenantLineInnerInterceptor`, so a forgotten predicate raises no error at all | `grep -rn "TenantLineInnerInterceptor" server/src/main/java` matches only comments; every new Mapper's SQL must carry the condition itself | Review every hand-written SQL in code review; cross-verify reads and writes with data from two tenants |
| A newly created tenant cannot be signed into by anyone, although the create endpoint returned success | `TenantService.create` writes only the tenant row and its quota: no root organisation, no user, no role | The user list under the new tenant is empty | Call the tenant's "bootstrap administrator" operation (`TenantBootstrapService.bootstrapAdmin`), which creates the root organisation and the administrator and binds the built-in role in one transaction |
| An approval ticket auto-approved although nobody acted on it | This is a silent authorisation bypass: a node whose approvers cannot be resolved is skipped automatically, and **when no node resolves anyone the whole ticket passes as 「无人可审」** (no approver available), so a ticket never hangs forever | The auto-approval records in the ticket trail; whether the group or role named by a node's `approverType` is empty in this tenant | Add a fallback node at the end of the flow that is guaranteed to resolve to a person; do not rely on an empty group |
| A new console page is invisible to everyone | Navigation is derived from the route table and filtered by permission code: a route declares `permission` and the current role lacks that code means the entry is not rendered at all | Reachable by typing the URL = a permission filtering problem; unreachable = the permission code is missing on the backend | Permission codes are re-seeded by `DataBootstrap` on every start and the built-in roles are rebound from the catalogue, but **a custom role never gains a new code automatically**; tick it in the role yourself |
| Worry that `/open/v1/custom/{code}` executes arbitrary code or an arbitrary URL | Customisation lives only in the path and the method: `operationCode` must point at an operation in the factory catalogue, and parameters are narrowed by preset values; free URLs and scripts are not accepted | Saving a code outside the catalogue is rejected; a call only ever lands on a registered operation | Nothing further to do; extending capability means adding to the factory catalogue, not routing around it |

## Data and capacity

| Symptom | Cause | How to confirm | Remedy |
| --- | --- | --- | --- |
| Database size climbs monotonically until the disk is full | The audit table has no retention period and no cleanup task, **and that is by design**: `nxi_audit_log` is a hash chain (`seq_no`/`prev_hash`/`record_hash`), and rows deleted by the application make `verifyChain` fail from the gap onwards, which is tantamount to destroying the tamper-evidence yourself | The comment on the `nexusiam.audit` section of `application.yml` states that no `retention-days` is offered | Keep and archive on the DBA side: partition by time, export, then `DROP PARTITION`; do not add a delete entry point to the application |
| The backend restarts repeatedly and the log shows a seeding failure | Insufficient database privileges, a wrong connection string, or an unreachable Redis | After the fix, a restart continues from the failure point; seeding is idempotent step by step | See the waiting and retry part of [Installer script deployment](install-script.md) |
| `bad SQL grammar` together with a missing-column message | An existing database lacks the column, and `SchemaBootstrap` was refused permission to add it | The backend log prints the DDL to run by hand | Run it with an account that has `ALTER`; the root cause is the last row of "Silent failures" |

## Interface and branding

| Symptom | Likely cause | Check |
| --- | --- | --- |
| Branding changed but nothing took effect | Only a draft was saved; it was never published | The version status on the branding page |
| Custom CSS has no effect | The field is injected only into the sign-in portal and the server-rendered pages, **not into the console** | This is a design constraint, see [Branding configuration](../brand/configuration.md) |
| Custom JS never executes at all | The platform does not inject script-type fields | Same as above |
| A preset was selected but the colours did not change | The primary colour and corner radius were explicitly changed for the tenant, overriding the preset | The preset card is marked 「已改配色」 (colours changed); clicking it once more resets the whole set |
| The dark-mode toggle does nothing | The selected preset locks the light/dark setting | Only 「简约黑白」 (the monochrome preset) follows the local system setting |
| No third-party buttons on the sign-in page | The upstream is not enabled, is not ticked for 「在登录页展示」 (show on the sign-in page), its type has no adapter, or the `enable_social` switch is off | The list returned by the availability endpoint |

## Integrations

| Symptom | Likely cause | Check |
| --- | --- | --- |
| Saving an upstream identity source is refused with a message that LDAP is unsupported | An intentional constraint: LDAP is a directory protocol and has no browser authorisation flow | Configure an identity source for sync instead |
| An upstream address cannot be saved | SSRF protection: private ranges are refused by default, and loopback and metadata addresses stay refused even when that is relaxed | Use an address that resolves publicly |
| Sync pulled in nobody | The match key and conflict policy caused every record to be skipped, or the data scope is too narrow | The skip reasons and field differences in the sync detail |
| After an upgrade the platform suddenly starts pushing accounts to applications | The provisioning columns had no consumer in the previous version | See the verification items in [Backup, upgrade and rollback](backup-upgrade.md) |
| An approval ticket auto-approved although nobody handled it | When no node resolves an approver, the ticket passes as 「无人可审」 | The auto-approval records in the ticket trail; add a fallback node that is guaranteed to resolve to a person |

## Development environment

| Symptom | Cause | How to confirm | Remedy |
| --- | --- | --- | --- |
| The front end will not start after installing dependencies, or two `node_modules` trees appear | pnpm must be activated through corepack (`packageManager` in `console/package.json` pins `pnpm@10.34.5`); a globally installed pnpm 8 resolves differently and can fail outright with `ERR_PNPM_UNSUPPORTED_ENGINE` | Whether `corepack pnpm -v` reports the pinned version | Always write the commands as `corepack pnpm ...`; do not mix in a bare `pnpm` |
| `mvn -Dtest=A+B test` reports that no tests matched | Surefire separates multiple classes with commas; `+` is not a separator | Switching to `mvn -Dtest=A,B test` matches | Use commas; the command list is in [Building from source and local development](../guide/development.md), section "Development environment" |

## Logs and diagnostic entry points

| Location | Contents |
| --- | --- |
| Container log | `docker logs nexusiam-server` |
| File log | `/var/lib/nexusiam/logs/nexusiam.log`, 50MB rolling, 14 files kept, 2GB total |
| Log line | Carries `traceId` and `tenant`, which is how one request is stitched across the audit record, the log and the decision record |
| Gateway log | The `nexusiam-gateway-logs` volume |
| Health | `/actuator/health/liveness`, `/readiness` (internal network access) |

The production profile deliberately does not print MyBatis SQL logs: they would contain password hashes, key ciphertext and personal data.

## Related documents

| Topic | Document |
| --- | --- |
| Architecture and request paths | [System architecture](../start/architecture.md) |
| Hardening items | [Production hardening checklist](../security/hardening.md) |
| Variables and precedence | [Configuration reference](configuration.md) |
| Entry points and forwarding headers | [Reverse proxy and TLS](reverse-proxy.md) |
| Forward Auth failure semantics | [Forward Auth gateway integration](../dev/forward-auth.md) |
| Volume and master key backup | [Backup, upgrade and rollback](backup-upgrade.md) |
