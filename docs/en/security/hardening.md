# Production hardening checklist

Ordered from required, to recommended, to compliance-dependent.

## Required

| Item | Action |
| --- | --- |
| Forced password change on first sign-in | **Do it immediately after installation**: the gateway binds `0.0.0.0` by default and the factory password is published in this repository, so until the change is completed that password can be tried from the public network. Configure `BOOTSTRAP_ADMIN_PASSWORD` with a strong password (it takes effect only when the account is first created), or change the password at first sign-in |
| Master key | Configure `NEXUSIAM_MASTER_KEY` explicitly; with multiple replicas it must be the same value; back it up into a different permission domain from the database |
| Public address | Change `NEXUSIAM_BASE_URL`, `FRONTEND_LOGIN_URL` (ending in `/login`) and `FRONTEND_CONSOLE_URL` all to the real domain |
| Cross-origin | List `CORS_ALLOWED_ORIGINS` exactly, **never `*`**; note that the first entry is written into the console client's callback |
| TLS | The gateway serves plaintext externally by default, so you have to choose where TLS terminates: terminate HTTPS in a front layer and forward to the origin, or enable the commented 443 server block in `deploy/nginx/nexusiam.conf`. After termination set `SESSION_COOKIE_SECURE=true` and pass `X-Forwarded-Proto` correctly |
| Ports | The backend `SERVER_PORT` always binds `127.0.0.1`; nothing to do there. The gateway's `HTTP_BIND` defaults to `0.0.0.0`: when direct public access is not needed, pull it back to loopback with the installer's `--bind-loopback` and let the front layer face outward |
| Password policy | Select or create a policy against the organisation baseline, and enable history reuse and failed-attempt lockout |
| Switch off the documentation endpoint | `OPENAPI_ENABLED=false` under the production profile (off by default) |
| Switch off demo data | Confirm `BOOTSTRAP_DEMO_DATA=false` (off by default). Demo accounts share one password and their usernames are guessable, so leaving it on is the same as leaving a set of low-strength entry points |

## Recommended

| Item | Action |
| --- | --- |
| Access control | Set an application's `authorization_mode` to `EXPLICIT` or `POLICY`; do not pick `ALL` to save effort |
| Public clients | Enforce PKCE; confirm that `client_credentials` has not been configured for a public client |
| Callback addresses | Fill every entry in exactly, and understand that the platform performs no wildcard matching |
| Token lifetimes | Keep the access token as short as possible; where immediate invalidation is required, use reference tokens or gateway session probing |
| Upstream addresses | Keep `FEDERATION_ALLOW_PRIVATE_ENDPOINTS=false`; add the return host to the allow list |
| Outbound credentials | Use least-privilege accounts for the secrets of identity sources, notification channels and webhooks |
| Backup | Database + KEK + storage volume, with the restore procedure rehearsed once |
| Upgrade | Pin an image tag you can roll back to; before upgrading, check the application enablement switches |
| Monitoring | Scrape `/actuator/prometheus` (requires `system:read`, and restrict it to the internal network); point the load balancer health check at `/` rather than `/actuator/health` |
| Logging | Keep `traceId`, so that one request can be threaded through audit, logs and decision records |

## Compliance-dependent

| Item | Notes |
| --- | --- |
| Algorithm selection | For national cryptography (SM2/SM3/SM4) scenarios switch to `SM4` + `SM3` + `sm3-pbkdf2`, and add SM2 to the signing keys; note that the choice should not be revised afterwards |
| Separation of duties | Keep auditor and administrator mutually exclusive; do not grant the auditor write permissions for convenience |
| Access review | Re-check high-privilege roles and agents quarterly |
| Approval trail | Route critical operations through just-in-time elevation (JIT) and the approval flow rather than granting them long-term |
| Chain anchoring | Periodically externalise the chain head digest to prevent wholesale truncation |
| Data classification | Express it by combining the sensitivity flag on custom attributes with `resource.sensitivity` in policies |
| Retention period | Partition audit monthly and keep external evidence; clean up token events, usage and call logs according to their own retention periods |

## What not to do

| Practice | Why not |
| --- | --- |
| Switching `BOOTSTRAP_ENABLED` off to "harden" the deployment | The permission catalogue and roles are never created; the system looks healthy but no one can administer it |
| Changing `BOOTSTRAP_ADMIN_USERNAME` as a rename | That **creates** an additional super administrator; the original `admin` is still there |
| Letting platform administrators through every application by default | Application access control deliberately does not exempt them; routing around it cancels least privilege |
| Using `customJs` for front-end customisation | The platform does not execute it; for customisation use CSS, the branding fields and the login page configuration |
| Deleting audit rows by hand to save space | Verification then fails wholesale from the gap onwards, which is destroying your own tamper evidence |
| Keeping the KEK and the database backup in one place | A single breach is equivalent to publishing every ciphertext in plaintext |
| Leaving SQL logging on for an extended period to troubleshoot | It contains password hashes, encrypted key material and personal information |

For the on-site way to assess each item above (log keywords, commands, blast radius), see [Troubleshooting](../deploy/troubleshooting.md).

## Related documents

| Topic | Document |
| --- | --- |
| Security design | [Security model](../security/model.md) |
| Configuration items | [Configuration reference](../deploy/configuration.md) |
