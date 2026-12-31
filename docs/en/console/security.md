# Authentication security

This group manages session state and authentication strength after a sign-in, across five pages: online sessions, session policies, devices, risk and IP reputation, and MFA policies. Behavioural analysis (alerts, detection rules, baselines) is covered separately in [Behavioural analysis](../console/analytics.md).

## Online sessions

`/security/sessions`, permission code `session:read`.

Session tokens are held in Redis; the database side is a queryable mirror recording the authentication method, whether multi-factor completed, the source IP and geography, device and browser, login time, last access time, the absolute expiry, and the logout reason.

The logout reason is a closed enum: user-initiated, administrator revocation, timeout, single logout, suspected hijack, concurrency eviction, password-change cascade, logout initiated by the relying party, forced re-authentication, tenant switch, and automatic alert handling. When someone reports an unexpected sign-out, this is the first field to look at.

Supported operations: revoke by subject or by session, clear all sessions of a user, and view the session policy currently in effect for the tenant. Changing a password and suspending an account both take existing sessions offline.

![Online sessions](../../img/console-sessions.png))

### Session identity and cookies

The session cookie name is split per tenant and is actually written as `{prefix}_T{tenantId}` (prefix plus the tenant id), so that several tenants under one parent domain cannot overwrite each other's sessions. `SameSite` is fixed to `Lax`, because cross-site POST is the main attack surface of the credential-bearing endpoints.

`cookie-secure` is a configuration item and is not derived per request: once TLS is in place it must be true, otherwise the session cookie travels over a plaintext channel. An empty cookie domain means host-only. Setting a parent domain makes every subdomain trust that session, which must be paired with `cookie-secure=true` and must not carry a leading dot (the container refuses to start otherwise).

## Session policies

`/security/session-policies`, permission code `session:read`.

| Configuration | Default | Description |
| --- | --- | --- |
| `scope_type` | `TENANT` | Can be narrowed to an application or a role |
| Absolute timeout | 480 minutes | Ends the session regardless of activity |
| Idle timeout | 30 minutes | Ends the session when there is no activity |
| Maximum concurrency | 5 | `0` means unlimited |
| Concurrency strategy | `KICK_OLDEST` | Refusing a new sign-in or kicking the newest are also available |
| Remember-me days | Column default `0`; the factory `默认会话策略` (default session policy) is `7` | Ticking `记住此设备` ("remember this device") changes the absolute session length to days × 1440 minutes and raises the idle window to the configured idle floor (720 minutes by default); `0` means the administrator has turned remember-me off in this scope, so a ticked box still gets ordinary session length; when the column is empty the configured multiplier applies (7 times) |
| Hijack detection | On | A session seen with incompatible client characteristics is judged a suspected hijack |
| Single logout | On | Mode `BACK_CHANNEL` / `FRONT_CHANNEL` |

The single-logout switch and mode come from **the session policy that is matched**, not from global configuration, so different applications can have different logout behaviour.

The back channel issues a separate logout token per receiving client, following the OIDC Back-Channel Logout specification, carrying both `sub` and `sid`. One unreachable application does not interrupt the logout of the others, and the result structure reports the success count, the failed applications and the applications deliberately skipped. The front channel returns a set of browser addresses; an application with no registered endpoint falls back to its home page with a logout marker appended.

![Session policies](../../img/console-session-policies.png))

## Devices

`/security/devices`, permission code `device:read`.

A device here is a **browser device fingerprint profile**. Push-authentication devices are a separate table and a separate concept.

| Field | Description |
| --- | --- |
| `fingerprint` | A hash derived from features reported by the front end plus the User-Agent plus the IP range, unique within the tenant |
| `trusted` / `trusted_until` | Trusted-device marker, used for multi-factor exemption |
| `blocked` | Once blocked, sign-in from that device is refused outright |
| `compliance_status` | `COMPLIANT` / `NON_COMPLIANT` / `UNKNOWN`, written back by an external management system |
| `first_seen_at` / `last_seen_at` / `seen_count` | Presence history |

A user can mark the current device as trusted in the personal portal, and can clear the trusted marker on the machine. An administrator can trust, block or unblock by device.

![Devices](../../img/console-devices.png))

## Risk and IP reputation

`/security/risk`, permission code `risk:read`.

The risk engine scores every sign-in. Signals and their default weights:

| Signal | Score |
| --- | --- |
| New device | +25 |
| New IP | +15 |
| First sign-in from abroad | +35 |
| Impossible travel | +60 |
| VPN / proxy | +20 |
| Unusual hour | +15 |
| Burst of failed attempts in a short window | +30 |
| Long-dormant account waking up | +20 |
| Non-compliant device | +20 |
| IP on the watch list | +10 |
| Trusted device | −30 |
| IP on the allow list | −25 |
| IP on the deny list | Judged at the full-score floor directly |

Level thresholds: `MEDIUM` 40 / `HIGH` 70 / `CRITICAL` 90. The score drives two things: the risk marker in the session list, and whether adaptive multi-factor triggers.

IP reputation supports both tenant-level and platform-level lists (`tenant_id = 0`), entries can be tagged proxy / VPN / Tor, and each carries an effective and an expiry time. Geolocation is resolved from an offline database, producing no outbound request.

![Risk and IP reputation](../../img/console-risk.png))

## MFA policies

`/security/mfa-policies`, permission code `mfa:read`.

| Configuration | Default | Description |
| --- | --- | --- |
| `mode` | `ADAPTIVE` | `ALWAYS` / `ADAPTIVE` / `NEVER` / `CONDITIONAL` |
| `enabled_factors` | `TOTP,EMAIL_OTP` | The available factor set |
| `risk_threshold` | 60 | The risk score that triggers multi-factor in adaptive mode |
| `remember_device_days` | 30 | The trusted-device exemption window; `0` means no exemption |
| `allow_recovery_code` | On | Recovery codes may be used as a fallback |
| `enforce_enrollment` | Off | Force enrolment when no factor is bound |
| `conditions` | — | The expression used in conditional mode |

The factor list: password, TOTP, passkeys and security keys (WebAuthn), email OTP, SMS OTP, push confirmation (in-app / DingTalk / Feishu / WeCom), recovery codes (10, plaintext shown once), magic links.

### Decision order

`NEVER` lets the sign-in through directly → `ALWAYS` always requires it → `CONDITIONAL` follows the conditions → `ADAPTIVE` follows the risk score. Two exemptions apply: a trusted device (no exemption under `ALWAYS` mode or when `remember_device_days=0`), and a passwordless account, whose first credential is treated as the second factor.

Multi-factor binding exists at **the application** level only (`nxi_app.mfa_policy_id`). There is no role-level binding, and that is a deliberate constraint: authentication requirements expressed through roles make "the same person faces different strength on different applications" hard to explain.

![MFA policies](../../img/console-mfa-policies.png))

## Other defences in the login chain

| Mechanism | Description |
| --- | --- |
| Captcha | Arithmetic form (single-digit addition or subtraction), ticket valid for 300 seconds, rate limited separately by IP and by tenant; which pages present one is decided by the login page configuration |
| Anonymous endpoint rate limiting | Login, registration and OTP requests each have their own window and threshold; when Redis is unavailable the request is refused rather than allowed through |
| Username enumeration suppression | A non-existent account and a wrong password return the same message, so the response does not leak whether an account exists |
| OTP constraints | Valid for 300 seconds, 6 digits, 5 per hour per account, 20 per 10 minutes per IP, 200 per day, 60 seconds between resends, 5 attempts |
| Failed-attempt lock | 5 failures locking for 30 minutes by default; the counter uses the increment-then-reread value to avoid misjudgement under concurrency |

## Related documents

| Topic | Document |
| --- | --- |
| How the risk score drives step-up authentication | [Authorisation and policies](../console/authz.md) |
| Users managing their own authentication methods | [User portal](../brand/portal.md) |
