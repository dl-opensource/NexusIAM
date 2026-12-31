# Non-human identities

Non-human identity (NHI) manages machine and agent subjects: service accounts, API keys, agent identities, permission delegation, and call logs. They share the same roles, permission codes and policy engine as human users, but their credential forms, lifecycles and governance constraints differ.

## Service accounts

`/nhi/service-accounts`, permission code `service-account:read`.

For the subject where one system calls another. The credential is a key pair; the plaintext appears once, in the response that creates or rotates it successfully, and only ciphertext is stored.

| Configuration | Notes |
| --- | --- |
| `scopes` | The set of allowed permission codes, `*` supported |
| `ip_allow_list` | Source IP allow list |
| `expires_at` | Expiry time; once reached the credential is invalid immediately |
| Status | Enabled / disabled / retired |

Rotation offers a grace window where the old and the new credential are valid at the same time, so a caller can switch over without downtime.

![Service accounts](../../img/console-service-accounts.png))

## API keys

`/nhi/api-keys`, permission code `api-key:read`.

Static credentials for the Open API and SCIM, carried in the `X-Api-Key` header or as a Bearer token.

| Configuration | Notes |
| --- | --- |
| `owner_type` | `USER` / `SERVICE_ACCOUNT` / `AGENT` — a key can belong to a person |
| `secret_prefix` | A recognisable prefix of the form `nxi_ak_9f3c`, used to tell which key a log line or list row refers to |
| `scopes` | Permission scope |
| `ip_allow_list` | Source restriction |
| `rate_limit_per_minute` | Per-key rate, `0` means unlimited |
| `expires_at` | Expiry time |

Usage is counted per key and the history is kept; the page offers usage reports and a top-consumers ranking, and supports rotation and revocation. Expired keys and low-activity keys are brought into the scope of access reviews.

![API keys](../../img/console-api-keys.png))

## Agent identities

`/nhi/agents`, permission code `agent:read`.

An agent is a subject with additional behavioural constraints: it may act on behalf of a user or call tools on its own, so besides "which endpoints may it call" it also has to answer "for whom, how fast, and which tools may it touch".

| Configuration | Default | Notes |
| --- | --- | --- |
| `credential_type` | — | `CLIENT_SECRET` / `JWT_BEARER` / `MTLS` / `API_KEY` |
| `trust_level` | `STANDARD` | `SANDBOX` / `STANDARD` / `TRUSTED` |
| `sandbox_mode` | On | Restricts the reachable scope while in sandbox mode |
| `max_concurrency` | 10 | Concurrent call ceiling |
| `rate_limit_per_minute` | 120 | Rate ceiling |
| `daily_token_budget` | 0 (unlimited) | Daily budget |
| `data_scope` | — | Data scope declaration |
| `allowed_tool_patterns` / `denied_tool_patterns` | — | Tool-level admission, comma-separated, wildcards supported |
| `delegation_enabled` | Off | Whether user delegation may be accepted |
| `delegation_max_level` | 1 | Maximum depth of a delegation chain |
| `require_human_approval_for` | — | Operation patterns that require human approval when matched |
| `review_interval_days` | 90 | Review interval, drives access reviews |

Agents have their own lifecycle event records (created, enabled, paused, resumed, credential rotated, revoked). State transitions are performed explicitly on the page and skipping states is not allowed.

![Agent identities](../../img/console-agents.png))

## Permission delegation

`/nhi/delegations`, permission code: none (the page is organised as "granted by me / granted to me", so any signed-in user can see their own side).

Delegation answers the question of a user temporarily handing part of their own permissions to an agent to hold. The core idea is **narrowing the scope**:

1. The delegator's delegable universe is resolved from its own policies: an agent uses its tool allow list, a service account uses its scopes, anything else falls back to permission codes. When no allow list can be read the result is an empty set, that is, **deny rather than allow through**.
2. If the requested scope exceeds that universe the whole request is rejected; it is not silently narrowed. The delegatee needs to know what it actually received, and the delegator needs to know what it was refused.
3. The effective scope is the intersection and is written back, together with the delegation chain depth and the parent delegation. The depth is bounded by `delegation_max_level` and by the platform ceiling, whichever applies.
4. The policy of the delegatee itself is also checked as a subset of what is being granted, which prevents nominal escalation such as "delegating `*` to a sandboxed agent that is only allowed `crm:*`".

A delegation carries an expiry time (required), a maximum number of uses, and whether confirmation is needed. Both single-item revocation and revoke-all are supported.

![Permission delegation](../../img/console-delegations.png))

## Call logs

`/nhi/call-logs`, permission code `agent:read`.

Every agent call is persisted: the subject, the user being acted for, the target tool or endpoint, the result, the duration, the consumption, and the reason for a denial. The list adds a top-agent ranking and aggregation by subject. Log writes are asynchronous by default so the call path is not slowed down by auditing.

Usage and call logs have their own retention period (90 days by default) and are deleted in batches by a cleanup task. Both are operational metrics and do not participate in the audit chain, so they can be cleaned up safely.

![Call logs](../../img/console-call-logs.png))

## Related documents

| Topic | Document |
| --- | --- |
| How machine credentials call the Open API | [Open API](../dev/open-api.md) |
| Delegation scope is decided by policies | [Authorisation and policies](../console/authz.md) |
