# Governance and compliance

The governance group turns the rule that permissions should not stay granted indefinitely into an executable process: temporary permission requests, approval handling, access reviews, and approval flow definitions.

> [!NOTE]
> The three pages Approval handling, Temporary permissions and Access reviews **declare no permission code**, so any signed-in user can open their own self-service view. Only the administrator tabs are gated by `approval:read` / `temp-perm:read` / `review:read`. This way an employee can raise a request themselves instead of first asking an administrator to open the entry point.

## Approval handling

`/governance/approval-tasks`, permission code: none for the self-service view.

The to-do list is aggregated by "waiting for me", and the top bar carries a badge count. Work order details show the node snapshot and the full trail: the approver snapshot at every step, the action (approve / reject / transfer / comment / timeout / auto-approve), the timestamp and the note.

| Action | Notes |
| --- | --- |
| Approve / reject | Handles the current node |
| Transfer | Passes this node to someone else, recorded as a transfer |
| Add approver | Appends an approver to the current node |
| Withdraw | The requester withdraws an in-flight work order |

Trail records are immutable. A work order flows on the node snapshot taken when it started, so editing the flow definition later does not affect in-flight instances — otherwise a flow changed halfway through would leave already-approved work orders with nothing to explain them.

![Approval handling](../../img/console-approval-tasks.png))

## Temporary permissions

`/governance/temp-permissions`, permission code: none for the self-service view; requesting on behalf of someone else requires `temp-perm:write`.

### Request

| Field | Constraint |
| --- | --- |
| `grant_type` | `ROLE` / `PERMISSION` / `RESOURCE` |
| `subject_type` | `USER` / `GROUP` / `ORG` / `SERVICE_ACCOUNT` / `AGENT` |
| `duration_minutes` | Required, 1 to 43200 (30 days at most) |
| `reason` | The reason for the request, carried into the approval context |
| `effective_at` | Can be scheduled to take effect in the future |

The request payload has **no** approval flow and no risk level field: the flow is decided by condition matching, and the risk level is derived from the risk rating of the target role or permission code itself. Letting the requester choose a flow would be a way around the matching.

### Effectiveness window

The duration is counted from the moment the grant is **actually applied**, not from the submission time. Approval latency does not consume the granted duration — that is why a request for 2 hours that takes 90 minutes to approve still yields the full 2 hours.

### How the three grant types land

| Type | Resulting form |
| --- | --- |
| `ROLE` | Binds the target role directly, with the time limit written on the subject-role binding |
| `PERMISSION` | Binds a carrier role that holds only that permission code, its code derived from the permission identifier |
| `RESOURCE` | Creates a PBAC policy whose code is derived from the work order number |

`PERMISSION` goes through a carrier role because the permission read path is the single chain subject → effective roles → role permissions. A grant written bypassing roles never enters the session snapshot, and the user sees an approval that went through but permissions that did not take effect.

Because codes are derived from the business key, applying a grant is idempotent by nature and the authorisation can be traced back from the work order, with no extra link column.

### Statuses

`PENDING` → `APPROVED` → `ACTIVE` → `EXPIRED` / `REVOKED` / `CANCELLED` / `REJECTED`.

- Renewal **opens a separate work order and goes through approval again**; the time on the original order is not edited.
- An earlier active work order for the same subject and the same target whose expiry is no later is closed as expired, so that two orders do not interfere with each other's reclamation.
- A reminder is sent before expiry, by the configured lead time, and the reminder flag is persisted to prevent repeated notifications.
- When applying the grant fails, the work order stays in `APPROVED`, an observable intermediate state, and a reconciliation task retries it, instead of rolling back the established fact that approval was granted.

![Temporary permissions](../../img/console-temp-permissions.png))

## Access reviews

`/governance/access-reviews`, permission code: none for the self-service view.

Periodically re-examines who is using which permissions. The scope can be an organisation (including child organisations), a role, an application, or the whole tenant.

| Configuration | Notes |
| --- | --- |
| Reviewer policy | `ORG_LEADER` (organisation leader) / `ROLE_OWNER` / `FIXED_USER` / `APP_OWNER` (application owner) |
| Cadence and deadline | The review window and the action taken on overdue items |
| Per-item verdict | Keep / revoke / needs justification |

"Application owner" is defined as an effective user holding an application-level role on that application, not an owner column on the application table — application records have no owner field at all. When no owner can be resolved, the reviewer falls back to the fixed reviewer, so a work order is never left unclaimed.

![Access reviews](../../img/console-access-reviews.png))

## Approval flow definitions

`/governance/approval-flows`, permission code `approval:read`.

| Configuration | Notes |
| --- | --- |
| `business_type` | `TEMP_PERMISSION` / `ACCESS_REVIEW` / `ROLE_CHANGE` |
| `match_conditions` | Match conditions (ANDed): risk level, grant type, subject type, role, duration bounds, resource pattern (trailing `*` supported) |
| `steps` | An array of nodes; each node holds the approver type, the mode and a timeout |
| `auto_approve_rules` | Pass-through rules |
| `timeout_minutes` / `timeout_action` | 1440 minutes by default; `REJECT` / `ESCALATE` / `AUTO_APPROVE` |
| `notify_channels` | `INBOX,EMAIL` by default |
| `priority` | A lower number wins; the first flow whose conditions match is used |

### How approvers are determined

| Type | Resolution |
| --- | --- |
| `USER` | A named person |
| `ROLE` | Every effective member of that role |
| `ORG_LEADER` | The organisation leader; when no organisation is given, the first leader found walking up the requester's organisation chain |
| `DELEGATE` | Replaces the nominal approver with their effective delegate |

A node runs either as any-of (one approver passing it is enough) or all-of (everyone must pass it).

> [!IMPORTANT]
> A node whose approvers cannot be resolved is **skipped automatically**; if no node resolves at all, the whole order passes through as "nobody available to approve". This behaviour is deliberate: a work order stuck forever is harder to diagnose than one instance of a missing human review. Where a human decision is mandatory, configure a fallback node in the flow that is guaranteed to resolve to a person.

### Auto-approval

When a pass-through rule matches, the order is approved automatically, but an approval instance **is still created and closed with an auto-approve record**, so that the fact that no human handled this order remains visible in the trail instead of simply vanishing. By default pass-through is only allowed when the request was raised on behalf of someone else.

![Approval flow definitions](../../img/console-approval-flows.png))

## Related documents

| Topic | Document |
| --- | --- |
| How separation of duties blocks self-approval | [Authorisation and policies](../console/authz.md) |
| Notification templates and channels | [Notifications and integrations](../console/notify.md) |
