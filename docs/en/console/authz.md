# Authorisation and policies

The authorisation and policies group has six pages: roles, permission codes, authorisation policies, application grants, subject roles, and the decision log. How the three building blocks divide the work is covered in [Core concepts](../start/concepts.md): a permission code answers "may this endpoint be called", a role is a set of permission codes, and a policy answers "under which conditions is it allowed".

## Roles

`/authz/roles`, permission code `role:read`.

| Field | Description |
| --- | --- |
| `type` | `SYSTEM` (built-in) / `CUSTOM` / `APP` (application level) |
| `scope_type` | `TENANT` / `ORG` / `APP`, shown in the interface as `全租户生效` / `限定组织范围` / `限定应用范围` ("effective for the whole tenant" / "limited to an organisation scope" / "limited to an application scope") |
| `code` | Unique inside the "tenant × application" namespace, not globally unique |
| `inherit_role_ids` | Other roles inherited; cycle detection runs during expansion, with a maximum depth of 10 |
| `mutually_exclusive` | Mutually exclusive roles, used for separation of duties |
| `max_members` | Member ceiling, `0` means unlimited |
| `risk_level` | `LOW` / `MEDIUM` / `HIGH` / `CRITICAL`, which feeds the risk judgement for temporary permissions |

A built-in role cannot change its code, cannot change its type, cannot be suspended and cannot be deleted. A tenant cannot modify a platform built-in role, and cannot grant a built-in role to others.

### Factory built-in roles

| Code | Name | Risk level | Coverage |
| --- | --- | --- | --- |
| `PLATFORM_ADMIN` | `平台超级管理员` (platform super administrator) | CRITICAL | Every permission code |
| `TENANT_ADMIN` | `租户管理员` (tenant administrator) | HIGH | Every module except tenant management, system configuration and object storage |
| `USER_ADMIN` | `身份管理员` (identity administrator) | MEDIUM | Organisations, users, groups, attributes, invitations, identity sources, synchronisation, upstream, federation |
| `APP_ADMIN` | `应用管理员` (application administrator) | HIGH | Applications, keys, single sign-on, tokens, policies, grants, roles, permissions |
| `SECURITY_ADMIN` | `安全管理员` (security administrator) | HIGH | Multi-factor, sessions, devices, tokens, risk, alerts, behavioural analysis, policies |
| `AUDITOR` | `审计员` (auditor) | LOW | Read-only across all modules + audit export + audit verification |
| `COMPLIANCE_OFFICER` | `合规官` (compliance officer) | MEDIUM | Access reviews, approvals, audit |
| `HELPDESK` | `服务台` (help desk) | MEDIUM | Users, sessions, devices, multi-factor |
| `AGENT_OPERATOR` | `Agent 运维` (agent operations) | HIGH | Service accounts, API keys, agents, delegation |
| `BRANDING_OPERATOR` | `品牌运营` (branding operations) | MEDIUM | Branding, login pages, domains, templates, email, SMS, notifications, assets, word entries |

Roles have no priority or weight field; only policies carry `priority`.

### Separation of duties

The mutual-exclusion relation is enforced at grant time, bidirectional declarations are unioned, and a conflict is refused and written to the audit trail. The factory matrix:

- `PLATFORM_ADMIN` / `TENANT_ADMIN` are mutually exclusive with `AUDITOR` / `COMPLIANCE_OFFICER`
- `USER_ADMIN` is mutually exclusive with `AUDITOR`

The only exemption path is a platform administrator explicitly carrying the skip flag. The design intent is straightforward: an auditor must not also be an administrator, otherwise "who changed this permission" loses its independent witness.

![Roles](../../img/console-roles.png))

## Permission codes

`/authz/permissions`, permission code `permission:read`.

A code takes the form `resource-prefix:action`. The character set allows letters, digits, colon, dot, underscore, hyphen and `*`, up to 128 characters.

- 45 module prefixes; the action defaults to a derived `read` / `write` / `delete`, and 24 modules declare extra actions (40 in total, for example `key:rotate`, `audit:verify`, `policy:publish`, `user:reset-password`, `agent:invoke`).
- The factory set holds **158** permission codes, and that count is pinned by a test.
- A tenant may create its own permission codes. Built-in entries can be neither modified nor deleted, and a delete request is refused while a role still references them.
- The permission tree is organised in three levels: module → resource type → permission code.

### Matching semantics

The decision has exactly three rules. There is no hierarchical recursion and no per-segment wildcard:

1. Exact equality.
2. A `*` on the granted side covers everything.
3. When the granted side ends in `:*`, matching is by prefix — `app:*` covers `app:read` but does **not** cover `application:read`.

A wildcard is only permitted on the granted side; a request carrying a wildcard never passes. The session snapshot and the policy engine's live query use the same matcher, so the two paths cannot drift apart.

![Permission codes](../../img/console-permissions.png))

## Authorisation policies

`/authz/policies`, permission code `policy:read`.

A policy body has two equivalent forms: a **Rego-like DSL** and **structured JSON**. They convert into each other; the visual editor produces JSON and the code editor produces DSL, over the same semantics.

### DSL form

```text
policy "生产库只读例外" {
  effect: ALLOW
  priority: 20
  resource: "db:prod:*"
  action: read

  when {
    subject.roles containsAny ["DBA", "ONCALL"]
    environment.country == "CN"
    environment.deviceCompliant == true
    time.hour between 9 and 21
  }
}
```

| Element | Values |
| --- | --- |
| `effect` | `ALLOW` / `DENY` / `STEP_UP` |
| Comparison operators | `==` `!=` `<>` `>` `>=` `<` `<=` |
| Set operators | `contains` / `containsAny` / `containsAll` / `matches` |
| Network range | `in cidr` |
| Interval | `between ... and ...` |
| Logic | `and` / `or` / `not`; several conditions inside a `when` block are implicitly `and` |
| Comments | `#` and `//` for line comments, `/* */` for block comments |

Variable namespaces: `subject` (roles, groups, organisations, attributes, the on-behalf-of target and so on), `resource` (identifier, type, owner, tags, sensitivity level, extension attributes), `environment` (IP, geography, time window, device compliance, risk score and level, authentication method, session duration), `time`, `request`, `action`.

Built-in functions: `cidr()`, `count()` / `len()`, `lower()` / `upper()`, `daysBetween()`, `now()`, `inTimeRange()`, `onBehalfOf()`.

### Evaluation semantics

| Situation | Behaviour |
| --- | --- |
| Attribute missing | Returns null instead of throwing; a null in any comparison or set operation is false |
| Case sensitivity | `==` / `!=` are sensitive; `in`, `contains*` and `matches` are not |
| `matches` | A wildcard rather than a regular expression: `*` for any length, `?` for one character; when the left value is a set, one matching element is enough |
| Evaluation error | `DENY` and `STEP_UP` policies are treated as "condition holds"; `ALLOW` and shadow policies can be skipped safely |
| Step limit exceeded | Judged `INDETERMINATE`, with a default ceiling of 2000 steps |

### Decision order

Candidates are loaded in ascending `priority` (a smaller number wins), a coarse range filter runs first, and each policy is then evaluated in turn:

1. A `DENY` hit → return immediately, no further scanning.
2. An `ALLOW` hit → recorded, but **scanning continues**, so that a lower-priority `DENY` can still take effect.
3. A `STEP_UP` hit → the first one is recorded and ultimately takes precedence over `ALLOW`.
4. Nothing hit → fall back to the default effect, which ships as `DENY`.

The risk safety net is independent of policies: when the risk score reaches the step-up threshold an `ALLOW` becomes `STEP_UP`, and when it reaches the deny threshold the request is refused outright. This applies only on the `ALLOW` branch.

![Authorisation policies](../../img/console-policies.png))

### Versions, shadow mode and dry runs

- Every update increments the version number and stores a body snapshot plus a line-level diff. A rollback **creates a new version**; history cannot be rewritten.
- **Shadow mode** (dry run): the policy takes part in evaluation and its hits are recorded, but it does not affect the final conclusion. Use it before a rollout to see who a new policy would have blocked.
- **Dry run**: given a subject, resource, action and environment, it returns the conclusion, the policies hit, the reasoning, and a step-by-step evaluation trace. An unsaved draft can be passed in, and no decision log is written.
- **Syntax validation**: returns an error list with line and column numbers; the editor calls it before saving.
- Whole-package export and import are supported. Import may overwrite by code and reports the created, overwritten and skipped counts.

### Factory policies

| Code | Model | Effect |
| --- | --- | --- |
| `BUILTIN_RBAC_ADMIN_APP_ACCESS` | RBAC | Administrative roles may access the application |
| `BUILTIN_ABAC_SENSITIVE_EXPORT_GUARD` | ABAC | Exporting highly sensitive data is restricted by time window and network range |
| `BUILTIN_STEP_UP_DEVICE_COMPLIANCE` | ABAC | Highly sensitive resources require a compliant device, otherwise authentication is stepped up |
| `BUILTIN_AGENT_DELEGATION_SCOPE` | PBAC | An agent leaving its delegation scope is refused outright |
| `BUILTIN_SOD_SELF_APPROVAL_DENY` | PBAC | An applicant may not approve their own request |
| `BUILTIN_RISK_ADAPTIVE_STEP_UP` | ABAC | A high-risk session is required to step up authentication |

## Application grants

`/authz/app-grants`, permission code `app:read`.

For applications with `authorization_mode = EXPLICIT`, this table decides who may sign in. A granted subject can be a user, a user group, a role or an organisation, and the grant may carry an in-application role name (used for the role attribute in the assertion) plus an expiry time.

Revocation is a physical delete; no tombstone is kept. Queries work in both directions — "applications visible to a subject" and "subjects that may access an application" — and the second expands the inheritance of groups and organisations.

![Application grants](../../img/console-app-grants.png))

## Subject roles

`/authz/subject-roles`, permission code `role:read`.

The binding ledger between roles and subjects. All four subject kinds (user, group, service account, agent) are maintained here, together with the origin of the binding (manual / rule / approval / synchronisation), its effective and expiry times, the related ticket and the revocation information.

Binding an organisation is equivalent to binding the members of that organisation and of every ancestor above it. Note that the organisation scope column on a binding row is used only for the unique key and for targeted revocation; it does not take part in the effectiveness judgement.

![Subject roles](../../img/console-subject-roles.png))

## Decision log

`/authz/decisions`, permission code `authz:read`.

The persisted record of every policy evaluation: the conclusion, the obligations, the policies hit and their versions, the full evaluation trace, and the PEP that initiated the decision (gateway / SDK / API). Its division of labour with the audit log is that the audit log records what happened, while the decision log records why something was allowed or refused.

![Decision log](../../img/console-decisions.png))

## Related documents

| Topic | Document |
| --- | --- |
| Temporary permissions and approvals | [Governance and compliance](../console/governance.md) |
| Where policies sit in the login chain | [Authentication security](../console/security.md) |
