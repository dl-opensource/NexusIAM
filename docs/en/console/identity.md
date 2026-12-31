# Identity management

The identity management group carries the organisation structure of your people, their accounts, groups, extension attributes, the registration entry point and the password rules, across six functional pages. This page documents field semantics and the rules that decide when they take effect.

## Organisations

`/identity/orgs`, permission code `org:read`.

An organisation is a tree, linked through `parent_id` inside one table, with a materialised path `path` and a depth `level` maintained on top of it for ancestor-chain queries and for expanding scoped grants.

| Field | Description |
| --- | --- |
| `type` | `COMPANY` / `DIVISION` / `DEPARTMENT` / `TEAM` |
| `leader_user_id` | Head of the organisation, used to resolve the `ORG_LEADER` node in an approval flow |
| `external_id` + `id_source_id` | The correspondence to a department in an external directory; synchronisation matches on it |
| `sort_no` | Ordering among siblings |

The root organisation stores `parent_id` as `0` rather than `NULL`, and the probe logic accepts both forms, so a second start does not misread the root as `组织编码已存在` ("organisation code already exists").

![Organisations](../../img/console-orgs.png))

## Users

`/identity/users`, permission code `user:read`.

### Identifiers and uniqueness

| Field | Unique within | Description |
| --- | --- | --- |
| `uuid` | Globally | The outward-facing subject identifier, appearing in the token's `sub` and in assertion attributes; never reused, never reclaimed |
| `username` | Tenant | The login name. Soft-deleted rows keep a tombstone, so the same username can be taken again after a delete |
| `email` / `mobile` | Decided in the application layer | The database side holds plain indexes; a duplicate is refused at create and at update |
| `employee_no` | Configurable | Uniqueness is expressed through `unique_field` on a custom attribute |

At sign-in an account is identified in the order `username → email → mobile`. All three share a single input field, and there is no extra switch for it.

### Status

| Status | Meaning | Allowed next states |
| --- | --- | --- |
| `PENDING_ACTIVATION` | Created but not activated (self-registration unverified, invitation not accepted) | `ACTIVE` / `SUSPENDED` / `OFFBOARDED` |
| `ACTIVE` | Normal | `SUSPENDED` / `OFFBOARDED` / `LOCKED` |
| `SUSPENDED` | Suspended, sign-in refused | `ACTIVE` / `OFFBOARDED` |
| `LOCKED` | Automatic lock after password attempts reach the threshold | `ACTIVE` / `SUSPENDED` |
| `OFFBOARDED` | Offboarded, terminal state | None |

`LOCKED` and `SUSPENDED` mean different things. The first is triggered by the failed-attempt counter and carries `locked_until`, clearing itself once the duration passes. The second is an administrative action and does not lift on its own. Completing a reset through the forgot-password flow lifts only the automatic lock, not a suspension an administrator applied by hand.

### People attributes

`user_type` takes `EMPLOYEE` / `CONTRACTOR` / `SERVICE` / `GUEST`. There are also nickname, display name, real name, avatar, gender, date of birth, time zone, and hire and departure dates. Display name and real name are maintained separately: console lists take the display name, while assertions and email templates take the real name.

![User directory](../../img/console-users.png))

## User groups

`/identity/groups`, permission code `group:read`.

| Type | Member source | Description |
| --- | --- | --- |
| `STATIC` | Maintained by hand | Members are added and removed one at a time |
| `DYNAMIC` | `rule_expression` | Evaluated as a PBAC rule and recomputed on a `refresh_interval_minutes` cycle (60 by default) |

A member row records its source — `MANUAL` / `RULE` / `SYNC` — plus an optional `expire_at`. When a dynamic group is recomputed, **only members of `RULE` origin are replaced**; manually added and synchronisation-written members are kept, which is what allows the two kinds to coexist.

A group can be a grant subject directly, so granting "by group" needs no intermediate role.

![User groups](../../img/console-groups.png))

## Custom attributes

`/identity/attr-schemas`, permission code `attr:read`.

Attribute definitions are written to `nxi_user_attr_schema`; values live as JSON in the `attributes` column of the user row.

| Configuration | Effect |
| --- | --- |
| `field_type` | `STRING` / `NUMBER` / `BOOLEAN` / `DATE` / `ENUM` / `JSON` |
| `enum_options` | Candidate values for an enum |
| `required` | Validated at create and at update |
| `unique_field` | Unique within the tenant; a conflict refuses the write |
| `masked` | Masked in list and detail views; a masked field never enters the custom claims of a token |
| `editable_by_user` | Whether it may be changed in the personal portal |
| `show_in_profile` / `show_on_register` | Visibility on the portal and on the registration page |
| `validation_regex` | Format validation |

Disabling a field keeps its historical values; they are not cleaned up. Deleting a field makes its key name available for reuse. A custom attribute can be mapped further onto OIDC claims and SAML attributes, see [OIDC and OAuth 2.0](../protocols/oidc.md).

![Custom attributes](../../img/console-attr-schemas.png))

## Registration invitation codes

`/identity/invitations`, permission code `invitation:read`.

Used to invite people selectively while self-registration stays closed. An invitation code carries its target organisation, default roles and validity period. After it is accepted the account enters `PENDING_ACTIVATION` or goes straight to `ACTIVE`, depending on the auto-activate-after-verification setting in the registration configuration.

![Registration invitation codes](../../img/console-invitations.png))

## Password policies

`/identity/password-policies`, permission code `user:read`.

### Validation dimensions

| Dimension | Description |
| --- | --- |
| Length bounds | 8 / 64 by default |
| Four character classes | Uppercase, lowercase, digit, special character (defined as non-alphanumeric); all four required by default |
| Must not contain the username | Checks the username itself and the part before `@` (length ≥ 3) |
| Custom regular expression | Adds one regex constraint |
| Weak-password dictionary | 26 common passwords built in, enabled only when `breach_check_enabled = 1` |
| History reuse | Compared against the last N historical passwords, 5 by default, ceiling 50 |
| Validity period | `expire_days = 0` means it never expires; `warn_before_days` controls the pre-expiry reminder |
| Failed-attempt lock | 5 failures locking for 30 minutes by default |

Resolution order: tenant default policy → any enabled tenant policy → platform default policy → the fallback built into the code. A platform-level policy is read-only for a tenant: it can neither be modified nor deleted.

Three platform policies are seeded by default: `默认` (default), `强安全` (hardened — 12 characters minimum, 90-day validity, lock after 3 attempts) and `等保三级` (classified protection level 3 — 8 characters minimum, 90-day validity, lock after 5 attempts for 15 minutes).

![Password policies](../../img/console-password-policies.png))

### Hash algorithms

The issuing side allows three: `bcrypt` (default, cost 10), `argon2`, and `sm3-pbkdf2` (20000 rounds / 16-byte salt / 32 bytes, with HmacSM3 as the PRF).

Six further algorithms **can only be verified, never issued**, and exist to absorb passwords migrated from other systems: `md5-user-salt`, `sha256-salt`, `sha512-salt`, `pbkdf2-salt`, `pbkdf2-django`, `plain`. Once a user signs in successfully with a legacy hash, the platform transparently recomputes it into the current preferred algorithm inside the same session; a failed recomputation only logs a warning and does not affect the sign-in.

### Bulk import

The list of recognised CSV headers is closed: an unregistered header is treated as a custom attribute key, and if that attribute is not defined, every row of the file fails. The three password-related columns must be supplied explicitly:

| Column | Description |
| --- | --- |
| `initial_password` | A plaintext initial password; it goes through policy validation and sets the forced password change on first sign-in flag |
| `password_hash` | An existing hash value |
| `password_algorithm` | One of the eight algorithms above |
| `password_salt` | An external salt, required by `pbkdf2-salt` |

`initial_password` and `password_hash` are mutually exclusive; a row carrying both fails. The hashed-import path deliberately **skips** policy validation, expiry refresh and history recording, and sets `must_change_password = 0` — the point of a migration is that users keep signing in with their existing password. `plain` is refused outright; a plaintext password belongs in `initial_password`.

When the algorithm and the shape of the hash do not match (declaring `bcrypt` but supplying a bare hexadecimal string, for example), the row is refused, so that a credential which cannot be validated never reaches a production database.

## Related documents

| Topic | Document |
| --- | --- |
| People landing automatically from an external directory | [Directory synchronisation and provisioning](../protocols/provisioning.md) |
| Attributes reaching tokens and assertions | [OIDC and OAuth 2.0](../protocols/oidc.md) |
| Registration form fields and the self-registration switch | [Login page customisation](../brand/login-pages.md) |
