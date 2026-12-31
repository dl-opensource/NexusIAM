# Upstream identity federation

Federated sign-in delegates the authentication step to an external identity system and establishes a platform session once the user returns. The difference from directory sync is set out in [Core concepts](../start/concepts.md): federation answers "who is signing in", sync answers "who is there".

## Supported types

OIDC, OAuth 2.0, SAML 2.0, CAS, DingTalk, Feishu, WeCom, WeChat, QQ, Weibo, GitHub, Google, Microsoft Entra ID.

LDAP is not among them: it is a directory protocol with no browser authorisation flow. When users must sign in with LDAP accounts, the correct path is to configure LDAP as an identity source for account sync and then have them sign in to the platform with the synced account. Saving an upstream identity source of that kind is refused outright with an explanatory Chinese-language message, rather than leaving behind a button that does nothing when clicked.

## Flow

```
The user clicks the upstream button on the sign-in page
  → the platform generates a state and redirects to the upstream authorisation address
  → the user authenticates at the upstream
  → the upstream redirects back to the platform ACS / callback
  → the platform validates the state, the signature and the assertion, and takes the subject identifier and the attributes
  → a user is matched or created according to the account link policy
  → a platform session is established and the user returns to the original target
```

`state` has a validity period, anonymous endpoints are rate limited by source IP, and requests are refused rather than allowed through when Redis is unavailable.

## Account linking

| Policy | Behaviour |
| --- | --- |
| `AUTO_BY_EMAIL` (default) | matches an existing account by email address. When the address is unverified, the domain must be on the trusted domain allow list before automatic linking is allowed |
| `FIRST_LOGIN_MANUAL` | the first sign-in requires the user to claim the link with a platform account; the claim token travels in an HttpOnly Cookie and lasts 600 seconds by default |
| `ADMIN_ONLY` | only links established in advance by an administrator are accepted |
| `FORBIDDEN` | linking is forbidden; sign-in is refused even when a historical link exists |

Link records carry a discriminator column that separates the origin (directory sync / federated sign-in). The two kinds of record share the same primary key space, and without the discriminator the two paths would misread each other's bindings. The unique key includes the tenant, because the same identity provider can return the same subject identifier to different tenants.

## JIT provisioning and refresh

| Setting | Default | Description |
| --- | --- | --- |
| `auto_provision` | on | creates the account automatically on first sign-in |
| `jit_enabled` | on | refreshes managed fields on every sign-in |
| `target_org_id` | — | the organisation new accounts land in |
| `org_landing_mode` | `OFF` | `OFF` / `FIRST_ONLY` / `FOLLOW` / `PRIMARY_ONLY` |
| `org_source_id` | — | which identity source's external department identifier is used to look the organisation up |
| `org_claim_path` | — | the dot path used to read the department out of the returned claims, arrays supported |
| `default_roles` | — | roles granted as soon as the account is created |

The fields that may be refreshed automatically are limited to six: email, mobile, nickname, display name, real name, avatar. **Status, primary organisation, organisation list and user type are not on that whitelist** — otherwise a single sign-in at the upstream could bring a suspended account back to usable state.

`FOLLOW` revokes "any membership that was not resolved this time", so a person who changes department does not stay behind in the old one; the other modes only add. A failed refresh logs a warning and does not block the sign-in.

## Attribute mapping

Configuration is a mapping table of "upstream claim → platform field". The platform-field candidates come from the attribute definitions and the built-in fields; email and mobile accept the common alias spellings. With no mapping configured, the normalised result of each adapter is used.

## Outbound security boundary

Requests to upstream addresses are made server side, so they fall under SSRF constraints:

| Rule | Default |
| --- | --- |
| Allow private-network endpoints | off |
| Even when explicitly opened up | loopback, link-local (including the cloud metadata address) and carrier-grade NAT ranges are still refused unconditionally |
| Connect and read timeout | 5 seconds / 10 seconds |
| Redirect-back address | must hit the allow list |

## How failures are presented

| Situation | Result |
| --- | --- |
| The exchange with the upstream fails | a 502 error page, with copy that says the cause may be a revoked authorisation, an expired credential, or an unavailable upstream |
| Platform-side validation fails | a 400 error page |
| An unexpected exception | a 500 error page, without leaking the original exception content |
| The tenant is suspended | a 403 error page, and no further writes happen |

The current implementation provides neither automatic failover to a backup upstream nor a circuit breaker: when federation fails, showing the user a clear reason is safer than silently switching to another identity source.

## Related documents

| Topic | Document |
| --- | --- |
| Configuration screen | [Applications and single sign-on](../console/sso.md)) |
| SAML upstream details | [SAML 2.0](../protocols/saml.md) |
| Link management | [Applications and single sign-on → Account linking](../console/sso.md)) |
