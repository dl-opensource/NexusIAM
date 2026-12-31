# OIDC and OAuth 2.0

## Endpoints

Every address is relative to the issuer. The issuer comes from `NEXUSIAM_ISSUER`; when that is unset it takes `NEXUSIAM_BASE_URL` with the trailing slash removed.

| Endpoint | Path |
| --- | --- |
| Discovery document | `/.well-known/openid-configuration` |
| OAuth metadata | `/.well-known/oauth-authorization-server` |
| Authorize | `/oauth2/authorize` |
| Token | `/oauth2/token` |
| User info | `/userinfo` |
| JSON Web Key Set | `/oauth2/jwks` |
| Introspection | `/oauth2/introspect` |
| Revocation | `/oauth2/revoke` |
| Device authorization | `/oauth2/device_authorization` |
| Device verification | `/oauth2/device_verification` |
| Consent page | `/oauth2/consent` |
| RP-initiated logout | `/connect/logout` |

Under multi-tenancy the same set of endpoints returns a different issuer and key set depending on the tenant of the request — see [multi-tenant isolation](../../security/model.md).

## Grant types

| Grant | Supported | Factory default |
| --- | --- | --- |
| `authorization_code` | Yes | Yes (except for machine-only protocols) |
| `refresh_token` | Yes | Yes |
| `client_credentials` | Yes | `API` protocol applications only |
| `device_code` | Yes | No, must be enabled explicitly |
| `token_exchange` (RFC 8693) | Yes | No, must be enabled explicitly |
| `password` | No | — |
| `jwt-bearer` (RFC 7523) | No | — |

Excluding `password` and `jwt-bearer` is not an omission: the former was removed from the authorization server framework as of 1.0 and it exposes credentials to every integrating party; the latter has no implementation and its semantics overlap with the platform's own delegation mechanism.

The device flow is enabled by choosing the "restricted-input device" application template; token exchange has to be declared explicitly in the application's grant list.

## Client authentication

Only three methods are accepted: `client_secret_basic`, `client_secret_post`, and `none` (public clients). `none` must not be mixed with the others, and the combination of a public client with `client_credentials` is rejected outright.

## PKCE

Always enforced for public clients. Off by default for confidential clients, and can be enabled explicitly. The console's own client enforces PKCE.

## Callback addresses

When a client is registered with the authorization server, addresses are **compared as exact full strings**; entries containing the wildcard `*.` are stripped rather than silently accepted. Therefore:

- `https://app.example.com/*` does not match `https://app.example.com/cb` — write the full path.
- If the authorization code grant is declared but no usable concrete callback address exists, saving fails at that point instead of waiting for the problem to surface at sign-in time.

Logout redirect addresses are matched exactly as well.

## Token lifetime

| Token | Default | Configurable range | Configuration key |
| --- | --- | --- | --- |
| Authorization code | 300 seconds | 30–600 | `authorizationCodeTtlSeconds` |
| Access token | 3600 seconds | 60–86400 | `accessTokenTtlSeconds` |
| Refresh token | 7 days | 600–90 days | `refreshTokenTtlSeconds` |
| Device code | 600 seconds | 60–3600 | `deviceCodeTtlSeconds` |
| JWT direct issue | 3600 seconds | 60–86400 | `jwtTtlSeconds` |

A refresh token **rotates on every use**. Replaying an old token does not trigger "revoke the whole token family" — that detection is not implemented; the old value simply fails validation because it has already been replaced.

## Scopes and claims

Default scope: `openid profile email phone`. `openid` is added automatically when the protocol is `OIDC` or `OAUTH2_PROXY`, and `offline_access` is added automatically when refresh token capability is declared.

The consent page provides a Chinese description for every scope; an unknown scope falls back to the default wording, and the items the platform always discloses are marked separately.

### Claims issued by default

16 claims are issued by default and cannot be turned off per application:

`sub`, `uuid`, `preferred_username`, `name`, `email`, `phone_number`, `picture`, `locale`, `tenant_id`, `tenant_code`, `principal_type`, `roles`, `groups`, `org_ids`, `act`, `delegation_id`

Of these, `preferred_username`, `name`, `picture` and `locale` require `profile`, `email` requires `email`, and `phone_number` requires `phone`: a client granted only `openid` receives none of those six, and the id_token, the access_token and `/userinfo` share the same check. `act` and `delegation_id` appear only in delegation scenarios, where an impersonated subject exists. The remaining eight are not scope-bound.

Per application you can additionally attach built-in claims (such as `real_name`, `employee_no`, `job_title`, `primary_org_name`, `permissions`) and tenant custom attributes. `permissions` can only be configured on the access token. Attaching a name that collides with a protocol-reserved claim overwrites the protocol value, and the interface points this out among the candidates.

Where `sub` takes its value can be configured as the user primary key, the `uuid`, or the email address, for compatibility with the user identifier already used by an existing system.

## Application configuration example

```json
{
  "grantTypes": ["authorization_code", "refresh_token"],
  "scopes": ["openid", "profile", "email"],
  "clientAuthenticationMethods": ["client_secret_basic"],
  "accessTokenTtlSeconds": 1800,
  "refreshTokenTtlSeconds": 2592000,
  "requireProofKey": true,
  "requireAuthorizationConsent": true,
  "accessTokenExtraClaims": ["permissions"],
  "idTokenExtraClaims": ["employee_no"]
}
```

The configuration is written into the application's protocol parameters column and synchronised by the registrar into the client registration record on the authorization server. Suspending or archiving an application revokes the registration in step, and re-enabling it registers the client again.

## Token governance

Issued tokens enter a ledger that can be searched by application, subject, scope and status, and supports revocation plus plaintext viewing (the latter needs a separate permission bit and can be switched off entirely). `/userinfo` validates by default whether a token has been revoked, and that check depends on the database: if the lookup fails the request is **denied rather than allowed through**.

## Not enabled and limited capabilities

| Capability | Status |
| --- | --- |
| Dynamic client registration (RFC 7591) | Not advertised by the endpoints |
| PAR, DPoP, JAR, CIBA, RAR | Not provided by the current implementation |
| Family revocation on refresh token replay | Not implemented |
| Immediate revocation of an already issued JWT | Partially supported: introspection and `/userinfo` honour revocation (see the previous section), but a Bearer JWT that a third-party resource server verifies offline against the JWK is not controlled — it only stops working when the token expires naturally, see the [security model](../../security/model.md) |

## Related documents

| Topic | Document |
| --- | --- |
| How applications and clients relate | [Applications and single sign-on](../../console/sso.md) |
| Single logout | [Authentication security](../../console/security.md) |
