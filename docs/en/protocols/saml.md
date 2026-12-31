# SAML 2.0

The platform holds two roles at the same time: it is the identity provider (IdP) for downstream applications, and it is the service provider (SP) when sign-in is delegated to an upstream identity system.

## As an identity provider

### Endpoints

| Purpose | Path |
| --- | --- |
| Metadata | `GET /saml2/metadata`, `GET /saml2/{tenantCode}/metadata` |
| Single sign-on (Redirect) | `GET /saml2/sso`, `GET /saml2/{tenantCode}/sso` |
| Single sign-on (POST) | `POST /saml2/sso`, `POST /saml2/{tenantCode}/sso` |
| IdP-initiated | `GET /saml2/sso/initiate/{appCode}` and the tenant variants |
| Single logout | `GET|POST /saml2/slo` and the tenant variants |

The metadata media type is `application/samlmetadata+xml` and the response header is `Cache-Control: no-store`. When no usable signing key exists the endpoint returns 503 and the error page states outright that a signing key has to be generated and activated first.

The entity identifier is derived as `{base}/saml2[/{tenantCode}]`. **The issuer written into the metadata has to match the URL used to fetch that metadata exactly**, otherwise the upstream rejects the assertion for an audience mismatch, and the error is usually nothing more than `Invalid audience`, which is hard to trace back to the cause.

### Signing and encryption

| Item | Support |
| --- | --- |
| Signature algorithms | RSA-SHA256 / SHA384 / SHA512, ECDSA-SHA256 / SHA384 |
| Digest algorithms | SHA-256 / SHA-384 / SHA-512 |
| Canonicalization | Issuance always uses Exclusive XML Canonicalization (for both SignedInfo and the reference transform); the verification whitelist additionally admits Exclusive XML Canonicalization with comments, c14n 1.0 and c14n 1.0 with comments, so that older IdPs still on c14n 1.0 are let through |
| SHA-1 family | Not accepted, excluded on both the issuance and the verification side |
| Assertion encryption | Element level, content algorithm AES-256-CBC, key transport RSA-OAEP |
| Artifact binding | Not supported |

Each SAML application configures separately whether to sign the assertion, whether to sign the response, whether to encrypt the assertion, and whether to require the peer to sign authentication requests. The defaults are: sign the assertion, do not sign the response, do not encrypt, do not require a signed request.

### Assertion content

NameID supports four formats:

| Format | Value |
| --- | --- |
| `unspecified` | the username |
| `emailAddress` | the email address; issuance is refused when it is missing |
| `persistent` | a stable identifier derived from "tenant + user + SP entity" |
| `transient` | a one-time random value |

The semantics of attribute mapping are "IAM field → SAML attribute name". Sixteen fields can be mapped: username, display name, email, phone, avatar, locale, user identifier, tenant identifier, tenant code, principal type, organisation name, organisation list, user groups, roles, the time of this sign-in, and whether multi-factor authentication has been completed. On top of these, the `attr.` prefix reads extension attributes. Of the sixteen, "the time of this sign-in" is taken from the moment the session was established, not from the previous login, and it is formatted as UTC with `yyyy-MM-dd'T'HH:mm:ss'Z'` — that is not the same timezone as the local time stored in the database.

When no mapping is configured, six attributes are released by default: username, email, display name, phone, organisation name, roles.

## As a service provider (against an upstream IdP)

### Endpoints

| Purpose | Path |
| --- | --- |
| Assertion Consumer Service (ACS) | `POST /sso/upstream/{tenantCode}/{code}/callback` |
| Own metadata | `GET /sso/upstream/{tenantCode}/{code}/saml/metadata` |

The ACS is the single source of derivation: the SP entity identifier is the ACS with the suffix removed, and the metadata address is that identifier with the suffix added back. Deriving the three paths independently diverges whenever the issuer and the base-url are configured differently, and the symptom is "sign-in at the upstream succeeded, the assertion was rejected".

### Configuration

| Field | Description |
| --- | --- |
| `idpEntityId` | the upstream entity identifier |
| `idpSsoUrl` | the upstream SSO address |
| `idpSloUrl` | the upstream logout address |
| `idpMetadataXml` / `metadataUrl` | the metadata source, one of the two |
| `idpCertificate` | the certificate used for signature verification |
| `authnRequestBinding` | `REDIRECT` (default) or `POST` |
| `signAuthnRequest` | whether to sign the authentication request, off by default |
| `signingKeyId` | which signing key to use |
| `nameIdFormat` | the required NameID format |
| `forceAuthn` / `gateway` | force re-authentication; pass the user straight through when already signed in |

When authentication requests are signed, the position of the signature diverges by binding: the POST binding embeds the signature, the Redirect binding uses a detached signature in the query string. The `AuthnRequestsSigned` value in the own metadata and the question of whether requests are actually signed are read from the same parsed result, so a metadata declaration cannot contradict the behaviour. An upstream that pre-registered against the metadata therefore needs no re-registration when signing is switched on.

### Current scope

| Capability | Status |
| --- | --- |
| Consume upstream HTTP-POST assertions | Supported |
| Upstream IdP-initiated (IdP-Initiated) | Not supported |
| Inbound encrypted assertions | Not supported |
| Artifact binding | Not supported |

## Protection details

The RelayState ceiling is enforced in two places and differs by direction. When the platform acts as the SP and generates an AuthnRequest, a one-time state longer than 80 bytes fails on the spot instead of being dropped silently — an over-long value can only be a concatenation mistake. When it acts as the IdP, the ceiling is 512 bytes counted as UTF-8, and it covers both the RelayState carried by an inbound request and the `defaultRelayState` configured on the SP application; exceeding it returns RequestDenied. Compressed requests have a decompression-bomb ceiling, metadata parsing has a size ceiling, and the clock-skew tolerance is 300 seconds. Anonymous endpoints are rate limited by source IP, and requests are refused when Redis is unavailable.

## Related documents

| Topic | Document |
| --- | --- |
| Application-side registration screen | [Applications and single sign-on](../console/sso.md)) |
| JIT and account linking | [Upstream identity federation](../protocols/federation.md) |
