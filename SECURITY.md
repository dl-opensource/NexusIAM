# Security policy

## Reporting a vulnerability

Report security issues privately to **opensource@devloom.cn**.

Do not open a public issue, pull request or discussion for a suspected
vulnerability.

Include:
- affected version or commit;
- component and endpoint;
- reproduction steps or a proof of concept;
- impact as you understand it, and any preconditions.

Encrypt sensitive details if needed and say so in your first message; a key
can be arranged on request.

## What to expect

- Acknowledgement within 5 business days.
- An assessment and a severity rating after triage.
- A fix or a documented mitigation, then a coordinated disclosure date agreed
  with you.

We credit reporters in the release notes unless you ask to remain anonymous.

## Scope

In scope: authentication and session handling, token issuance and validation,
tenant isolation, authorisation decisions, provisioning endpoints, injection
and SSRF, and cryptographic handling.

Out of scope: findings that require an already-compromised administrator
account, denial of service by volumetric flooding, missing hardening headers
with no demonstrable impact, and issues in third-party dependencies with no
exploitable path through this product. Report dependency issues upstream as
well.

## Supported versions

Only the latest released minor version receives security fixes.

## Deployment notes

Several shipped defaults are unsafe for production and are marked
`【必须修改】` in `deploy/.env.example`:

- `NEXUSIAM_MASTER_KEY` — if left empty a random key is generated into the
  data volume. Losing that volume, or running replicas with different keys,
  makes previously encrypted data permanently unreadable.
- `NEXUSIAM_BASE_URL`, `FRONTEND_LOGIN_URL`, `FRONTEND_CONSOLE_URL` — must
  match the origin users actually reach.
- `SESSION_COOKIE_SECURE` — must be `true` once TLS is terminated upstream.
- `CORS_ALLOWED_ORIGINS` — never `*`. The implementation allows credentials,
  so `*` would let any site call the API with a user's session cookie.
- `BOOTSTRAP_ADMIN_PASSWORD` — published default; change it.

`customJs`, `customHeadHtml` and custom HTML fragments stored in login-page
configuration are never executed. Only `customCss` is applied. Forward auth
fails closed.
