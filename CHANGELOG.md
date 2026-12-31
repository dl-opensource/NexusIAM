# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[semantic versioning](https://semver.org/). Image tags mirror the git ref
without its leading `v`, and every stable release also moves `latest`.

## [Unreleased]

## [1.0.6] - 2026-12-31

Documentation release. The server and console are functionally identical to 1.0.5
apart from version metadata; only `nexusiam-docs` needs to be pulled again.

### Added
- English translations for all 42 documentation pages (previously 6). The site now
  renders the complete set in both languages, and the build emits 85 static pages
  instead of 49, so every English page has its own crawlable URL with canonical,
  hreflang and JSON-LD.

### Changed
- English pages that had to fall back to the Chinese tree for links now resolve
  inside `docs/en/` (35 links). Per the convention in `docs/guide/development.md`,
  a link stays in the mirror only once the target has been translated; the sidebar
  language badge disappears for the same reason.
- Deployment instructions no longer tell people to build from source. Three places
  (`deploy` compose guide, both quickstarts, both READMEs) ran
  `docker compose up -d --build` even though the images are published and anonymously
  pullable, which forces a Maven and npm download on the one network where that most
  often fails. They now run `pull` followed by `up -d`.

### Fixed
- Documented a trap that the compose file itself creates: `server`, `console` and
  `docs` each carry both `image:` and `build:`, so when the image is absent locally a
  bare `docker compose up -d` neither fails nor pulls — it silently builds from source
  and produces an image carrying the official tag with locally compiled contents,
  which every later `up -d` without a `pull` keeps reusing. The guide now states the
  check (`RepoDigests` containing `@sha256:`).
## [1.0.5] - 2026-12-31

Deployment ergonomics release: the server and console images are functionally
identical to 1.0.3/1.0.4 apart from one additional startup warning. What changes
is how the platform is installed, exposed and discovered.

### Changed
- **The gateway now binds `0.0.0.0` by default** (`HTTP_BIND`), so a fresh install
  is reachable without standing up a reverse proxy first. The container only does
  `listen 80`, therefore this leg is plain HTTP and TLS placement is now explicitly
  the operator's decision: terminate HTTPS at a load balancer and forward to
  `HTTP_PORT`, or enable the commented 443 server block in
  `deploy/nginx/nexusiam.conf` (mapping 443 as well). `--bind-loopback` restores the
  previous behaviour; `--bind-public` remains as a no-op so published commands keep
  working. The backend debug port `SERVER_PORT` stays bound to `127.0.0.1` and has no
  switch. Because `install.sh` and `docker-compose.yml` are fetched per release tag,
  re-running the installer is enough to pick this up — no image change is required.
- Since the instance is publicly reachable from first boot, the factory password
  `Nexusiam@2026` is attemptable from the network until it is rotated; whoever signs
  in first takes over the `admin` account. The forced first-login change is now a
  required step rather than optional hardening, and bootstrap logs a warning saying so.
  Installations created by `install.sh` are unaffected (it generates a random password).
- Documentation site is now crawlable. The build emits one static HTML file per
  documentation page under its real path (`/<route>/`, English under `/en/<route>/`),
  rendered through the same `renderDoc` the runtime uses, so indexed content cannot
  drift from displayed content. Routing is path-first and still resolves the
  previously published `#/route` links. Language moved from `localStorage` only into
  the URL, which is what finally gives the English documentation a fetchable address.
- `docs/start/quickstart.md` and the demo section of the installer guide now publish
  the demo credential convention instead of pointing at operator configuration, and
  drop the claim that demo data is purged periodically — no such mechanism exists, and
  the audit chain deliberately has no retention window.

### Added
- Helm chart under `deploy/helm/nexusiam` (26 files: `values.schema.json`, network
  policy, PDB, HPA, ingress).
- Same-host multi-instance deployment: `NEXUSIAM_INSTANCE` drives the compose project
  and container name prefixes, with `--instance` and `--http-port` / `--server-port` /
  `--docs-port`. Volumes and networks isolate by project name automatically;
  `BOOTSTRAP_CONSOLE_CLIENT_ID` is an OIDC client id and must not be renamed.
- `install.sh --local` for air-gapped or proxy-restricted hosts: it takes compose and
  nginx files from the source checkout instead of downloading them, and no longer
  depends on `raw.githubusercontent.com` reachability. Release-tag resolution now reads
  only the published releases endpoint; the previous `/tags` fallback could return an
  older tag.
- English documentation for the six entry pages, plus a language switcher and a live
  demo entry on the documentation site.
- `robots.txt`, `sitemap.xml` with hreflang alternates, per-page canonical, Open Graph
  and Twitter metadata, and `TechArticle` / `BreadcrumbList` JSON-LD on every page.
- Maintainer release runbook in `docs/guide/development.md`: the six-step order, the
  full version-file table, and three prohibitions.

### Fixed
- `verify` in the release workflow ran alongside `build` instead of after it, so it
  queried tags before they were pushed and always failed.
- Installer self-check aborted after the first failed line under `pipefail`, and a
  `|| echo 000` fallback produced the string `000000`; both now degrade per assertion.
- Documentation site table-of-contents anchors did not scroll when the route path and
  body were unchanged; the anchor now comes from the router and is a dependency of the
  scroll effect.
## [1.0.4] - 2026-12-31

Documentation and documentation-site release. The server and console are
functionally identical to 1.0.3 apart from version metadata.

### Changed
- Documentation site design system consolidated: every font-size and spacing
  literal replaced by scale tokens (25 type steps and 33 spacing steps reduced to
  a single scale each), plus a motion layer with scroll reveal, staggered hero
  entrance and state transitions that degrade to static under
  `prefers-reduced-motion`. Hero recomposed to remove the dead band; the install
  command box now scrolls with an edge fade and confirms copying.
- `index.html` gained `og:image`, Twitter card metadata and `theme-color`, with a
  generated 1200x630 preview image.
- About thirty documentation statements corrected against the implementation,
  including the Open API catalog paths, the `REQUIRE_MFA` auto-action semantics,
  the default claim tiers in the OIDC page, the issuer derivation (it comes from
  configuration, not proxy headers) and the leading-dot cookie domain behaviour.
- `troubleshooting.md` rewritten around symptom, cause, confirmation and fix,
  with silent failures listed first.

### Fixed
- On-page table of contents clicks did not scroll: the anchor was read from the
  raw `location.hash` while links are percent-encoded, and the scroll effect did
  not depend on the anchor, so switching headings within one page never re-ran.
- The `figure` user-agent margin was never reset, causing horizontal overflow
  below 420px and inset screenshots.

## [1.0.3] - 2026-12-31

### Added
- Optional demo dataset (`--with-demo`, `BOOTSTRAP_DEMO_DATA`): six organizations,
  six users, a static and a rule-driven user group, and two applications, so an
  evaluation install is not an empty console. Demo passwords are randomly
  generated with no factory default, one-time credentials are never seeded, and
  seeding is idempotent and non-fatal by design.
- Installer pre-flight checks (port conflicts, disk, memory, CPU architecture)
  and an `install.sh --check` mode that verifies gateway reachability, discovery
  document issuer, JWKS availability and management-endpoint exposure.
- `.github/dependabot.yml` for Maven, npm and Actions, with dependency alerts and
  automated security fixes enabled on the repository.
- `.github/CODEOWNERS` mapping the security-boundary packages.

### Tests
- Backend suite grows to 3053 tests; the new `DemoDataBootstrapTest` pins the
  no-op-when-disabled, no-factory-password, idempotent-rerun and
  failure-does-not-propagate guarantees.

## [1.0.2] - 2026-12-31

### Added
- A CI workflow (`.github/workflows/ci.yml`) running the backend and SDK suites,
  the console and documentation typecheck/test/build, installer syntax, every
  Compose and Kubernetes manifest, and a check that each key the installer
  rewrites is still present in `deploy/.env.example`. The suites are offline:
  3046 backend tests, 72 SDK tests and 45 console tests in about 90 seconds.
- The installer keeps a copy of itself in the install directory, so the upgrade
  command documented at the end of an install is actually runnable.

### Fixed
- The release job created a GitHub Release through `gh`, whose tag lookup exits
  non-zero on a repository with no releases yet; the step failed on the very
  first publication although the images had already been pushed and verified.
  It now calls the REST API directly and is idempotent on reruns.
- Kubernetes manifests carried a stale version label after the 1.0.1 bump.

## [1.0.1] - 2026-12-30

Deployment correctness release. The server and the console are functionally
identical to 1.0.0 apart from their version metadata.

### Added
- `deploy/install.sh` resolves the newest published release on its own, so a
  first install needs no version number. It queries the repository's latest
  GitHub Release, falls back to the newest tag, and downloads the Compose files
  from that same ref, keeping configuration and images from one release. The
  installer now leaves a copy of itself in the install directory, so upgrading
  is rerunning the same command instead of downloading again.
- The release workflow now opens a GitHub Release from the matching `CHANGELOG`
  section on tag push, and marks pre-release versions as such.

### Changed
- Published images default to the `latest` tag across `.env.example`,
  `docker-compose.yml` and the installer; pinning stays available through
  `--version`.
- Documentation and both READMEs stopped pinning deployment files to a
  `v1.0.0` raw URL, which silently served a stale installer and template after
  every release.
- Image publishing is Docker Hub only. GitHub Packages was dropped as a second
  target: it required a token for anonymous pulls, doubled the retention surface
  and asked users to configure one more thing without giving them anything.

### Fixed
- `docker-compose.yml` fallback image references pointed at
  `nexusiam/{server,console,docs}`, a namespace that was never published.
  Running Compose without a `.env` failed to pull instead of starting.
- Kubernetes manifests carried the same unpublished namespace and now reference
  `devloom0/nexusiam-*`, deliberately pinned rather than `latest`, because
  `imagePullPolicy: IfNotPresent` would keep serving a stale node cache.
- The release workflow rejected any version containing `-` before it reached the
  rule that withholds `latest` from pre-releases, so that rule was unreachable
  and a pre-release build would have moved `latest` had it ever been accepted.
- `CHANGELOG` entries for signed SAML `AuthnRequest`, bulk password-hash import
  and the antd 6 console upgrade were filed under Unreleased although they shipped
  in 1.0.0, understating what the first release contains.

## [1.0.0] - 2026-12-30

Initial public release: the full identity platform under Apache-2.0 — multi-tenancy
with enforced quotas, OIDC/OAuth2, SAML, CAS and SCIM, thirteen upstream federation
adapters, policy authorisation with just-in-time elevation, the append-only audit
chain, non-human identity governance, tenant-level branding and theming, the admin
console and the self-service portal, plus the documentation site, the container
deployment stack and the Java SDK.

### Added
- Signed SAML `AuthnRequest` for upstream federation, opt-in per identity
  provider, with the SP metadata flag kept in sync.
- Bulk import of existing password hashes during user CSV import, so accounts
  can migrate from another identity platform without a password reset.
- Offline invariant tests for permission-code matching, tenant path handling
  and navigation permission filtering.
- Console on antd 6, with the deprecated `List` component migrated to `Listy`.
- Built-in theme presets configured through tenant brand settings rather than a
  per-operator local preference.
- Anonymous portal first load reduced by roughly 60% by splitting the console
  shell out of the entry chunk.

### Fixed
- Semantic colour surfaces derived from a dark brand colour produced muddy
  backgrounds; the surface ramp is now derived from a normalised seed.
- Sidebar selected-item contrast was measured against the panel background
  instead of the selected background.
- Selected theme preset was dropped on save because the field was not
  registered with the form.
- Full-page redirects to console routes under `/sso/*` lost the tenant path
  prefix.
- Cookie domain with a leading dot caused every sign-in to fail.
