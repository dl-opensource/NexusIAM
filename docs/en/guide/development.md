# Building from source and local development

## Repository layout

| Directory | Contents |
| --- | --- |
| `server/` | The Spring Boot 3.3 / Java 21 backend |
| `sdk/` | The Java client for the open API |
| `console/` | Console and portal (React 18 + Ant Design 6 + Vite) |
| `docs-site/` | The documentation site |
| `docs/` | Documentation prose and images (browsable directly on GitHub, imported at documentation-site build time) |
| `deploy/` | Compose and Kubernetes manifests, gateway configuration, environment variable templates |

## Environment

| Tool | Version |
| --- | --- |
| JDK | 21 |
| Maven | 3.9+ |
| Node.js | 22.18 or later |
| pnpm | Activated through `corepack`; the repository's `packageManager` field pins the version |
| Docker | Used to bring up the data layer |

The front end must be built with `corepack pnpm`. Running `pnpm` directly against a mismatched local version fails with `ERR_PNPM_UNSUPPORTED_ENGINE`.

## Backend

```bash
cd server
docker compose -f ../deploy/docker-compose-infra.yml up -d
# The database account must be given explicitly: application.yml has no default for
# MYSQL_USER / MYSQL_PASSWORD, and a missing value fails with
# Could not resolve placeholder 'MYSQL_PASSWORD'. The infra stack creates the root account only,
# with the password taken from MYSQL_ROOT_PASSWORD (default nexusiam); it creates no separate application account.
MYSQL_USER=root MYSQL_PASSWORD=nexusiam mvn spring-boot:run
```

```bash
mvn test                                    # the full unit test suite
mvn -Dtest=ClassName test                   # a single class
mvn -Dtest=ClassA,ClassB test               # several classes: commas, not plus signs
```

The toolchain-version and test-selection traps (corepack versus pnpm, the Surefire separator) are in the "Development environment" section of [Troubleshooting](../deploy/troubleshooting.md).

## SDK

```bash
cd sdk && mvn install
```

The contract anti-drift tests check the factory endpoint list, the field names and the model shapes.

## Front end

```bash
cd console
corepack pnpm install
corepack pnpm dev          # proxies to 127.0.0.1:8080 by default
corepack pnpm build
corepack pnpm test
corepack pnpm typecheck
```

The proxy target can be overridden with `NEXUSIAM_BACKEND`. Going through the proxy during development keeps the browser's view same-origin, which also lets the CSRF token Cookie be read normally.

## Documentation site

```bash
cd docs-site
corepack pnpm install
corepack pnpm dev          # port 5174
corepack pnpm build
```

The prose lives in `docs/` at the repository root and is compiled into the artifact through a build-time raw import, so the site and the repository share one copy of the Markdown. The structure and the ordering are defined in `docs-site/src/manifest.ts`.

Three steps to add a documentation page:

1. Write the prose in `docs/<group>/<page>.md`; the level-one heading is the page title.
2. Add a `{ path, title }` entry to the corresponding group in `manifest.ts`.
3. Put images in `docs/img/` and reference them from the prose with the relative path `../img/xxx.png`.

### Interface language

The site's own interface strings (top bar, table of contents, search, footer, prev/next, callout labels, each section of the home page) are collected in `docs-site/src/i18n.ts`. The two locales `zh-CN` and `en-US` are exhaustively typed by `UIStrings`, which means **adding a group or a top-bar item while its string is missing from either locale fails to compile**; the interface never falls back to a half-Chinese, half-English rendering. The locale is stored under `nxi-docs-lang` in `localStorage`, decided from `navigator.language` on the first visit, and defaults to `zh-CN` otherwise.

When you change a piece of interface wording, change that one table; do not write literals inside components. The language of the prose is not decided here.

### Conventions for English content

English versions live in a mirrored directory tree at `docs/en/<group>/<page>.md`, with routes matching the Chinese pages one-to-one:

- **The route carries no language.** `#/start/overview` is that page; the locale decides which file you read, so in-site links, search results and bookmarked addresses are identical in both languages.
- **A page with no mirror is not a gap.** Under the English locale it shows the Chinese original, with a notice at the top of the prose that there is no English version (「暂无英文版本」) and an entry to switch back to Chinese; in the sidebar the item keeps its Chinese title and carries a `ZH` badge — the table of contents does not claim a Chinese article is an English page.
- **Why a mirrored directory rather than an `en:` key in front matter.** `docs/` is rendered directly on GitHub, and either approach must let a single file be read on its own; but front matter would require touching every Chinese article to declare where its translation lives, whereas the mirrored directory adds a file only when a translation exists and leaves the Chinese tree completely untouched.

To add an English page:

1. Translate `docs/<group>/<page>.md` following the structure of the Chinese page, and save it as `docs/en/<group>/<page>.md`. No front matter is needed: `title` and `desc` are still derived from the level-one heading and the first paragraph, and `manifest.ts` does not change either.
2. **Write the relative paths in the prose from the English page's own directory**: a link to an already translated page stays inside the mirror (`../start/concepts.md`, or within the same group simply `compose.md`); a link to a page with no translation yet points into the Chinese tree directly (`../../console/shell.md`). Both forms resolve to the same route without `en/` in the site.
3. Images keep pointing at `../../img/xxx.png`. `docs/img/` is not mirrored; both languages share the same files.
4. Commands, environment variable names, endpoint paths, numeric limits and code samples stay **byte-for-byte identical to the Chinese page**; a `#` comment inside a code block may be translated, the command itself may not. Where the Chinese text explains a reason, the English has to state the same reason in full — no compressing it into one clause.
5. In a callout, write only the marker (`> [!WARNING]`); the label text is rendered by the site according to the locale, so do not retranslate the word "warning" into the prose.
6. Align terminology with the product's own English strings: the console's built-in entries are the `en-US` rows in `server/src/main/resources/db/schema/09_seed_reference.sql`, and product-level English wording is in `README.md`. Do not invent a second name for the same concept in the documentation (tenant / service account / delegation / audit chain / signing key / policy).

Translation progress is not a hand-maintained number: `content.ts` computes the translated page count from whether the mirrored file exists, and both the notice bar and the tooltip on the language switch use that value.

## Pre-commit checks

```bash
cd server && mvn -q test
cd ../sdk && mvn -q test
cd ../console && corepack pnpm typecheck && corepack pnpm test && corepack pnpm build
cd ../docs-site && corepack pnpm build
```

The same checks run automatically on every push to `main` and on every Pull Request through `.github/workflows/ci.yml`. That workflow additionally validates the installer script syntax, parses every Compose and Kubernetes manifest, and confirms that each key the installer rewrites with `sed` still exists in `deploy/.env.example` — when a template is renamed and the script is not updated, `sed` fails to match silently, and that only becomes visible on a deployed instance.

Every task runs offline: the backend and the SDK use an H2 in-memory database, and the front end does not contact the backend, so no database instance, no Redis and no credentials are required.

## Conventions

| Item | Convention |
| --- | --- |
| Schema changes | Edit `server/src/main/resources/db/schema/*.sql`, always with `IF NOT EXISTS`; new columns are added to existing databases automatically by the bootstrap |
| Do not introduce a migration framework | The schema scripts are the single source of truth for the expected structure |
| A new console route | Register its permission code at the same time and bind it to a built-in role or to the platform administrator, otherwise nobody can see it once published |
| Tenant isolation | Every new query carries its own `tenant_id` condition; there is no global interceptor to fall back on |
| Comment style | Technical written language, explaining **why** it is implemented this way; do not restate what the code does, and do not record the change history |

## Publishing images

Image publication is done by `.github/workflows/release.yml`, and **you do not need Docker installed locally**. Pushing an annotated tag triggers it, and one run does four things: build multi-architecture images, push them to Docker Hub, confirm they are anonymously pullable, and open a GitHub Release.

```bash
# Take the next version after the newest published tag (v1.0.6 is published, so the example is v1.0.7).
# Creating the tag and pushing it must name the same version: pushing a tag that already exists makes
# git return Everything up-to-date, no tag push event is produced, the release workflow does not run,
# and the new version is silently never published, with no error at all.
git tag -a v1.0.7 -m "NexusIAM 1.0.7"
git push origin v1.0.7
```

The tag is pushed to `origin`, which is the GitHub open-source repository — the only workflow host and the only source of truth. This repository no longer maintains any private mirror registry, and there is no "push the private chain first, then sync to the public one" step.

The `release` job runs only on a tag event. Running the workflow manually is the image-rebuild channel (an image deleted by mistake, a push that was interrupted); it creates no Release and does not constitute a new version publication.

There is a single publication target, and the component names are `nexusiam-<component>`:

| Registry | Address | Credentials |
| --- | --- | --- |
| Docker Hub | `devloom0/nexusiam-{server,console,docs}` | Two repository Secrets |

### Release sequence

A release goes through this order; skipping any step leaves an inconsistent state:

1. Change the version numbers (all six places in the table below).
2. Archive the `[Unreleased]` section of `CHANGELOG.md` into an `[X.Y.Z]` section — the `release` job uses it directly as the GitHub Release body, and without the section it degrades to an auto-generated one.
3. Open a PR into `main`. **For a PR from an external contributor, approve and wait for the Actions workflow run to go green before merging**: GitHub does not run CI automatically for a fork PR from a first-time contributor, so the run sits in a pending-approval state with 0 jobs, and merging at that point means no machine check at all. Administrator privileges can bypass branch protection, but that is an emergency opening, not the ordinary merge path.
4. Create the annotated tag and push it: `git tag -a vX.Y.Z -m "NexusIAM X.Y.Z" && git push origin vX.Y.Z`.
5. Wait for all six pipeline jobs to go green, paying particular attention to `verify`.
6. When there are documentation or site changes, pull the new docs image on the deployment host and recreate the container (see "Rolling the documentation site out").

| Where the version appears | Key |
| --- | --- |
| `server/pom.xml`, `sdk/pom.xml` | `<version>` |
| `console/package.json`, `docs-site/package.json` | `"version"` |
| `deploy/k8s/30-server.yaml`, `40-console-gateway.yaml` | `app.kubernetes.io/version` and `image:` |
| `.github/workflows/release.yml` | The `default` of `workflow_dispatch` (the pre-filled value for a manual rebuild) |
| Example tags in `README.md`, `docs/deploy/*.md` | Syncing is advisable, otherwise the examples point at the old version |

`pnpm-lock.yaml` needs no change: lockfile v9 does not record the project's own version, so editing `package.json` does not make `--frozen-lockfile` fail.

### Four things not to do

| Behaviour | Consequence |
| --- | --- |
| Publishing a new version through `workflow_dispatch` | It only rebuilds images: no Release is created and no publication happens. The installer decides "the most recent release" from the Release, so without one users still get the previous configuration |
| Overwriting or re-tagging a published numeric tag | A `1.0.4` that is already out cannot be pointed at another commit. Moving the image tag makes users who pinned that version pull an artifact that does not match the tag. To ship something new, increment forward |
| `docker build` + `docker push` on your own machine | Pushing needs a direct connection to `auth.docker.io` and `registry-1.docker.io`, which is commonly unreachable from networks in mainland China; a mirror accelerator helps with pulls only, never with pushes. The whole chain is designed to run in CI, so Docker is not needed locally |
| Merging an external PR by using administrator rights to skip the checks | When a first-time contributor's CI is still pending approval, merging discards that run and marks it failed, and afterwards nothing shows that it never ran. Approve, wait for green, then merge. Once `enforce_admins` is turned off, this rule is enforced only by discipline, and discipline fails when you are in a hurry |

### Before the first release

In the repository, Settings → Secrets and variables → Actions → add two entries:

| Secret | Value |
| --- | --- |
| `DOCKERHUB_USERNAME` | The publishing account or organisation name, currently `devloom0` |
| `DOCKERHUB_TOKEN` | An Access Token generated on the Security page of the Docker Hub account, with Read & Write permission |

If either is missing, the pipeline fails at the prepare stage with a message; it does not skip the push silently. Do not substitute an account password for an Access Token: a leaked password cannot be revoked on its own, and it stops working once the account has 2FA enabled.

If you would rather publish under the product name than under a personal username, create an Organization on Docker Hub, then change the default prefix in the workflow's `DOCKERHUB_REPO`, in `deploy/.env.example` and in `deploy/install.sh` together so the three agree.

### The one thing to confirm after publishing

A successful push is not the same as a public pull. If the Docker Hub repository was created as private, `docker pull` returns `unauthorized` while the build log looks perfectly normal.

The `verify` job queries Docker Hub's public metadata endpoint (a 200 from `hub.docker.com/v2/repositories/<ns>/<repo>/tags/<ver>` means it is anonymously visible), and it runs only after all three builds finish. When this step fails while every build succeeded, check the visibility on the Docker Hub repository page instead of rerunning the builds.

### Version tag rules

The image tag corresponds to the git tag with the leading `v` removed, and every release advances `latest` at the same time. A pre-release version containing `-` gets only the version-number tag: it neither sets nor moves `latest`, so that pulling by `latest` cannot fetch a test build; the corresponding GitHub Release carries the `--prerelease` flag, which is why `/releases/latest` still points at the newest stable version.

Version-number validation allows digits, letters, dots and hyphens, and rejects every other character — the value goes straight into an image tag, so it must not contain a slash or whitespace.

### The contract with the installer script

Without `--version`, `deploy/install.sh` resolves "the most recent release" in the order `releases/latest` then the first entry of the tag list, downloads the compose files and the `.env` template from that tag, and pulls the `latest` images. That implies two contracts that must be honoured:

1. A release tag must really correspond to a usable image build. If the tag is pushed but the build fails, `latest` is still the previous artifact while the deployment files already point at the new tag — confirm `verify` passed before telling anyone the version is usable.
2. Do not delete or rewrite a published Release. It is what the installer uses to decide what is "latest".

### Pre-release checklist

| Item | Check |
| --- | --- |
| Version number | `server/pom.xml`, `sdk/pom.xml`, `console/package.json` and `docs-site/package.json` agree with the tag |
| CHANGELOG | `[Unreleased]` is archived as this version's section; the `release` job uses it directly as the release notes |
| Kubernetes manifests | `app.kubernetes.io/version` under `deploy/k8s/` is in step with the image tag (the manifests deliberately pin numeric tags and do not use `latest`) |
| Secrets | `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN` are still valid; after an Access Token expires, the prepare stage fails outright |

### Rolling the documentation site out

Changes under `docs/` and `docs-site/` become visible externally only once they are built into the docs image, so a documentation change also requires a release. After publishing, run this on the deployment host:

```bash
docker compose --profile docs pull docs
docker compose --profile docs up -d docs
```

To confirm the live site is on the new version, fetch the bundle filename referenced by the home page and compare it with your local `docs-site/dist`; or search directly for a heading string that only exists in the new version.

## Related documents

| Topic | Document |
| --- | --- |
| Process and standards | [Contributing](../guide/contributing.md) |
| Architecture | [System architecture](../start/architecture.md) |
| Deployment and upgrades | [Installer script deployment](../deploy/install-script.md) |
