# Contributing

## Before you start

For anything beyond a small fix, open an issue first and describe the problem
you want to solve. This avoids work that cannot be merged.

Security issues must not be reported publicly. See [SECURITY.md](SECURITY.md).

## Development setup

Requirements: JDK 21, Node.js 22.18 or later, pnpm 10 activated through
corepack. Maven does not need installing: `server/` and `sdk/` each carry a
Maven Wrapper (`./mvnw`, pinned to Maven 3.9.9).

```bash
cd server && ./mvnw test
cd sdk && ./mvnw test
cd console && corepack enable && corepack pnpm install && corepack pnpm test
```

All suites run offline. Do not introduce a test that needs a live MySQL,
Redis or network access; the harness provides an embedded database and
in-memory cache templates for that reason.

## Change requirements

A pull request must:

1. Pass `./mvnw test` in `server/` and `sdk/`, and `corepack pnpm test` plus
   `corepack pnpm exec tsc --noEmit` in `console/`.
2. Include tests for new behaviour and for any bug it fixes.
3. Leave existing assertions intact. If an assertion must change, explain why
   in the description.
4. Keep the schema scripts and the bootstrap seeding consistent. Any schema
   change must work on both an empty database and an existing one; add the
   column through `SchemaBootstrap` rather than requiring manual DDL.
5. Register a permission code for every new console route and bind it to the
   appropriate built-in role, following `BuiltInCatalog`.
6. Not weaken a security boundary. Tenant isolation is enforced per query,
   not by a global interceptor; new queries must filter by tenant explicitly.

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `main` and on every pull
request: `./mvnw test` in `server/` and `sdk/`, then `typecheck`, `test` and
production `build` in `console/` and `docs-site/`. A final job checks
`bash -n deploy/install.sh`, parses every Compose and Kubernetes manifest, and
verifies that each key the installer rewrites still exists in
`deploy/.env.example` — a renamed template key makes the installer's `sed`
silently stop matching, which only surfaces as a broken deployment.

Every check is reproducible with the commands above. No job needs credentials or
network access to a running NexusIAM instance.

Image publishing is a separate workflow that runs on tag pushes; see
[docs/guide/development.md](docs/guide/development.md).

## Code style

- Comments and user-facing text are written in simplified Chinese, in a
  plain technical register. State the constraint, its cause or its
  consequence. Do not add narration about the change itself.
- Comment only what is not obvious from the code: an invariant, a security
  boundary, a protocol requirement, a deliberate non-feature.
- Do not reformat unrelated code.
- Preserve each file's existing line endings. `.gitattributes` normalises new
  files; do not convert a whole file.

## Commit messages

Use a conventional prefix: `feat:`, `fix:`, `refactor:`, `test:`, `docs:`,
`chore:`. Scope is optional, for example `feat(console):`. Write the subject
in the imperative and explain the reason in the body when it is not obvious.

## Licence of contributions

Contributions are accepted under the Apache License 2.0. By submitting a
pull request you agree that your contribution is licensed under those terms.
Add your copyright line to `NOTICE` if you are contributing on behalf of an
organisation.

## Reviewing

Maintainers review for correctness, security impact and consistency with the
existing architecture. A change that duplicates an existing mechanism will be
asked to reuse it instead.
