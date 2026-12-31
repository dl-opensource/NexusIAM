# Contributing

The full policy is in [CONTRIBUTING.md](https://github.com/dl-opensource/NexusIAM/blob/main/CONTRIBUTING.md) at the repository root. This page adds the practical notes for contributing documentation and features.

## Before you start

| Situation | Recommendation |
| --- | --- |
| Fixing an obvious bug | Open a PR directly, with the reproduction steps attached |
| Adding a feature or changing protocol behaviour | Open an issue first to explain the motivation and the scope |
| Anything that changes the schema | Describe how it stays compatible with existing databases in that issue |
| A security defect | Use [private disclosure](https://github.com/dl-opensource/NexusIAM/security/policy); do not open a public issue |

## Environment and verification

```bash
cd server && mvn -q test
cd ../console && corepack pnpm typecheck && corepack pnpm test && corepack pnpm build
cd ../docs-site && corepack pnpm build
```

All three must pass before you commit. The front end uses `corepack pnpm`; do not introduce `package-lock.json` or `yarn.lock`.

## Constraints on changes

### Schema

- Table and column definitions are maintained only in `server/src/main/resources/db/schema/*.sql`, always with `IF NOT EXISTS`.
- A new column is added to existing databases automatically by the bootstrap; a column that is `NOT NULL` with no default is not, so a runnable manual statement has to be supplied with it.
- Do not introduce a versioned migration framework.

### Routes and permissions

A new console page must do all of the following:

1. Declare the route, menu label, group, ordering and permission code in the relevant `routes/modules/*.tsx`.
2. Get the permission code into the factory catalogue (a new prefix has to be added to the module word list).
3. Bind it to a built-in role or to the platform administrator, otherwise it is invisible to everyone once published.

The menu is derived from the route table, so the consequence of omitting the permission code is a page that exists but cannot be reached.

### Isolation

There is no global tenant interceptor. A new query must carry `tenant_id IN (0, :tenantId)` or an equivalent scope condition explicitly.

### Security

Changes in these directions will not be accepted unless the boundary has first been discussed in an issue:

- Making an administrator-supplied script or HTML executable.
- Relaxing callback address matching to wildcards.
- Giving the platform administrator access to every application by default.
- Providing any way to delete audit records.
- Exposing credential plaintext in logs, audit detail or API responses.

### Comments and wording

Technical written language: concise and checkable. Explain why it is implemented this way, what the constraint is and what it costs; do not restate what the code does, do not record the change process or a debugging narrative, and do not compare with other products.

## Documentation

The prose lives in `docs/` and is the same file the site uses. Three requirements when writing it:

- Write only facts that hold in the code, and give the value range and the default whenever you can.
- Mark a capability that is not implemented honestly as "not implemented" or "roadmap"; never write it as "supported".
- Interface screenshots come from artifacts built from this repository and use no production data.

## Commit messages

State the motivation and the blast radius, not just which files changed. When behaviour changes, spell out in the body what that means for existing deployments and what to watch for when upgrading.

## Licence

Submitting a contribution means you agree to licence it under Apache-2.0, and confirm that you hold the necessary rights and have not introduced code of unknown origin.
