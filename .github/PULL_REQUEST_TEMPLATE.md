## What and why

Describe the problem and the approach. Link the issue if there is one.

## Verification

- [ ] `cd server && mvn test`
- [ ] `cd sdk && mvn test`
- [ ] `cd console && corepack pnpm exec tsc --noEmit`
- [ ] `cd console && corepack pnpm test`

Paste the test counts, or explain what could not be run and why.

## Checklist

- [ ] Tests added for new behaviour and for the bug being fixed
- [ ] No existing assertion weakened or removed
- [ ] Schema changes handled by `SchemaBootstrap`; works on both an empty and an existing database
- [ ] New console routes have a permission code bound to a built-in role
- [ ] Tenant filtering applied explicitly in every new query
- [ ] No security boundary weakened
- [ ] Existing line endings preserved; no unrelated reformatting

## Notes for reviewers

Anything that needs particular attention: a trade-off, a deliberate
non-feature, a follow-up left out of scope.
