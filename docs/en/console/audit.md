# Audit log

`/audit/logs`, permission code `audit:read`.

Auditing is this product's most central compliance capability: every authentication, authorisation, administrative and configuration change is written into the same **hash chain, linked per tenant**, so that afterwards you can prove for yourself whether anything was rewritten.

## Querying

Search dimensions:

| Condition | Notes |
| --- | --- |
| `category` | All 16 categories: authentication, authorisation, user management, organisation management, policy, identity sync, session, OIDC token, system configuration, branding, message template, non-human identity, agent, key and encryption, compliance, system (multi-select) |
| `eventType` | The concrete event code (multi-select) |
| `result` | `SUCCESS` / `FAILURE` / `DENIED` (multi-select) |
| `minSeverity` | `DEBUG` / `INFO` / `WARN` / `ERROR` / `CRITICAL`, that level and above |
| `actorType` | `USER` / `SERVICE_ACCOUNT` / `AGENT` / `SYSTEM` / `ANONYMOUS` |
| `actorId` / `actorIp` | The subject and the source |
| `targetType` / `targetId` / `appId` | The object |
| `from` / `to` | The time window |

Below the list is the detail: the actor with their home tenant and effective tenant, the target, the error code and message, the before and after values, the request identifier, the device and the geolocation, and the User-Agent.

The page also offers a statistics view (the last 7 days by default, aggregated by category / result / severity / subject type) and an event type distribution (the last 30 days by default).

![Audit log](../../img/console-audit.png))

## What a record holds

| Field group | Contents |
| --- | --- |
| Identifiers | The event identifier (the idempotency key) and the sequence number |
| Subject | Type, identifier, name, source IP, geolocation, device, User-Agent |
| Object | Type, identifier, name, owning application, resource |
| Result | Success / failure / denial, severity, error code and message |
| Change | Before value, after value, detail |
| Trace | The request trace identifier |
| Chain | Sequence number, previous digest, this record's digest, chain version, chain verification flag |

Tenant attribution takes the **effective tenant**: an operation a platform administrator performs after switching into a tenant lands in that tenant's chain, and the actor's own tenant is retained too. Both pieces of information are visible in the detail.

## The hash chain

```
record_hash = H( prev_hash | seq_no | normalised payload )
```

- Each tenant forms an independent chain; the sequence number is that tenant's current maximum plus one.
- The genesis previous digest is 64 `0` characters.
- Writes take a per-tenant serial lock and retry on a unique-key collision, so sequence numbers neither duplicate nor skip.
- Time and JSON are normalised to the column precision before writing — otherwise the value read back from the database differs from the one used to compute the digest, and the chain is bound to break itself.

The default digest algorithm is SM3 (national cryptography); it can be switched to SHA-256 (`AUDIT_HASH_ALG`).

## Verification

With the `audit:verify` permission you can run an integrity check over a named tenant's chain: every digest is recomputed and its predecessor checked, so any record that was rewritten, deleted or inserted makes every record after it fail to line up.

The result gives the first break position (the sequence number and the event identifier), or the chain head digest and the number of records verified. A single call has a record ceiling; for very large history, verify in segments by time window.

> [!IMPORTANT]
> The platform offers **no** audit retention or automatic cleanup configuration. Deleting rows from the application side makes verification fail as a whole from the gap onwards, which is destroying the tamper evidence yourself. Data growth is governed on the database side: partition by time, export, then `DROP PARTITION`; the concrete procedure is in [Backup, upgrade and rollback](../deploy/backup-upgrade.md).

## Export

With the `audit:export` permission you can export a CSV:

- It carries a UTF-8 BOM, so Excel opens it without garbled characters.
- The columns include the chain digest, so the exported file itself can be recomputed offline.
- Field values are first neutralised against formula injection (values starting with `=`, `+`, `-` or `@` get a prefix) and then escaped per RFC 4180.
- There is an export row ceiling; past it you have to narrow the time window and export in batches.

## Division of labour with other logs

| Record | Question it answers | Chained |
| --- | --- | --- |
| Audit log | What happened | Yes |
| Decision log | Why something was allowed or denied | No |
| Risk snapshot | The risk basis at that moment | No |
| Sync detail | How each object was disposed, and the field differences | No |
| Token events | The issuance, refresh and revocation trail | No |
| Delivery ledger | Every attempt of an outbound push | No |

The latter groups are operational and troubleshooting data and may be cleaned up on a retention period; only the audit log carries the non-repudiation responsibility.

## Related documents

| Topic | Document |
| --- | --- |
| Chain implementation details and known boundaries | [Audit chain and forensics](../security/audit-chain.md) |
| How the trace identifier spans a single request | [System architecture](../start/architecture.md) |
