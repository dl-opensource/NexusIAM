# Audit chain and forensics

How audit records form a hash chain, what verification can prove, what it cannot, and why the chain carries no retention window or delete path.

## Structure

```
record 1      record 2      record 3
seq 1         seq 2         seq 3
prev 000...   prev H1       prev H2
hash H1  ─────→ hash H2 ─────→ hash H3
```

```
record_hash = H( prev_hash | seq_no | normalised payload )
```

- One independent chain per tenant; the sequence number is the tenant's current maximum plus one, with the unique key `(tenant_id, seq_no)` as the backstop.
- The genesis record's previous digest is 64 `0` characters.
- Writes are serialised under a per-tenant lock and retried on a unique-key collision.
- The digest algorithm is SM3 by default and can be switched to SHA-256.

## Why the payload must be normalised before writing

The digest covers **the values as stored**. If a timestamp carries nanoseconds while the column precision is milliseconds, or the JSON key order differs from the order at write time, the value read back from the database no longer matches the one used to compute the digest — and the chain breaks on its own. Time and JSON are therefore normalised before writing, to the column precision and to a stable ordering; an over-long column is truncated first and only then contributes to the digest.

## Chain versions

| Version | Fields contributing to the digest |
| --- | --- |
| 1 | 20 core fields |
| 2 | Adds the trace identifier, source geolocation, device, User-Agent, the before value and the after value |

The algorithm is chosen per row from that row's own version column; an empty value is treated as v1.

> [!WARNING]
> The six added fields on a v1 row are stored in the database but **do not contribute to the digest**: change them and the v1 record still passes verification. When those six fields need to be inside the tamper-evident scope, new writes should use v2 (the current version), and the historical range should be documented separately. The code comments state this just as plainly; it is not concealed.

## Verification

```
GET /api/v1/audit/chain/verify?maxRecords=
```

Requires the `audit:verify` permission. Every record is recomputed and its predecessor checked, returning:

- On success: the chain head digest and the number of records verified.
- On failure: the first broken sequence number, the event identifier, and a Chinese-language description.

A single call has a record ceiling; for large history, verify in segments by time window. The audit page in the console provides the entry point.

## What can be detected, and what cannot

| Tampering method | Detectable |
| --- | --- |
| Changing a field covered by a record's digest | Yes, and every record after it fails as well |
| Deleting a record | Yes (the predecessor chain breaks) |
| Inserting a fabricated record | Yes (the `seq_no` unique key plus a predecessor mismatch) |
| Changing the six added fields on a v1 row | **No** |
| Truncating the tail of the chain wholesale | Not from the chain alone; external anchoring is required |

## External anchoring

The chain alone guarantees only that the sequence is continuous and consistent from genesis to the current head. Preventing wholesale deletion requires publishing the chain head digest outside on a schedule:

1. Call the verification endpoint periodically to obtain `headHash`, and write it together with the time and the record count into a separate system (a log platform, an immutable object storage version, or a timestamping service).
2. Compare afterwards: if the current head in the database differs from the archived head, a rewrite or a truncation has happened.
3. A CSV export includes each record's digest as a column, so the exported file itself serves as an offline anchor.

## Suggested forensic procedure

| Step | Action |
| --- | --- |
| 1 | Use the trace identifier to correlate one single operation across audit, the decision log, risk snapshots and sync detail |
| 2 | Export a CSV for the target time window (with digests, with before and after values) |
| 3 | Run chain verification over that window and archive the result together with the record count |
| 4 | Where a stronger proof is needed, hash the exported file and keep it as external evidence |

## Relationship to other records

| Record | Responsibility | Can it be cleaned up |
| --- | --- | --- |
| Audit log | Non-repudiation | No (from the application side) |
| Decision log | Basis of a decision | Yes |
| Risk snapshot | Basis of a score | Yes |
| Sync detail | Object-level disposition and field differences | Yes |
| Token events | Issuance / refresh / revocation trail | Yes, with a retention period |
| Delivery ledger | Outbound push attempts | Yes |

## Related documents

| Topic | Document |
| --- | --- |
| Interface and querying | [Audit log](../console/audit.md) |
| Capacity and partitioning | [Backup, upgrade and rollback](../deploy/backup-upgrade.md) |
