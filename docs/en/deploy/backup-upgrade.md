# Backup, upgrade and rollback

Three things have to be backed up together, and upgrading or rolling back uses the same containers as the deployment itself.

## What has to be backed up

All three are indispensable; backing up the database alone is equivalent to backing up nothing.

| Object | Location | Consequence of losing it |
| --- | --- | --- |
| MySQL | the `nexusiam-mysql-data` volume / an external instance | All business data is lost |
| **KEK** | `kek.bin` inside the `nexusiam-data` volume, or the environment variable `NEXUSIAM_MASTER_KEY` | Every encrypted column becomes permanently undecryptable: signing private keys, TOTP secrets, service account keys, channel credentials, upstream configuration, tenant contacts |
| Uploaded files | the storage directory inside the `nexusiam-data` volume, or the object storage bucket | Avatars, brand assets and column backgrounds are lost |

Redis needs no backup: sessions, rate-limit counters and caches are all reconstructable state. After a restore every user signs in again, which is expected behaviour.

## Backup commands

```bash
# Database
docker exec nexusiam-mysql sh -c \
  'exec mysqldump -uroot -p"$MYSQL_ROOT_PASSWORD" --single-transaction --routines nexusiam' \
  | gzip > backup-$(date +%F).sql.gz

# The KEK and the uploaded files (paths inside the container)
docker run --rm -v nexusiam-data:/data -v "$PWD":/out alpine \
  tar czf /out/kek-and-storage-$(date +%F).tar.gz -C /data .
```

> [!CAUTION]
> A KEK backup file is the plaintext key to all encrypted data, so it must live in a **different** trust domain from the database backup (a separate key management service or offline media). Keeping both in the same object storage bucket under the same credentials is taping the safe's key to the safe door.

## Restoring

```bash
# 1. Restore the volume first: the KEK must be in place before the data
docker run --rm -v nexusiam-data:/data -v "$PWD":/in alpine \
  tar xzf /in/kek-and-storage.tar.gz -C /data

# 2. Restore the database
gunzip -c backup.sql.gz | docker exec -i nexusiam-mysql sh -c \
  'exec mysql -uroot -p"$MYSQL_ROOT_PASSWORD" nexusiam'

# 3. Start
docker compose -f docker-compose.yml up -d
```

If `kek.bin` is lost and there is no backup, the restore cannot be completed — do not try replacing it with a freshly generated KEK: a new key does not open old ciphertext. The only way out is to accept that the encrypted columns are dead and rebuild the affected configuration (signing keys, channel credentials and upstream configuration can be reconfigured; every user's TOTP has to be bound again).

## Upgrading

```bash
docker compose -f docker-compose.yml pull          # or rebuild the images locally
docker compose -f docker-compose.yml up -d
```

The database schema aligns itself when the process starts: every creation script uses `IF NOT EXISTS`, and missing columns are added by the bootstrap.

### Three checks before upgrading

1. **The application provisioning switch**: the `provisioning_enabled` column already exists in older versions but nothing consumed it, so after an upgrade every application with synchronisation enabled begins pushing immediately. Run the verification query first and confirm the target addresses are correct.
2. **Image tag policy**: the template defaults to `latest`, and `latest` has no rollback point. Before upgrading, pin the three `*_IMAGE` values in `.env` to a concrete version, confirm the instance is healthy, and only then move to the next version, so that any rollout that goes wrong can be pointed back at the previous tag.
3. **Backup**: take a full backup before upgrading, the KEK included.

### Rolling back

```bash
docker compose -f docker-compose.yml up -d --force-recreate server   # back to the old tag
```

Schema alignment is **additive only**: columns the new version added are still there after a rollback, and the old version ignores them, which is what makes rolling back safe. The reverse case (writing data against the new structure and then rolling back) loses no data either, but features that depend on the new columns are unavailable in the old version.

## Audit log volume

The audit table is append-only and the platform offers no retention or cleanup configuration — deleting rows from the application makes verification fail as a whole from the gap onwards. Data growth is governed on the database side:

```sql
-- Partition by month; exporting a historical partition and then dropping it does not break the chain's continuity judgement
ALTER TABLE nxi_audit_log PARTITION BY RANGE (TO_DAYS(created_at)) (...);
```

A partitioned table still keeps every row, and verification scans by tenant sequence number; after `DROP PARTITION` that range can no longer be verified. That is the trade between capacity and provable range, and how long to keep data is a compliance decision.

The other data that can be cleaned up (token events, non-human identity usage and call logs, session mirrors) each has its own retention period configuration and cleanup job, and none of them touch the audit chain.

## Related documents

| Topic | Document |
| --- | --- |
| The key hierarchy | [Security model](../security/model.md) |
| How the audit chain works | [Audit chain and forensics](../security/audit-chain.md) |
