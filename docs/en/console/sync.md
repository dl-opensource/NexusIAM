# Identity sync

The identity sync group moves people and organisation data from external directories into NexusIAM, and pushes in the opposite direction as well. It has two pages: identity sources and sync jobs.

## Identity sources

`/sync/identity-sources`, permission code `idsource:read`.

An identity source is the connection definition of where data comes from and where it goes back to. It is a separate configuration from the upstream identity providers used for sign-in.

### Types and capabilities

| Type | Pull | Incremental | Organisations | Roles and permissions | Reverse push | Remote deletion |
| --- | --- | --- | --- | --- | --- | --- |
| LDAP | Yes | Yes | Yes | No | No | No |
| Active Directory | Yes | Yes | Yes | No | No | No |
| DingTalk | Yes | Yes | Yes | No | Yes | No |
| Feishu | Yes | Yes | Yes | No | Yes | No |
| WeCom | Yes | Yes | Yes | No | Yes | Yes |
| SCIM | Yes | Yes | Yes | No | Yes | Yes |
| CSV | Yes | Yes | Yes | No | No | No |
| Database | Yes | Yes | Yes | Yes | Yes | No |

Capability bits are declared by the connector and cannot be ticked on in the interface, so a combination that is configured but ineffective cannot occur.

### Key configuration

| Configuration | Notes |
| --- | --- |
| `direction` | `INBOUND` / `OUTBOUND` / `BIDIRECTIONAL` |
| `data_types` | The objects to sync: users, organisations, memberships, roles, permissions and their relations; leaving it empty syncs everything the connector supports |
| `mode` | `FULL` / `INCREMENTAL` / `REALTIME`, full by default |
| `conflict_strategy` | `SOURCE_WINS` / `IAM_WINS` / `FIELD_MERGE` |
| `merge_fields` | The whitelist of fields that take part in overwriting under `FIELD_MERGE` |
| `auto_create_user` / `auto_disable_user` / `auto_delete_user` | The disposition of people who have disappeared from the directory |
| `target_app_id` | Which application's namespace roles and permissions land in; empty means platform level |
| `cron` | The schedule expression, run-time data |
| `webhook_secret` | The verification key for realtime callbacks |

Password, application secret and similar fields in the connection configuration are encrypted before the write, and are always masked in responses.

![Identity sources](../../img/console-identity-sources.png))

### What the conflict strategies mean

| Strategy | An existing user | Field handling |
| --- | --- | --- |
| `SOURCE_WINS` | Overwritten | Every mapped field is overwritten; users not selected in this round are moved out of their original department |
| `IAM_WINS` | Skipped | Counted as skipped, no field is touched |
| `FIELD_MERGE` | Partially overwritten | Only the fields listed in `merge_fields` are overwritten |

`uuid` is not in the mergeable field whitelist, so no strategy rewrites the subject identifier.

### People who disappeared from the directory

The dispositions have a priority order: with `auto_delete_user` on the account is soft-deleted; otherwise with `auto_disable_user` on it is disabled; with both off it is only tagged as skipped in the log and no write happens at all. The default is to disable rather than delete, so that one misconfigured directory query scope does not clear out accounts in bulk.

## Sync jobs

`/sync/jobs`, permission code `sync:read`.

One execution corresponds to one job row, carrying seven counters — total, created, updated, disabled, deleted, skipped, failed — plus the start and end time.

| Trigger | Notes |
| --- | --- |
| Manual | Run from a console click |
| Scheduled | From the identity source's cron, armed by the job scheduler; an illegal expression is refused with a prompt and does not affect other jobs |
| Callback | After a change in the external system it is pushed to `/api/v1/sync/callback/{identity-source}` and fires once the signature verifies |

A **dry run** performs the full mapping and conflict resolution but writes nothing, so you can assess whom a sync would change before enabling it for real.

Job statuses: `RUNNING` / `SUCCESS` / `PARTIAL` / `FAILED` / `CANCELLED`. A running record that stays unreachable beyond the tolerance window is reclassified as failed, so the schedule is not held up by zombie jobs. Concurrency protection uses a distributed lock together with an execution token, and a cancellation flag takes effect at phase boundaries.

![Sync jobs](../../img/console-sync-jobs.png))

### Detail and differences

Every object-level disposition is written to the sync detail table, recording the action (create / update / disable / delete / skip / fail), the object type and identifier, the reason, and the **field-level before and after difference**. The job page drills straight into the detail, which is the only authoritative place to find out why a given person was disabled.

## Reverse push

Outbound push is a path separate from inbound sync. The delivery ledger records the status (pending / success / failed / dead letter / skipped), the attempt count, the next retry time and a payload snapshot. Retries use exponential backoff with a ceiling; once the ceiling is reached the entry goes to dead letter and waits for manual handling. Workers claim tasks through a lease, so multiple replicas do not deliver the same thing twice.

The push scope must be configured explicitly (associated people only / by organisation / whole tenant). There is no master switch — whether anything is pushed is decided by the reverse push switch of each identity source.

> [!WARNING]
> When upgrading from an older version, if that version already wrote the "application provisioning" column but nothing consumed it, then after the upgrade every application with sync enabled starts pushing immediately. Before going live, check the provisioning switch of each application — see [Backup, upgrade and rollback](../deploy/backup-upgrade.md).

## Related documents

| Topic | Document |
| --- | --- |
| The SCIM server that third-party systems write to | [CAS and SCIM 2.0](../protocols/cas-scim.md) |
| Account provisioning on the application side | [Directory sync and provisioning](../protocols/provisioning.md) |
