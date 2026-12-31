# Directory sync and provisioning

The platform moves identity data in two directions: **inbound** pulls people from external directories, **outbound** pushes people and permissions to downstream systems.

## Inbound sync

Driven by identity sources; the types, capabilities, conflict strategies and disposition rules are in [Identity sync](../console/sync.md)). The points worth restating:

- The matching key order is `externalId → username → email → mobile` by default, and it is configurable.
- Incremental runs rely on a watermark, which is embedded in the connection configuration; there is no separate column for it.
- People who disappear from the directory are "suspended rather than deleted" by default.
- Every per-object disposition is written to a detail record carrying the field-level diff.

## Outbound: account provisioning for applications

Account delivery aimed at a single application (SaaS, a ticketing system, a development platform), switched on per application.

| Item | Description |
| --- | --- |
| Switch | the provisioning enable flag on the application |
| Operation types | create or update, suspend, delete |
| Matching attribute | external identifier, username or email |
| Size per run | ceiling of 5000; above it the request errors out instead of being silently truncated |
| Ledger | status, attempt count, next retry time, payload snapshot and response for every delivery |

A failed delivery retries with exponential backoff and, once the attempt ceiling is reached, lands in a dead letter queue awaiting manual disposition. Workers claim entries with a lease so that several replicas cannot push the same record twice.

> [!WARNING]
> When you upgrade from an older version, if an earlier release already wrote the enable column but no consumer read it, then after the upgrade every application with provisioning enabled **starts pushing immediately**. Before going live, check the provisioning switch and the target address of every application.

## Outbound: reverse push to an identity source

Write-back aimed at a directory system (WeCom, Feishu, a SCIM server, and so on), switched on per identity source, and the push scope has to be chosen explicitly: linked people only, by organisation, or the whole tenant.

The target types that can be pushed to are the database, DingTalk, Feishu, SCIM and WeCom; of these, only SCIM and WeCom support remote deletion.

## Outbound: writes received by the SCIM server

A third-party system can also treat the platform as a SCIM server and write into it directly — see [CAS and SCIM 2.0](../protocols/cas-scim.md).

## Syncing permissions and roles

Database-type identity sources can pull role and permission relations, which land in the permission namespace of a nominated application (platform level when none is nominated). The effect values are `ALLOW` / `DENY`, matching the semantics of the policy engine.

The other connectors do not have this capability, and when the capability bit is false the related settings do not appear in the interface at all.

## Consistency recommendations

| Scenario | Recommendation |
| --- | --- |
| The directory is the single authority | use `SOURCE_WINS` inbound, enable automatic suspension, disable automatic deletion |
| The platform is the single authority | only reverse-push, configure no inbound sync |
| Both directions | use `FIELD_MERGE` and list the overridable fields explicitly, so the two sides do not keep rewriting each other |
| During a migration | run a dry run first to size the impact, then enable automatic account creation |

## Related documents

| Topic | Document |
| --- | --- |
| Sync jobs and the detail screen | [Identity sync](../console/sync.md)) |
| User import (including password hash migration) | [Identity management](../console/identity.md)) |
