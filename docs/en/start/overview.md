# Product overview

NexusIAM is an identity and access management platform for human users, services and agents, open source under Apache-2.0. A single process carries both the identity provider (IdP) and access management (AM) responsibilities: it outputs standard protocols to applications, federates sign-in to the directories and social platforms you already run, and records every authentication and authorisation decision as an audit event that can be verified afterwards.

All of the platform's capabilities live in the same build artifact. There is no feature switch trimmed by edition.

## The problem it solves

An enterprise identity layer is usually stitched together from several systems: a single sign-on service, a directory sync tool, a permission centre, audit storage, a portal front end. The cost of stitching concentrates in three places — identity data is stored redundantly between systems, permission semantics cannot be aligned across them, and locating a fault requires understanding several configuration models at the same time.

NexusIAM converges those responsibilities into one data model: one user, one application, one policy, one audit record. The protocol endpoints, the console, the Open API and the sync engine read the same tenant and subject definitions.

## Capabilities

| Area | Scope |
| --- | --- |
| Protocol services | OIDC and OAuth 2.0, SAML 2.0 (IdP and SP roles), CAS 1.0/2.0/3.0, SCIM 2.0 server |
| Upstream identity sources | 13 upstream adapters: OIDC, SAML 2.0, CAS, OAuth 2.0, WeCom, DingTalk, Feishu, WeChat, Weibo, QQ, GitHub, Google, Microsoft Entra ID |
| Directory governance | Organisations, users, groups, custom attributes, registration invitation codes, password policies, bulk import and export |
| Authorisation decisions | Roles, permission codes, policies, application grants, subject-role bindings, decision log |
| Authentication security | Multi-factor authentication, session and device management, risk and IP reputation, behavioural baselines and anomaly alerts |
| Non-human identity | Service accounts, API keys, agent identities, permission delegation, call logs |
| Governance and compliance | Approval flows, temporary permissions, access reviews |
| Notifications | Email, SMS, in-app messages and webhooks — four channel types with template version management |
| Branding | 15 built-in theme presets, token-level customisation, a platform-level theme library, five page types and four login layouts |
| Multi-tenancy | One deployment serving many tenants, with branding, policies, keys and quota isolated per tenant |

## Runtime shape

A deployment consists of four independently restartable units. All of them interact over HTTP and a shared data store; there is no private protocol between processes:

| Unit | Responsibility | Stack |
| --- | --- | --- |
| `server` | Protocol endpoints, console and Open API, sync and policy engine | Java 21, Spring Boot 3.3, MyBatis-Plus |
| `console` | Console, user portal, login and registration pages | React 18, Ant Design 6, Vite |
| `gateway` | Path routing, tenant addressing, static assets | Nginx |
| `docs` | This documentation site | React, Vite |

The external dependencies are MySQL 8.4 and Redis 7.4. Signing keys, the encryption master key and uploaded files are kept on a separate data volume and never enter an image.

## Data initialisation

Schema creation and reference-data seeding are executed by the bootstrap when the service starts; no manual DDL is needed:

- Empty database, first start: every table is created, and the factory permission codes, built-in roles, administrator account, default branding and notification templates are seeded.
- Existing database: only missing columns are added (`ALTER TABLE ... ADD COLUMN`, one column at a time). Column types are not changed, no column is dropped, indexes and data are left alone, and existing rows are never overwritten. Indexes take effect only through `CREATE TABLE` when an empty database is built; adding an index to an existing database requires manual DDL.

The normal upgrade path is therefore to replace the images and restart — database changes follow the process.

## Interfaces

The console is divided into 12 groups by area of responsibility, holding 60 grouped feature pages in total, plus a top-level dashboard that belongs to no group; the sidebar therefore has 61 menu routes altogether. The user portal ships in the same front-end artifact as the console, and the portal side exposes self-service capabilities only. The page-by-page tour with screenshots is in the [console tour](../../console/shell.md).

![Console dashboard](../../img/console-dashboard.png)

## Licence and dependencies

- The platform code is released under Apache-2.0. The licences of third-party components and the licence election record are in `NOTICE` at the repository root.
- Nothing depends on an external SaaS service at runtime; outbound HTTP calls happen only to identity sources, notification channels and sync targets that an administrator has explicitly configured.

## Live demo

[demo.nxi.devloom.cn](https://demo.nxi.devloom.cn) is a pre-seeded instance: the organisation tree, users, groups and applications are already in place, so sign-in, token issuance, audit-chain verification, policy tiering and separation of duties can be exercised immediately.

Demo credentials are a **published convention** and are identical across demo instances:

| Role | Username | Password |
| --- | --- | --- |
| Platform administrator | `admin` | `Demo@2026` |
| End users | `demo.alice`, `demo.bob`, `demo.carol`, `demo.dave` | `Demo@2026` |
| Identity administrator | `demo.erin` | `Demo@2026` |
| Security auditor | `demo.auditor` | `Demo@2026` |

`demo.erin` and `demo.auditor` are deliberately separate accounts: holding `USER_ADMIN` and `AUDITOR` on one subject is rejected by the separation-of-duties matrix, and that is behaviour you can observe directly.

> [!WARNING]
> These credentials are published in this repository, so anyone who learns the address can sign in. A demo instance must therefore carry no real identity-provider secrets (DingTalk / WeCom / Feishu corpId and secret), no production SMTP, self-registration disabled, and no real tenant data. Pointing these credentials at real data is equivalent to exposing the system to the internet.

> [!NOTE]
> Demo data is **not purged automatically**. `nxi_audit_log` is a hash chain and the platform deliberately offers no retention window or delete path — removing rows from the application breaks `verifyChain` from the gap onwards. Reset by destroying the data volumes and reseeding:
>
> ```bash
> cd /opt/nexusiam-demo && docker compose down -v
> bash install.sh --base-url https://demo.nxi.devloom.cn --dir /opt/nexusiam-demo >   --instance demo --http-port 10080 --server-port 10081 --local --with-demo
> ```
>
> If you need periodic restoration, schedule that with cron rather than adding a delete API.

## Next steps

| Goal | Entry |
| --- | --- |
| Get a sign-in-ready instance running locally | [Quick start](../start/quickstart.md) |
| Understand how tenants, applications, subjects and policies relate | [Core concepts](../start/concepts.md) |
| Enable single sign-on for your first application | [OIDC and OAuth 2.0](../protocols/oidc.md) |
| Deploy to production | [Docker Compose deployment](../deploy/compose.md) |
