# Console shell

The console is the front end shared by administrators and end users. This page describes the shell: layout, navigation, the command palette, tenant switching and preferences. The feature pages are grouped by area of responsibility and covered in the following pages.

## Layout

The shell offers five layouts, switched from Interface preferences in the top right. The choice is stored on the local machine:

| Layout | Structure | Fits |
| --- | --- | --- |
| Vertical | Top bar plus a left sidebar | The default; the most stable when there are many feature areas |
| Two-column | A narrow icon rail plus a text second column | Many groups, and jumping between groups quickly |
| Side navigation | A single column all the way down | Limited screen width |
| Mixed vertical | First-level groups in the top bar, second level in the sidebar | Few first-level groups but many second-level items |
| Mixed two-column | First level in the top bar, second and third level in two columns | Deeply nested catalogues |

There is also a density setting (compact / standard / relaxed) and widget switches (breadcrumb, tabs, shortcut hints, and so on), which likewise affect only the local machine.

![Console shell](../../img/console-dashboard.png))

## Navigation and permissions

The menu is derived from the route table rather than configured separately: each feature area declares its route, menu label, group, ordering and required permission code, and the shell filters by the permission codes of the current session. As a result:

- An item you may not access does not appear in the menu at all, instead of appearing and then returning 403.
- Typing the address of a route you have no permission for is refused by the interface with a permission message.
- The group order is fixed: Overview → Identity management → Identity sync → Applications and single sign-on → Authorisation and policies → Authentication security → Behaviour analytics → Non-human identities → Governance and compliance → Audit and alerting → Notifications and integrations → Branding and login experience → Platform settings.

## Command palette

Opens with `Ctrl` / `Cmd` + `K`. It searches feature pages, recently visited pages and quick actions, and choosing an entry with the keyboard jumps straight to it. The search matches page names and keyword fields, not URLs.

## Keyboard shortcuts

`?` opens the shortcut panel, and the keys it lists come from the same source as the bindings actually in effect. The panel only appears at desktop width.

## Tabs

Opened feature pages are kept as tabs above the content, with close one, close others and clear all. The tab set is persisted locally and restored after a refresh; the filters and page numbers recorded inside a tab are not restored when you re-enter a page.

## Tenant switching

A platform administrator can use the tenant selector in the top bar to "operate as a tenant". The action changes only the data scope:

- The lists you see, and the data you create, belong to the selected tenant.
- The session identity, the source of the permissions and the actor in the audit trail stay the same; an audit record keeps both the actor's own tenant and the effective tenant.
- The selection is stored in the current browser session and lapses when the tab closes, so nothing is left behind on a shared workstation.

## First-run tour

The shell provides a five-stop tour: navigation groups, search first, confirming the current tenant, interface preferences, and account and sign-out. The tour does not pop up by itself; it is started from the overview page, and the "seen" marker is kept locally. The tour only anchors to targets that really exist under the current permissions, and stops you have no access to are skipped.

## Branding injection

The console's branding (name, logo, colours, corner radius) comes from the effective values of the branding configuration, and falls back to built-in defaults when the backend cannot be reached, so the interface still renders during a backend outage. The browser tab icon is driven by the branding configuration as well.

## Next steps

| Group | Document |
| --- | --- |
| Organisations, users, user groups, attributes, invitations, password policy | [Identity management](../console/identity.md) |
| Identity sources and sync jobs | [Identity sync](../console/sync.md) |
| Applications, keys, SAML, CAS, upstreams, tokens | [Applications and single sign-on](../console/sso.md) |
| Roles, permission codes, policies, application grants, decision log | [Authorisation and policies](../console/authz.md) |
| Sessions, devices, risk, MFA | [Authentication security](../console/security.md) |
| Alerts, detection rules, behavioural baselines | [Behaviour analytics](../console/analytics.md) |
| Service accounts, API keys, agents, delegation, call logs | [Non-human identities](../console/nhi.md) |
| Approvals, temporary permissions, access reviews | [Governance and compliance](../console/governance.md) |
| Audit querying, verification, export | [Audit log](../console/audit.md) |
| Templates, send logs, channels | [Notifications and integrations](../console/notify.md) |
| Tenants, federation, system configuration, assets, Open API | [Platform settings](../console/platform.md) |
