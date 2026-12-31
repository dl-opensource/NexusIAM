# Platform settings

Platform settings is the entry point for cross-tenant work and for the platform administering itself. It holds ten pages. Apart from Tenants and Tenant federation, every page requires platform administrator privileges.

## Tenants

`/platform/tenants`, permission code `tenant:read`.

The tenant list shows the code, name, status, plan, default flag, expiry time and four quota items. The usage drawer gives the current user count, application count, storage usage and API rate as a share of the quota.

| Action | Notes |
| --- | --- |
| Create / edit / deactivate / archive | The status machine blocks illegal transitions; archive is terminal |
| Set as default | Mutually exclusive within the same tenant set; setting a new default clears the old marker |
| Operate as the tenant | Switches the data scope, it does not change the session identity |
| Bootstrap administrator | Creates the root organisation for a new tenant, creates the first administrator and binds the tenant administrator role |

> [!IMPORTANT]
> **Creating a tenant does not create a root organisation, users or roles**, so at that moment nobody can sign in to the new tenant. You must run Bootstrap administrator once more, or call the corresponding endpoints to complete the three steps. A system-generated password is returned only once and forces a password change on first sign-in.

In the quotas, `0` means unlimited. The platform tenant has no quota row, so all four items are unrestricted. Exceeding a quota is rejected before the write, and the error message names the limit, the current usage and what to do about it.

![Tenants](../../img/console-tenants.png))

## Tenant federation

`/platform/federations`, permission code `federation:read`.

Manages the federation configuration between tenants and external identity domains, including federation parameters that can be reused across tenants and domain bindings. What distinguishes this from upstream identity providers is the scope: this layer is the platform-side federation register.

![Tenant federation](../../img/console-federations.png))

## System configuration

`/platform/system-configs`, permission code `system:read`.

Platform parameters that can be adjusted at run time, organised by group. Value types distinguish text, number, boolean and secret. Configuration items marked as secret are stored encrypted and masked in responses.

A configuration change only takes effect after a restart. Apart from object storage and the per-application sync switch, which support hot reloading, the platform has no general configuration hot-refresh mechanism, to avoid two sets of effective values at run time.

![System configuration](../../img/console-system-configs.png))

## Extension points

`/platform/extensions`, permission code `system:read`.

Shows the extension capabilities registered by the platform and whether they are enabled, so you can see which optional components the current deployment actually loaded.

![Extension points](../../img/console-extensions.png))

## Localisation entries

`/platform/i18n`, permission code `i18n:read`.

The entry table is organised by namespace: common, login, registration, console, email. `tenant_id = 0` holds the platform built-in entries; a tenant row overrides the platform row.

- The console and the login pages are both multilingual. Two locales ship built-in: Simplified Chinese and English.
- Order in which a language takes effect: the user's explicit choice → a match on the primary subtag of the browser language → fallback to the first entry of the tenant's language list.
- The selectable languages come from the set of locales for which entries actually exist in that tenant.
- The login pages have one further layer, a per-page copy override, with the highest priority. It changes the wording of a single page without touching the global entries.

![Localisation entries](../../img/console-i18n.png))

## File assets

`/platform/assets`, permission code `asset:read`.

A single ledger of every uploaded object (logo, favicon, login background, split-screen image, email image), recording size, content type, references and the uploader. Branding configuration references an asset ID; submitting `0` unbinds it.

Avatar uploads reject the SVG type — SVG can carry script, and it is rendered into the page.

![File assets](../../img/console-assets.png))

## Object storage

`/platform/storage`, permission code `storage:read`.

Configures local or S3-compatible storage from within the console. **The values here take precedence over environment variables**, and saving applies them immediately, without a restart.

| Item | Notes |
| --- | --- |
| Type | `local` / `s3` |
| Endpoint, region, bucket, keys | The S3-compatible parameters |
| Path-style access | Usually on for a self-hosted MinIO; off for cloud object storage |
| Connectivity test | Verified before saving |

![Object storage](../../img/console-storage.png))

## Open API documentation

`/platform/open-api-docs`, permission code `openapi:read`.

The endpoint catalogue is generated by reflection over the backend registry and the parameter definitions; the page only does the layout. There is no second hand-written document, so documentation and code cannot drift apart. When loading fails the page shows the reason instead of an empty list, so it cannot be misread as "the platform exposes no API".

![Open API documentation](../../img/console-openapi-docs.png))

## Open API grants

`/platform/open-api-grants`, permission code `openapi:read`.

Grants a set of callable operations per application. The grant granularity is the permission code, and `*` means every open endpoint of that tenant. There is also a self-check entry: see which grants the current token actually received.

![Open API grants](../../img/console-openapi-grants.png))

## Custom endpoints

`/platform/open-api-custom`, permission code `openapi:read`.

Re-wraps a registered factory operation behind an outward-facing path: change the path, preset default parameters (an explicit caller parameter wins), and add one more permission code layer.

> [!NOTE]
> Custom endpoints do **not** support arbitrary code or an arbitrary upstream address. They are a controlled view over a factory operation, and the factory permission code still has to be satisfied. The point is that "open a dedicated entry for one partner" needs no release, while no server-side request forgery surface is introduced.

![Custom endpoints](../../img/console-openapi-custom.png))

## Related documents

| Topic | Document |
| --- | --- |
| Configuration items and environment variables | [Configuration reference](../deploy/configuration.md) |
| How to call the Open API | [Open API](../dev/open-api.md) |
