# Brand configuration

`/brand/settings`, permission codes `brand:read` / `brand:write`.

Brand configuration decides every non-functional element an end user sees: name, logo, colours, shape, login background, footer and advanced customisation. There is one row per tenant, and unset fields fall back through three levels — tenant row → platform row → default in the code.

![Brand configuration](../../img/console-brand.png))

## Basic information

| Field | Description |
| --- | --- |
| `platformName` | platform name, shown in the browser title, on the login page, in the email shell and in the console top bar |
| `shortName` | short name, for places with limited space |
| `slogan` | tagline; the login page subtitle takes this value by default |
| `copyrightText` | footer text; ICP filing information is written here as well |

The browser title takes the form "page name · platform name", maintained separately by the portal and the console.

## Logo assets

Four asset slots, each pointing at a file asset:

| Slot | Purpose |
| --- | --- |
| light logo | the mark on a light background |
| dark logo | the mark on a dark background (the brand column of the split login layout is always on a dark ground, so it takes this one) |
| favicon | browser tab icon, injected at runtime |
| email logo | header of the email shell |

Submitting `0` unbinds that slot.

## Colours and shape

| Field | Description |
| --- | --- |
| `primaryColor` | primary colour; buttons, links, selected states and the tab underline follow it |
| `secondaryColor` | secondary colour |
| `successColor` / `warningColor` / `errorColor` | the three semantic colours |
| `colorScheme` | `LIGHT` / `DARK` / `AUTO` |
| `borderRadius` | corner radius, 0 to 20 |
| `fontFamily` | font family; left empty it uses the system sans-serif |

The quick palette for the primary colour offers 8 reference swatches.

### The two roles of the semantic colours

The three semantic colours enter both the antd global seed and the hand-written style variables, so Tag, Alert, Result and the form validation copy change together. The tone scale is recomputed by the component library from the seed, so hover / active / background / border do not have to be maintained by hand.

The factory semantic colours are dark tones chosen for **text contrast**. Using them directly as palette seeds computes the light backgrounds into low-saturation greys, so the platform keeps the two roles apart: background and border derive from a normalised seed (hue preserved, saturation and lightness taken at standard steps), while the foreground keeps the original dark value. When a tenant switches to teal or purple, the tag background follows the hue.

## Login portal appearance

| Field | Description |
| --- | --- |
| `loginBackgroundType` | `COLOR` / `GRADIENT` / `IMAGE` (video background is not implemented) |
| `loginBackgroundValue` | a solid colour value or a gradient expression |
| `loginBackgroundAssetId` | the uploaded background image, **taking priority over the background value** |

The background can be switched off as a whole; once off it falls back to a solid colour.

## Footer links

A JSON array where each item carries text, an address and an open mode. The behaviour tiers at render time:

| Address form | Behaviour |
| --- | --- |
| `mailto:` | handed to the operating system |
| `target: "_blank"` | opens in a new tab |
| other safe addresses | rendered inside a sandboxed modal |
| unsafe protocols | degraded to plain text, not clickable |

The modal uses a script-disabled sandbox, so the remote page cannot execute any code under this platform's origin. A cross-site document may be blocked by the other side's `X-Frame-Options` and show up blank. That is not a configuration error, and no browser can tell "rendered successfully" apart from "blank because blocked", which is why the modal always keeps an "open in a new tab" entry at the bottom.

## Advanced customisation

| Field | Takes effect | Description |
| --- | --- | --- |
| `customCss` | **injected and effective** | applies to the login portal and to the server-side rendered consent page and authorisation error page; not injected into the console |
| `customJs` | **stored only, never executed** | delivered through the public brand endpoint, never written into any page of the platform |
| `customHeadHtml` | **stored only, never executed** | same as above |
| `customHtmlTop` / `customHtmlBottom` | **stored only, never executed** | only the login page configuration table has these two columns |

> [!CAUTION]
> The script fields stay in the data model to keep a contract slot for external integrations, but the platform never executes them. Letting whoever holds brand write permission inject scripts is equivalent to handing that role the ability to read credentials on the login page, and the login page is exactly the credential entry point. The administrator preview strips these four fields as well, so CSS already in the database cannot be injected into the administrator's DOM.

Hardening applied to custom CSS: variable names go through a whitelist, variable values have `<`, `>` and `}` removed, and both CSS payloads have `</` removed before injection so that a style block cannot be closed early.

## Draft, publish and rollback

Brand configuration runs on a two-stage draft → publish flow:

- Saving an edit writes a draft; the live site is unaffected.
- Publishing writes the snapshot back to the main table, clears caches, records an audit entry and broadcasts a brand-update event.
- Every publish produces a version record, and any earlier version can be rolled back to.
- The diff view lists the fields changed in this publish.

Server-side rendered pages (the consent page and the authorisation error page) read published values, so a draft cannot leak into a user-visible page.

## Related documents

| Topic | Document |
| --- | --- |
| The 15 presets and custom themes | [Themes and design tokens](../brand/theming.md) |
| Configuring each page type separately | [Login page customization](../brand/login-pages.md) |
