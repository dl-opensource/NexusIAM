# Login page customization

`/brand/login-pages`, permission codes `login-page:read` / `login-page:write`; publishing additionally requires `login-page:publish`.

The login page is not a single page but a set of configurations across **five page types × four layouts**. Each page type keeps its own draft, publishes on its own and rolls back on its own.

![Login page configuration](../../img/console-login-pages.png))

## Page types

| Type | Purpose | Scope of configuration that takes effect |
| --- | --- | --- |
| `LOGIN` | sign-in | full |
| `REGISTER` | registration | full |
| `FORGOT` | password recovery | title, subtitle, button copy and per-language overrides only |
| `MFA` | multi-factor verification | same as above |
| `CONSENT` | consent screen | layout and copy, rendered server-side |

One row per tenant per type. The fact that "the recovery page only allows copy changes" is written into the field descriptions on purpose: otherwise an administrator keeps experimenting with a field that has no effect there.

## Layouts

| Layout | Structure | Fits |
| --- | --- | --- |
| "居中卡片" (centred card) | background + centred form | general purpose, needs the least configuration |
| "左右分栏" (split screen) | brand column on the left (always on a dark ground) + form on the right | when the brand narrative needs room |
| "全屏幕" (full screen) | form fills the viewport | minimal, embedding into your own portal |
| "精简" (compact) | decorative elements removed | short flows such as a second authentication step |

The split layout accepts a ratio and a background image. The brand column always uses the inverted colour variables and does not follow the light/dark switch — otherwise it would become a white column on a white ground in light mode, and the split would lose its purpose.

## Element toggles

Logo, tagline, background, language switcher, theme switcher and footer can each be turned off.

The language switcher additionally requires that the tenant has more than one available language. Showing a switcher when only one language exists conveys nothing and only creates confusion.

## Copy

Title, subtitle, submit button, registration entry and recovery entry can all be overridden. When the subtitle is hidden, it falls back to the brand tagline.

## Sign-in methods

| Toggle | Default |
| --- | --- |
| password | on |
| email code | on |
| passkey | on |
| SMS code | off |
| third-party sign-in | off |
| enterprise single sign-on | off |
| magic link | off |
| captcha | off |

There is also a default method and an ordering of methods.

### Third-party sign-in buttons

The **existence, copy, icon and order** of a button are decided by the configuration here; whether the button is **clickable** is decided by the anonymous availability endpoint (the backend already filters by tenant, enabled state, display flag and whether the type has an adapter).

An upstream that is configured but currently unavailable renders as a disabled button marked "暂不可用" (unavailable) instead of jumping to an error page after the click. When not a single button can be rendered, the whole block disappears together with its divider, so an empty "或使用以下方式登录" (or continue with) line never appears.

Icon values go through a whitelist. The login page is an anonymously reachable credential page, so reflecting a string from the database directly into a component name would give whoever holds write permission a channel for injecting rendered content. Anything outside the whitelist falls back to the icon chosen by type.

![Third-party sign-in](../../img/login-portal.png))

## Registration configuration

| Setting | Description |
| --- | --- |
| `register_fields` | field list of the registration page; types are limited to text, email, phone, password, select, date and multi-line text |
| `allow_self_register` | off by default |
| `register_need_verify` | whether email or SMS verification is required |
| `register_auto_activate` | whether the account is activated straight after verification; when off it stays pending activation until an administrator acts |
| `register_captcha` | whether the registration page shows a captcha |

Registration fields connect to custom attributes: a field that has "注册页展示" (show on register) ticked in its attribute definition appears in the candidates.

## Agreement

| Setting | Description |
| --- | --- |
| `agreement_required` | whether the checkbox must be ticked |
| `agreement_text` | copy of the checkbox |
| `agreement_links` | array of links; the behaviour tiers are in [Brand configuration](../brand/configuration.md) |

## Per-page language overrides

A JSON table whose keys look like `en-US.login.title`, taking priority over the global term table. It exists to change the wording of one page without affecting any other place.

## Preview

The in-page preview renders the real component tree, including layout, background and copy. Two limitations need to be known:

- The preview **strips** the four custom fields, so stored CSS is never injected into the administrator's DOM.
- The preview is an approximation rendered inside the console. The server-side rendered consent page and authorisation error page are produced by the backend: the style source is the same but the layout engine differs, so edge cases can show subtle differences. Before publishing, verify once against the actual links.

## Registration page

![Registration page](../../img/login-register.png))

## Related documents

| Topic | Document |
| --- | --- |
| Upstream identity providers and JIT | [Upstream federation](../protocols/federation.md) |
| Portal self-service | [User portal](../brand/portal.md) |
