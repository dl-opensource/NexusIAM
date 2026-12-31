# Notifications and integrations

The notifications group splits "sending a message" into three layers: templates, channels, and send records. It has five pages: message templates, send logs, email channels, SMS channels, and webhooks.

## Message templates

`/notify/templates`, permission code `template:read`.

| Field | Notes |
| --- | --- |
| `channel` | `EMAIL` / `SMS` / `INBOX` / `WEBHOOK` |
| `scene` | The business scene, 11 in total: registration verification, password reset, multi-factor code, magic link, permission change, access review, abnormal sign-in, alert, delegation, welcome, general notification |
| `content_type` | `HTML` / `TEXT` / `MARKDOWN` / `CARD` |
| `editor_mode` | `VISUAL` (block composition) / `SOURCE` (source code) |
| `variables` | The variable list declared by the template; it drives the input fields of the preview and the test send |
| `default_locale` | The default language |
| `sms_sign_name` / `sms_tpl_id` | External identifiers the SMS provider requires |
| `footer_enabled` / `unsubscribe_enabled` | The branded footer and the unsubscribe line |

Templates keep version history and can be rolled back. Built-in templates cannot be deleted.

### Placeholder syntax

| Form | Behaviour |
| --- | --- |
| `{{name}}` | Takes effect in any position, attributes included, and outside script fragments as well |
| `${name}` | Template-language style; only bare expressions outside HTML tags are replaced |
| Dot path | Available when a nested structure is passed in |
| Unknown variable | **Kept exactly as written**, braces included, and never silently replaced with an empty string |

Keeping the original text is what makes a configuration mistake visible immediately in the preview, instead of sending out an email with a missing word. Values are inserted literally and never rescanned, so a user's name containing `{{` cannot trigger a recursive replacement. For HTML channels the values are escaped in the final round and the placeholder markers are neutralised.

### Automatically injected variables

Before rendering, the platform injects eight variables; a value of the same name supplied by the caller takes precedence:

`platformName`, `companyName`, `logoUrl`, `primaryColor`, `copyright`, `currentYear`, `baseUrl`, `unsubscribeUrl`

In addition, when link-type variables such as `consoleUrl`, `actionUrl`, `linkUrl` or `reviewUrl` appear in the body, the platform completes them into absolute addresses (except on the in-app channel), so templates do not have to hard-code a domain.

### The branded email shell

An email gets one more branded layer around the body: a logo or the platform name, the content area, and a footer (tenant name, copyright, unsubscribe link). The primary colour comes from the effective value of the branding configuration and falls back to the default when nothing is configured.

![Message templates](../../img/console-notify-templates.png))

## Send logs

`/notify/send-logs`, permission code `notify:read`.

One record per delivery: channel, scene, recipient, template and language, status, failure reason, the external returned identifier, and the time. The page provides statistics by channel and by status.

![Send logs](../../img/console-send-logs.png))

## Email channels

`/notify/mail-configs`, permission code `mail:read`.

SMTP is supported, along with the email services of two cloud vendors. Leaving the host empty turns email sending off — multi-factor email codes, password resets, magic links and every email notification stop working, so this is the first place to look when "nothing arrives".

Credential fields are stored encrypted and masked in responses.

![Email channels](../../img/console-mail-configs.png))

## SMS channels

`/notify/sms-configs`, permission code `sms:read`.

Several cloud SMS services are supported, as well as a custom gateway. SMS templates have to be filed with the provider, so a template in this platform and the external template identifier are two separate tracks and both must be configured.

![SMS channels](../../img/console-sms-configs.png))

## Webhooks

`/notify/webhooks`, permission code `webhook:read`.

Outbound event subscriptions: pick the event types to subscribe to, then set the target address and the signing key. Deliveries carry a signature header, with SM3 or SHA-256 as the algorithm choice. Failures are retried with backoff, and the ledger records every attempt and response.

On the inbound side there is a separate sync callback endpoint (see [Identity sync](../console/sync.md)); the two differ in direction and use independent keys.

![Webhooks](../../img/console-webhooks.png))

## Related documents

| Topic | Document |
| --- | --- |
| The event type list | [Open API](../dev/open-api.md) |
| Notification triggers from approvals and temporary permissions | [Governance and compliance](../console/governance.md) |
