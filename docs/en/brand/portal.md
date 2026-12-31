# User portal

The portal is the self-service interface for end users. It ships in the same front-end artifact as the console and is separated by route: the anonymous side holds login, registration, password recovery, multi-factor verification and the consent page, and the signed-in side holds personal settings and the governance self-service entries.

The portal has no separate deployment, so branding, language and theme share one source with the console, and there is no second appearance stack to maintain.

## Account information

`/profile?tab=account`

| Capability | Description |
| --- | --- |
| basic profile | display name, avatar, language, timezone |
| email and phone number | bind, rebind, unbind; every one of them requires a verification code |
| change password | after a successful change, **sessions on other devices are terminated**; the current session survives |
| custom attributes | fields marked "用户可编辑" (editable by the user) and visible on the profile page |

![Personal account](../../img/portal-profile.png))

## My applications

`/profile?tab=apps`

Shows the applications visible to the current user — the intersection of application grants and portal visibility — with filtering by category and single sign-on launched directly from the list.

![My applications](../../img/portal-apps.png))

## Security settings

`/profile?tab=security`

One page that gathers every state answering "how does this account prove it is you":

| Section | Capability |
| --- | --- |
| authentication factor overview | the bound factors at a glance, plus recommendations |
| authenticator (TOTP) | bind by QR scan or by entering the key by hand, and unbind |
| passkeys and security keys | register, rename, delete |
| recovery codes | view and regenerate; the clear text is shown once only |
| pending sign-in requests | approve or reject push confirmations |
| push devices | device management across four channels: in-app, DingTalk, Feishu, WeCom |
| my devices | mark trusted, revoke trust, clear the trusted flag on this device |
| linked upstream accounts | view and remove external identity bindings |
| authorising applications | which applications you granted, which tokens each of them holds, individual revocation |

![Security settings](../../img/portal-security.png))

> [!NOTE]
> On the portal side you can only see the tokens **you have granted** and revoke them. The complete token ledger and the revocation entry point are in the console's [Tokens and grants](../console/sso.md), which requires `oidc-token:read` and is not open to end users.

## Sign-in sessions

`/profile?tab=sessions`

Active session count, device count, suspected-hijack count, and for each session its device, source, geography, authentication method, risk, sign-in time and expiry. A single session can be revoked.

![My sessions](../../img/portal-sessions.png))

## Message centre

`/profile?tab=messages`

In-app messages with filtering by category, an unread filter, mark as read, mark all as read and clear. A message can carry a deep link that jumps straight to the corresponding feature page — a temporary permission expiry reminder, for instance, opens that request.

![Message centre](../../img/portal-messages.png))

## Governance self-service

Three entries are open to every signed-in user, and each page then shows its management-view tabs according to permission:

| Entry | Self-service |
| --- | --- |
| `/governance/temp-permissions` | submit a request, follow progress, extend, withdraw |
| `/governance/approval-tasks` | my pending items, approve, reject, hand over |
| `/governance/access-reviews` | my items awaiting review |
| `/nhi/delegations` | the delegations I granted and their revocation |

The reasoning behind this arrangement: requesting a permission is an everyday action for an employee. If reaching the entry first required an administrator to grant a permission, the first step of the flow would have been handed to someone else.

## Language and appearance

Whether the two switchers appear is decided by the element toggles of the login page configuration, and the language switcher additionally requires that the tenant has more than one available language. The choice is stored on the local machine and affects nobody else.

## Related documents

| Topic | Document |
| --- | --- |
| login page appearance and sign-in methods | [Login page customization](../brand/login-pages.md) |
| how the multi-factor policy affects the portal | [Authentication security](../console/security.md) |
