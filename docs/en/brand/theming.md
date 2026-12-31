# Themes and design tokens

The theme system makes "change the whole look" a configuration action that can be previewed, published and rolled back, instead of a code change or a sheet of CSS.

![Theme presets](../../img/console-themes.png))

## Assembly in three layers

The look is layered, lowest priority first:

| Layer | Content | Source |
| --- | --- | --- |
| built-in preset | the full Design Token contract: algorithm + 487 global keys + 845 component-level keys | looked up by preset code inside the front-end code |
| explicit tenant overrides | primary colour, corner radius, font, the three semantic colours | brand configuration table |
| accessibility correction | writes component-level tokens only, never the primary colour itself | contrast evaluation |

A preset's appearance comes mainly from the layout and menu component token groups (page ground, sidebar ground, top bar ground, collapsed-area ground, menu item ground, selection bar width). Global tokens alone would make every preset converge on the same look — that is why the contract has to include the component-level keys.

## The 15 built-in presets

| Group | Preset | Primary colour | Radius | Mode |
| --- | --- | --- | --- | --- |
| platform baseline | "简约黑白" | `#111111` | 2 | light |
| classic palettes | "拂晓蓝" | `#1677ff` | 6 | light |
| classic palettes | "暗色" | `#1668dc` | 6 | dark |
| classic palettes | "晴空蓝" | `#1890ff` | 2 | light |
| classic palettes | "暖棕" | `#312721` | 4 | light |
| classic palettes | "翠绿" | `#00b96b` | 4 | light |
| classic palettes | "品红" | `#ed4192` | 16 | light |
| depth and texture | "中性描边" | `#262626` | 10 | light |
| depth and texture | "递进投影" | `#222222` | 8 | light |
| depth and texture | "海拔规格" | `#1976d2` | 4 | light |
| depth and texture | "紧凑描边" | `#1677ff` | 4 | light |
| stylised | "毛玻璃" | `#1677ff` | 12 | light |
| stylised | "粗描边" | `#225555` | 18 | light |
| stylised | "硬阴影" | `#52c41a` | 12 | light |
| stylised | "霓虹暗色" | `#33dc14` | 0 | dark |

Every preset carries a note on **what applying it does**. For example, on one preset the orange semantic colour drops below the accessibility contrast threshold on a white ground, so the tab text and its underline revert to near-black while buttons and selected backgrounds stay orange. That is a contrast correction rule, not a palette error. The interface shows these consequences as they are, so users do not report them as defects.

### Why the thumbnails are real

Each card in the theme picker is rendered with that preset's own tokens rather than being a screenshot or an approximate colour block. The card therefore matches the published result, and the gap between "good in preview, different in production" does not exist.

## What applying a preset does

Clicking a card overwrites the brand scalars: primary colour, secondary colour, the three semantic colours, light/dark tone, corner radius, font, login background type and value. It does **not** change an already uploaded login background image.

After applying it you still have to save a draft and publish before users see anything.

Once the primary colour or the corner radius has been changed, the preset cards are marked "已改配色" (palette changed); clicking the same card again resets the entire set.

## Light and dark tones

The "简约黑白" baseline follows the brand configuration and the operator's local preference. Every other preset declares its own algorithm and writes concrete values into its layout component grounds, so once a preset is selected the tone is the preset's call — forcing a switch yields a mix of light text on a dark ground and dark text on a light ground. The interface states the reason and offers an exit back to the baseline.

## Design token overrides

The `主题令牌（JSON）` field (theme tokens, as JSON) in the brand configuration is the highest-priority layer: keys written there land on the root node of both the console and the login portal as CSS variables under the same name, overriding the derived values of the same key.

```json
{
  "--nx-line": "#e2e8f0",
  "--nx-radius": "12px",
  "--nx-motion": "180ms"
}
```

The scope is the variables of the hand-written shell; values taken by the component library itself still come from the preset and the brand colours and are unaffected here. This layer exists so that "change one divider colour" does not require creating a whole new theme.

## Custom themes at platform level

Beyond the built-in presets, an administrator can publish themes of their own.

| Attribute | Description |
| --- | --- |
| visibility | `PLATFORM` (visible to every tenant) / `TENANT` (this tenant only) |
| code rule | `^[a-z0-9][a-z0-9-]{1,31}$`, and it must not collide with a built-in preset name |
| status | `DRAFT` / `PUBLISHED` / `ARCHIVED` |
| actions | save draft, publish, roll back, withdraw, list versions |
| permission | platform-level themes can only be created and published by a platform administrator |

A theme's fields are a set of brand scalars: the chosen baseline preset, primary colour, secondary colour, the three semantic colours, light/dark tone, corner radius, font, login background type and value. Fields left empty fall back to the values of the chosen baseline preset.

> [!IMPORTANT]
> A theme does **not** include custom CSS, custom JS or design token overrides. The database stores only the preset code plus this set of scalars, and the full token contract is never persisted. Publishing a theme therefore does not open a CSS or JS injection channel — that is the precondition for making the theme system available to tenant administrators.

Withdrawing a published theme does not affect the tenants that already applied it; they keep their current configuration.

## Theme library and versions

Themes reuse the configuration version table instead of adding a new one: each theme has its own draft and publish sequence, publishing takes effect immediately (there is no approval step), and any historical version can be rolled back to. Validation shares the rules of brand configuration: colour format, light/dark enum, corner radius range, and self-consistency between background type and value (a solid colour must be hexadecimal, a gradient must be a valid function form, an image must be an in-site path or an http(s) address).

## Related documents

| Topic | Document |
| --- | --- |
| brand scalars and the custom fields | [Brand configuration](../brand/configuration.md) |
| where token assembly is implemented | [System architecture](../start/architecture.md) |
