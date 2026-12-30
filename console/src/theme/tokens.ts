import type { CSSProperties } from 'react';
import { theme as antdTheme, type ThemeConfig } from 'antd';
import type { BrandConfig } from '@/api/auth';
import type { DensityId } from '@/store/preferences';
import { presetForcedMode, presetOf, presetThemeOf, type PresetId } from './presets';
import { presetProps, type PresetProps } from './presetProps';

/** 出厂圆角。mono 基线没配过圆角时用它，与后端 BrandService.defaults() 同值。 */
const FACTORY_RADIUS = 2;

/** 明暗两套基调，键名是语义而非颜色：strong = 最强前景，panel = 面板底色。 */
export type ThemeMode = 'light' | 'dark';

/**
 * 全局视觉基调：黑白灰、直角、无渐变、无阴影。
 *
 * 两种颜色的分工要写清楚，否则下一轮改动又会把品牌色漏掉一处（页签药丸就是这么漏的）：
 * 中性色管**阅读面**（正文、分隔线、表头、状态标签），品牌色管**交互与选中态**
 * （主按钮、链接、聚焦描边、页签药丸与其文字、下划线、侧栏选中项）。
 * 语义色（成功/警告/错误）两者都不接管 —— 状态反馈是功能不是装饰，
 * 把它们也调成灰会让"删除失败"和"删除成功"看起来一样。
 */
export const NEUTRAL = {
  strong: '#111111',
  ink: '#1a1a1a',
  text: '#262626',
  muted: '#595959',
  faint: '#6f6f6f',
  line: '#e5e5e5',
  lineStrong: '#d4d4d4',
  fill: '#fafafa',
  panel: '#ffffff',
} as const;

/**
 * 暗色基调。仍是黑白灰，不做任何彩色点缀，与「简约黑白」的产品基调一致。
 * 取值与 src/styles/global.css 里的 [data-theme='dark'] 一一对应，
 * 改一边必须改另一边，否则 antd 组件与手写样式会各说各话。
 */
export const NEUTRAL_DARK = {
  strong: '#f5f5f5',
  ink: '#e5e5e5',
  text: '#d4d4d4',
  muted: '#a3a3a3',
  faint: '#8c8c8c',
  line: '#303030',
  lineStrong: '#3d3d3d',
  fill: '#1a1a1a',
  panel: '#111111',
} as const;

/**
 * 信息色种子，固定取蓝色第 6 档，不跟随品牌主色：基线主色 #111111 会使信息态与默认态无法区分。
 * 派生的浅色底 #e6f4ff 与暗色底 #111a2c 与 global.css 的 --nx-info-bg 一致。
 */
const INFO_SEED = '#1677ff';

export const FONT_STACK =
  '-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", '
  + '"Microsoft YaHei", "Noto Sans CJK SC", "Source Han Sans SC", sans-serif';

export const MONO_STACK =
  'ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace';

/**
 * 品牌 colorScheme → 明暗基调。
 *
 * 只有显式写了 DARK 才算暗色：AUTO 与留空都按亮色渲染 —— 门户不做「跟随操作系统」，
 * 那是浏览器媒体查询的事，而品牌配色是租户给终端用户定的调子，不该随访客的机器变。
 */
export function themeModeOf(colorScheme?: string | null): ThemeMode {
  return String(colorScheme ?? '').toUpperCase() === 'DARK' ? 'dark' : 'light';
}

/**
 * 预设实际生效的明暗档，以预设自身的算法为准，而非操作员选择的档位。
 *
 * <p>15 套预设中 13 套为浅色底，其 {@code components.Layout} 将 bodyBg / siderBg 显式写为
 * 浅色值。切换暗色算法仅改变全局中性色，无法覆盖这些组件级底色，将导致深浅底混排。
 * 由此产生三处不一致：{@link presetPrimary} 会把粗描边的 #225555 与中性描边 / 递进投影 /
 * 暖棕的近黑主色统一替换为 NEUTRAL_DARK.strong(#f5f5f5)，在浅色底上形成白底白字；
 * documentElement 的 data-theme=dark 使 color-scheme 转暗，原生滚动条与表单控件随之变暗；
 * Logo 选择亦随之反向，浅色顶栏上会显示为暗底准备的标识。</p>
 *
 * <p>仅 mono 基线不含观感契约，该路径跟随品牌 colorScheme 与操作员选择。
 * 入口需声明当前预设锁定明暗，并提供切回 mono 的路径。</p>
 */
export function presetModeOf(preset: PresetId, fallback: ThemeMode): ThemeMode {
  return presetForcedMode(preset) ?? fallback;
}

/**
 * 预设的解析基线，用于判定租户是否显式覆盖过某项。
 *
 * <p>基准取当前预设的主色与圆角，而非全局出厂值。以出厂值 #111111 / 圆角 2 为基准时，
 * 选用品红预设（主色 #ed4192、圆角 16）后库中 primary_color 为 #ed4192，与出厂值不等，
 * 将被永久判定为已自定义，切换预设后旧主色持续覆盖。</p>
 *
 * <p>基准由 antd 求值预设契约得到，不在前端复制后端标量：暗色算法会改写主色
 * （霓虹暗色种子 #39ff14 → #33dc14），使用种子值将使判定恒为已自定义。
 * 14 套非 mono 预设的解析结果与后端 BrandThemeCatalog 一致。</p>
 */
interface PresetBaseline {
  primary: string;
  radius: number;
}

const PRESET_BASELINES = new Map<PresetId, PresetBaseline>();

function presetBaseline(preset: PresetId): PresetBaseline {
  const cached = PRESET_BASELINES.get(preset);
  if (cached) {
    return cached;
  }
  const resolved = antdTheme.getDesignToken(presetThemeOf(preset));
  const baseline = { primary: resolved.colorPrimary.toLowerCase(), radius: resolved.borderRadius };
  PRESET_BASELINES.set(preset, baseline);
  return baseline;
}

/**
 * 行内样式类型：允许写 CSS 自定义属性。
 *
 * @types/react 的 CSSProperties 没有索引签名，直接写 '--nx-bg' 会被判成不存在的属性；
 * 与自定义属性记录求交是最小代价的写法，其余属性仍受类型检查，也不需要任何断言。
 */
export type ScopedStyle = CSSProperties & Record<`--${string}`, string>;

/**
 * 把一套 --nx-* 变量限定在一棵子树内，让门户与预览能脱离文档当前的明暗基调独立渲染。
 *
 * 这些变量定义在 :root 与 [data-theme='dark'] 上，控制台内的登录页预览原样渲染就会
 * 继承文档上的值；而控制台与门户的基调并不总是一致（租户配置 DARK、操作员使用亮色控制台），
 * 继承后的预览与实际门户不符。取值直接取自 {@link NEUTRAL} / {@link NEUTRAL_DARK}，不另立色板。
 *
 * `--nx-primary` 也必须按预览自身的基调传入：它在根节点上只有一份，且取的是
 * **控制台当前基调**下的主色。两者不一致时（租户配 DARK、操作员手动切到亮色），
 * 预览会使用「亮色下不退回」的深色主色渲染链接，压在暗底上不可见。
 *
 * --nx-inverse-* 刻意不在这里重写：它恒为深底浅字、不随主题切换，从 :root 继承下来正是想要的。
 *
 * <p>传入 {@code resolved} 时改用**租户预设自己的**中性色与质感（圆角、投影、动效、描边宽度）。
 * 预设并入品牌配置后，门户与控制台看的是同一份租户配置，预览再钉回直角无阴影就等于
 * 「我看到的预览」和「用户看到的页面」是两回事。不传（mono 基线）时仍钉回出厂质感。</p>
 */
export function portalThemeScope(mode: ThemeMode, primary: string, resolved?: ConsoleTheme): ScopedStyle {
  const palette = mode === 'dark' ? NEUTRAL_DARK : NEUTRAL;
  const scope: ScopedStyle = {
    colorScheme: mode,
    '--nx-black': palette.strong,
    '--nx-text': palette.text,
    '--nx-muted': palette.muted,
    '--nx-faint': palette.faint,
    '--nx-line': palette.line,
    '--nx-line-strong': palette.lineStrong,
    '--nx-fill': palette.fill,
    '--nx-bg': palette.panel,
    '--nx-panel': palette.panel,
    '--nx-primary': primary,
    '--nx-primary-ink': inkOn(primary, palette.panel, palette.strong),
    '--nx-primary-text': readableInk(primary, palette.panel),
    '--nx-brand-text': readableInk(primary, palette.panel),
    /*
     * mono 基线固定为出厂质感：零圆角、无投影、无动效。
     * 取值与 global.css 的 :root 一致，用于覆盖从文档继承的预设质感。
     */
    '--nx-radius': '2px',
    '--nx-radius-lg': '3px',
    '--nx-radius-sm': '2px',
    '--nx-shadow': 'none',
    '--nx-shadow-lg': 'none',
    '--nx-shadow-sm': 'none',
    '--nx-line-width': '1px',
    '--nx-motion': '0s',
    '--nx-motion-slow': '0s',
    '--nx-hover-fill': palette.fill,
    '--nx-active-fill': palette.line,
    '--nx-elevated': palette.panel,
  };
  if (!resolved || resolved.baseline) {
    return scope;
  }
  return {
    ...scope,
    ...presetRootVars(resolved.token, primary, resolved.ink, resolved.primaryText, resolved.brandText),
  };
}

/**
 * 品牌主色在当前基调下的最终取值。
 *
 * 单独成一个函数是因为有两个消费方：{@link buildConsoleTheme} 用其填充 antd token，
 * App 与两个预览用其写入 `--nx-primary` 供原生 `<a>` 使用。两边必须取同一个值，
 * 否则会出现「按钮是品牌色、链接是另一个色」的不一致。
 */
export function brandPrimary(brand: BrandConfig, mode: ThemeMode = 'light'): string {
  const palette = mode === 'dark' ? NEUTRAL_DARK : NEUTRAL;
  const configured = normalizeColor(brand.primaryColor) ?? palette.strong;
  // 暗底下沿用租户配置的深色品牌色会不可见（默认品牌色即 #111111），
  // 该情况下退回最强前景色，保证按钮和链接仍然可读
  return mode === 'dark' && isDarkColor(configured) ? palette.strong : configured;
}

/**
 * 品牌色用在**文字与描边**上时的最终取值。
 *
 * <p>位于面板底色上的品牌色（侧栏选中项、Tabs 下划线、标签栏选中框）须先达到足够对比度才采用，
 * 否则亮色基调下的 #ffd400 不可见。与 {@link buildConsoleTheme} 内的 inkPrimary 同一条规则：
 * 手写 CSS 无法取得 antd token，因此 App 将该值也注入根节点的 {@code --nx-primary-ink}，
 * 两边共用同一个值，避免出现「侧栏选中是品牌色、标签栏选中是黑色」。</p>
 */
export function brandInk(brand: BrandConfig, mode: ThemeMode = 'light'): string {
  const palette = mode === 'dark' ? NEUTRAL_DARK : NEUTRAL;
  const primary = brandPrimary(brand, mode);
  return contrastRatio(primary, palette.panel) >= MIN_CONTRAST ? primary : palette.strong;
}

/**
 * 平台出厂语义色，与后端 {@code BrandService.defaults()} 及 {@code CssVariableCompiler} 的
 * 兜底值完全一致。品牌接口不单独下发这三项，仅将其编入 {@code cssVariables}，
 * 未配置时编出的即这三个值，因此「等于出厂值」即「租户未选择过语义色」。
 */
const FACTORY_SEMANTIC = {
  colorSuccess: '#237804',
  colorWarning: '#ad6800',
  colorError: '#a8071a',
} as const;

/**
 * 租户配的成功 / 警告 / 错误色。
 *
 * <p>这三项在品牌配置页可修改，且必须同时作用于控制台与 React 登录页的 antd 组件
 * （Tag、Alert、Result、表单校验），仅编进登录页的服务端 CSS 会使修改在这些组件上无效果。
 * 这里将其接入 antd 的全局语义种子，色阶由 antd 按种子重算，hover / active / bg / border 一并同步。</p>
 *
 * <p>取值读 {@code cssVariables} 而不是新增接口字段：那三个键即后端
 * {@code safe(entity.getSuccessColor(), 出厂值)} 的结果，已包含兜底。</p>
 *
 * <p>两条路径的判据刻意不同：
 * <ul>
 *   <li><b>mono 基线</b>：一律采纳。mono 以品牌配置为准，出厂的三个深绿 / 深黄 / 深红
 *       正是 global.css 中 --nx-success / --nx-warn / --nx-danger 的取值，采纳后 antd 组件
 *       与手写样式同色（antd 默认值为 #52c41a / #faad14 / #ff4d4f）。</li>
 *   <li><b>内置预设</b>：只在与出厂值不同时采纳。预设自带语义色，而库中这三列在未选预设时
 *       即被存为出厂值，一律采纳会使每套预设的语义色都被出厂值覆盖。
 *       应用预设时写入的正是该预设自己的语义色，再赋一遍是同值幂等，不影响保真。</li>
 * </ul>
 * 代价是租户在预设下想把语义色**恰好**设成出厂那三个值时会被忽略；这与主色那条判据同一类取舍。</p>
 */
type SemanticKey = keyof typeof FACTORY_SEMANTIC;

function brandSemantic(brand: BrandConfig, preset: PresetId): Partial<Record<SemanticKey, string>> {
  const vars = brand.cssVariables ?? {};
  const out: Partial<Record<SemanticKey, string>> = {};
  (Object.keys(FACTORY_SEMANTIC) as SemanticKey[]).forEach((key) => {
    const cssKey = `--${key.replace('color', '').toLowerCase()}-color`;
    const configured = normalizeColor(vars[cssKey]);
    if (!configured) {
      return;
    }
    if (preset !== 'mono' && configured.toLowerCase() === FACTORY_SEMANTIC[key]) {
      return;
    }
    out[key] = configured;
  });
  return out;
}
/**
 * 各色相的「标准种子档」，只取饱和度与明度，色相一律用租户自己那个。
 * 取值就是 antd 出厂语义色与默认主色 —— 它们的 S/V 正是 antd 认的第 6 档。
 */
const RAMP_ANCHOR: Record<string, string> = {
  colorPrimary: '#1677ff',
  colorInfo: '#1677ff',
  colorSuccess: '#52c41a',
  colorWarning: '#faad14',
  colorError: '#ff4d4f',
};

const RAMP_SUFFIXES = ['Bg', 'BgHover', 'Border', 'BorderHover'];

/** 饱和度低于该值即视为无彩色：黑白灰不存在「主色浅色底」，强制赋予色相不正确。 */
const ACHROMATIC_SATURATION = 0.12;

/**
 * 补齐语义色与主色的「浅色底 / 描边」档。
 *
 * <p>antd 把 {@code token.colorSuccess} 同时当**色板种子**和**最终前景色**：种子按色板
 * 第 6 档理解，标签底色取第 1 档。出厂的三个语义色（#237804 / #ad6800 / #a8071a）是为
 * 文字对比度选取的第 8 档深色，直接作为种子传入时 antd 推出的第 1 档为
 * #adb8a5 / #ede8d5 / #e8d2d1，属于低饱和中间色，「已验证」标签底色偏暗。
 * 黑白基线的主色 #111111 更极端：第 1 档算为 #525252，因此信息标签与信息提示的底色
 * 在亮色界面中为深灰。</p>
 *
 * <p>所以两个角色分开：底色与描边由**归一化后的种子**推（留色相，S/V 取标准档），
 * 前景仍用原来那个深色。归一化后 #237804 推回 #f5ffed，与 antd 自己的 #f6ffed 几乎同值；
 * 租户换成青绿或紫色时底色也跟着他的色相走，不会被染成绿底。</p>
 *
 * <p>无彩色走 antd 自己的中性填充与描边档，不另造灰阶：亮色下正好落在 #fafafa / #e5e5e5，
 * 暗色下自动跟着暗色算法走。预设已经显式钉过的档一律不覆盖 —— 那是预设契约的一部分。</p>
 */
function applySurfaceRamp(draft: ThemeConfig): void {
  const token = draft.token as Record<string, unknown> | undefined;
  if (!token) {
    return;
  }
  const suffixesOf = (key: string) =>
    key === 'colorError' ? [...RAMP_SUFFIXES, 'BgFilledHover', 'BgActive'] : RAMP_SUFFIXES;
  const keys = Object.keys(RAMP_ANCHOR).filter(
    (key) => typeof token[key] === 'string' && (token[key] as string).startsWith('#'),
  );
  const missing = keys.filter((key) => suffixesOf(key).some((suffix) => !(key + suffix in token)));
  if (missing.length === 0) {
    return;
  }

  const seeds: Record<string, string> = {};
  const achromatic = new Set<string>();
  missing.forEach((key) => {
    const [hue, saturation] = rgbToHsv(rgbOf(token[key] as string));
    if (saturation < ACHROMATIC_SATURATION) {
      achromatic.add(key);
      return;
    }
    const anchor = rgbToHsv(rgbOf(RAMP_ANCHOR[key]));
    seeds[key] = hsvToHex(hue, anchor[1], anchor[2]);
  });

  const ramp = antdTheme.getDesignToken({ ...draft, token: { ...draft.token, ...seeds } });
  const neutral: Record<string, string> = {
    Bg: ramp.colorFillQuaternary,
    BgHover: ramp.colorFillTertiary,
    BgFilledHover: ramp.colorFillTertiary,
    BgActive: ramp.colorFillTertiary,
    Border: ramp.colorBorderSecondary,
    BorderHover: ramp.colorBorder,
  };
  missing.forEach((key) => {
    suffixesOf(key).forEach((suffix) => {
      const name = key + suffix;
      if (name in token) {
        return;
      }
      const value = achromatic.has(key)
        ? neutral[suffix]
        : (ramp as unknown as Record<string, string>)[name];
      if (typeof value === 'string' && value) {
        token[name] = value;
      }
    });
  });
}

/**
 * 由租户品牌与明暗模式生成 antd 主题。
 *
 * <p>三层优先级，从低到高：<b>内置预设</b>（{@code brand.themePreset} 指向的完整 token 契约）
 * → <b>租户显式自定义</b>（主色 / 圆角 / 字体 / 语义色）→ <b>无障碍对比度校正</b>（只落组件级 token，
 * colorPrimary 本身一个字节不改）。本机密度由 ConsoleLayout 再套一层 ConfigProvider 合并。</p>
 *
 * <p>判断「显式自定义过」用的是**当前预设自己的**解析基线（见 {@link presetBaseline}），
 * 不是全局出厂值 —— 否则选一次预设就把它的主色永久钉成「租户自定义」，再换预设也换不掉。</p>
 *
 * <p>{@code themePreset} 为空或 mono 走 {@link baselineTheme}，输出与本次改造前逐字节相同 ——
 * 「简约黑白」为产品基线，须始终可恢复至出厂观感。</p>
 */
export function buildConsoleTheme(brand: BrandConfig, mode: ThemeMode = 'light'): ThemeConfig {
  const preset = presetOf(brand.themePreset);
  const effectiveMode = presetModeOf(preset, mode);
  if (preset === 'mono') {
    return baselineTheme(brand, effectiveMode);
  }

  const contract = presetThemeOf(preset);
  const primary = presetPrimary(brand, preset, effectiveMode);
  const radius = presetRadius(brand, preset);
  const fontFamily = brandFontFamily(brand);
  const structural = structuralComponents(radius);
  const draft: ThemeConfig = {
    algorithm: contract.algorithm ?? algorithmOf(effectiveMode),
    /*
     * cssVar 作用域键必须避开手写调色板的 --nx-* 前缀：antd 6 默认开启 cssVar，
     * 536 个全局 token 会按 token2CSSVar 编成 --{key}-*，其中 lineWidth / motion 正好
     * 生成 --nx-line-width 与 --nx-motion，与 presets.css 中的同名变量语义冲突
     * （antd 的 motion 是布尔，手写变量是时长）。用 'antd' 前缀两边互不覆盖。
     */
    cssVar: { key: 'antd' },
    token: {
      fontFamily,
      ...contract.token,
      colorPrimary: primary,
      // 租户显式配置主色时，链接与信息色随之同步；未配置时保留预设自身的语义分工。
      // 递进投影的链接为蓝色而主色为近黑，强制统一会破坏该预设的层级区分。
      ...(brandPrimaryCustomized(brand, presetBaseline(preset).primary)
        ? { colorInfo: primary, colorLink: primary }
        : null),
      borderRadius: radius,
      ...brandSemantic(brand, preset),
    },
    components: mergeComponents(structural, contract.components),
  };
  applySurfaceRamp(draft);

  /*
   * 选中态前景色须按预设自身的面板底色计算对比度，不可使用 NEUTRAL.panel：
   * 暖棕预设侧栏为深棕 #2c241c，以白底为基准会得到相反的明暗判定。
   * 因此先完成 token 解析，再回填依赖解析结果的取值。
   */
  const resolved = antdTheme.getDesignToken(draft);
  const onPrimary = contrastTextOn(primary);
  const ink = inkOn(primary, resolved.colorBgContainer, resolved.colorText);
  const components = draft.components as Record<string, Record<string, unknown>>;
  /*
   * 侧栏选中项的基准是选中底色，而非面板底色。深色侧栏预设中两者差异显著：
   * 暖棕预设选中底为深棕 #3c332a，以浅色面板为基准会得到相反的明暗判定，
   * 使浅色文字被改写为深棕，导致选中项不可读。
   * 预设已显式指定选中前景色时优先采用，仅在对比度不足时沿色相校正。
   */
  const menuSelectedBg = opaqueHex(
    typeof components.Menu?.itemSelectedBg === 'string'
      ? (components.Menu.itemSelectedBg as string)
      : resolved.colorPrimaryBg,
    resolved.colorBgContainer,
  ) ?? resolved.colorBgContainer;
  const menuSelectedInk = typeof components.Menu?.itemSelectedColor === 'string'
    ? (components.Menu.itemSelectedColor as string)
    : primary;
  components.Menu = {
    ...components.Menu,
    itemSelectedColor: readableInk(menuSelectedInk, menuSelectedBg),
  };
  components.Tabs = { ...components.Tabs, inkBarColor: ink, itemSelectedColor: ink };
  components.Segmented = { ...components.Segmented, itemSelectedBg: primary, itemSelectedColor: onPrimary };

  /*
   * 主色当**文字**压在面板上时另算一档。
   *
   * 内置预设的主色用于填充：#1677ff 作底色配白字可行，作为 13px 链接文字压在白底上仅 4.1:1，
   * 晴空蓝的 #1890ff 为 3.24:1，而表格行的编辑与删除是列表页的主要入口。
   * 因此不修改 colorPrimary（按钮、选中态、侧栏保持预设原色），
   * 仅将链接文字与分页当前页码替换为同色相压深至达标的档位。
   *
   * 须落在组件级 token 上：全局 colorLink 为派生 token，会被色板生成器按种子重算
   * （输入 #367de1 输出 #316dc2，对比度回落至 3.59）；组件级 token 原样合并，不被重算。
   */
  const link = linkInk(resolved);
  components.Button = {
    ...components.Button,
    colorLink: link,
    colorLinkHover: readableInk(resolved.colorLinkHover, resolved.colorBgContainer),
    colorLinkActive: readableInk(resolved.colorLinkActive, resolved.colorBgContainer),
  };
  /*
   * 实心按钮反过来调底色。
   *
   * 白字压在预设主色上普遍差一点：#1677ff 是 4.1:1，晴空蓝的 #1890ff 只有 3.24:1。
   * 文字色没有余地（黑字压蓝底虽然够对比，但没人认得出那是主按钮），所以把**按钮底色**
   * 沿同色相压到刚好达标 —— 色相不变，肉眼仍是同一个蓝，只是深了一档。
   * colorPrimary 本身不动，侧栏选中、页签下划线、开关都还是预设原色。
   *
   * 复用 readableInk 把两个参数对调即可：对比度是对称的，「把 A 调到能压在 B 上」
   * 与「把 B 调到能被 A 压」是同一个二分。
   *
   * 前景取**预设自己声明的**按钮文字色，而不是按底色亮度猜黑白：Lobe 把 primaryColor
   * 定成 #f8f8f8，按纯白算达标（4.5）的组合实际只有 4.25 —— 差的就是那 7 个灰阶。
   */
  const solidInk = (components.Button?.primaryColor as string | undefined) ?? resolved.colorTextLightSolid;
  const solid = readableInk(primary, solidInk);
  if (solid !== primary) {
    components.Button = {
      ...components.Button,
      colorPrimary: solid,
      // 预设 hover 是往浅走，压深之后往浅就掉出 AA 了；改成继续往深一档，反馈仍看得见
      colorPrimaryHover: readableInk(solid, solidInk, 5.4),
      colorPrimaryActive: readableInk(solid, solidInk, 6.4),
    };
  }
  const dangerInk = (components.Button?.dangerColor as string | undefined) ?? resolved.colorTextLightSolid;
  const dangerSolid = readableInk(resolved.colorError, dangerInk);
  if (dangerSolid !== resolved.colorError) {
    components.Button = {
      ...components.Button,
      colorError: dangerSolid,
      colorErrorHover: readableInk(dangerSolid, dangerInk, 5.4),
      colorErrorActive: readableInk(dangerSolid, dangerInk, 6.4),
    };
  }
  components.Pagination = {
    ...components.Pagination,
    itemActiveColor: link,
    itemActiveColorHover: readableInk(resolved.colorPrimaryHover, resolved.colorBgContainer),
  };
  /*
   * 面包屑取 colorTextDescription，暖棕等预设将其设为低对比值（2.93:1）。
   * 该文本落在页面底色而非面板底色上，故两层均需校验：
   * 仅按面板底色计算时，colorBgLayout 略深的预设仍会低于阈值。
   */
  const description = readableInk(
    readableInk(resolved.colorTextDescription, resolved.colorBgContainer, 5),
    resolved.colorBgLayout,
    5,
  );
  components.Breadcrumb = {
    ...components.Breadcrumb,
    itemColor: description,
    linkColor: description,
    separatorColor: description,
  };
  /*
   * 输入框内的图标。colorIcon 派生自 colorTextTertiary，Lobe 这类预设将其设为 #999，
   * 在白底上为 2.85:1。搜索按钮只有图标没有文字，该对比度下仅呈现为一个用途不明的灰点。
   * 图标按非文本对比度至少需 3:1，这里统一提升到文字档，
   * 同时提亮下拉箭头与清除图标，它们同样是唯一的操作提示。
   *
   * 搜索按钮须写在 Button 上，且覆盖 colorTextDescription 而非 colorIcon：
   * antd 的对应规则（input/style/index.js 的 `-search-button:not(.ant-btn-color-primary)`）
   * 取的是 colorTextDescription，而 cssVar 作用域挂在元素自身上，该处是真实 Button 节点，
   * 只修改 Input 时按钮上的变量仍为旧值，会覆盖该规则。
   */
  const icon = readableInk(resolved.colorIcon, resolved.colorBgContainer);
  components.Input = { ...components.Input, colorIcon: icon };
  components.Select = { ...components.Select, colorIcon: icon };
  components.Button = { ...components.Button, colorTextDescription: description };
  return draft;
}

/**
 * 链接文字的可读档。{@link buildConsoleTheme} 与 {@link presetRootVars} 必须同出一个值，
 * 否则 antd 的链接按钮与手写 {@code <a>} 会是两个蓝色。
 */
function linkInk(token: ResolvedToken): string {
  return readableInk(token.colorLink, token.colorBgContainer);
}

/** 租户是否显式配过品牌主色：与**当前预设自己的**解析主色不同才算配过。 */
function brandPrimaryCustomized(brand: BrandConfig, baselinePrimary: string): boolean {
  const configured = normalizeColor(brand.primaryColor);
  return Boolean(configured && configured.toLowerCase() !== baselinePrimary.toLowerCase());
}

/**
 * 预设生效时的主色：租户显式配过就用租户的，否则用预设自己的解析主色。
 *
 * <p>「暗底上放弃过深的主色」这条规则**只对租户填写的值生效**。预设自身的主色适配
 * 其自身底色：暗黑预设的 #1668dc 相对亮度 0.37，按 isDarkColor 判定为「深色」，
 * 一律换成 #f5f5f5 会把该预设的蓝色主按钮变成白色，破坏预设观感。</p>
 */
function presetPrimary(brand: BrandConfig, preset: PresetId, mode: ThemeMode): string {
  const baseline = presetBaseline(preset);
  const configured = normalizeColor(brand.primaryColor);
  if (!configured || !brandPrimaryCustomized(brand, baseline.primary)) {
    return baseline.primary;
  }
  return presetModeOf(preset, mode) === 'dark' && isDarkColor(configured)
    ? NEUTRAL_DARK.strong
    : configured;
}

/** 圆角同理：与当前预设自己的圆角不同才算租户改过。 */
function presetRadius(brand: BrandConfig, preset: PresetId): number {
  const baseline = presetBaseline(preset).radius;
  const configured = brand.borderRadius;
  if (typeof configured === 'number' && !Number.isNaN(configured) && Math.round(configured) !== baseline) {
    return clampRadius(configured);
  }
  return clampRadius(baseline);
}

function brandFontFamily(brand: BrandConfig): string {
  return typeof brand.fontFamily === 'string' && brand.fontFamily.trim()
    ? `${brand.fontFamily.trim()}, ${FONT_STACK}`
    : FONT_STACK;
}

function algorithmOf(mode: ThemeMode) {
  return mode === 'dark' ? antdTheme.darkAlgorithm : antdTheme.defaultAlgorithm;
}

/**
 * <p>预设模式下保留的结构性组件取值。
 *
 * 仅含与配色无关的骨架：菜单行高与图标尺寸、表格单元格内边距、弹窗标题字号、描述列表间距。
 * 不在此固定配色：预设的中性色阶与投影由 antd 算法派生，在此覆盖会使其退化为灰阶。
 */
function structuralComponents(radius: number): NonNullable<ThemeConfig['components']> {
  return {
    Layout: { headerHeight: 52, headerPadding: '0 20px' },
    Menu: {
      itemBorderRadius: radius,
      itemHeight: 36,
      iconSize: 15,
      activeBarWidth: 0,
      activeBarBorderWidth: 0,
    },
    Table: { cellPaddingBlock: 10, headerSplitColor: 'transparent', headerBorderRadius: radius },
    Descriptions: { titleMarginBottom: 12, itemPaddingBottom: 10 },
    Tabs: { titleFontSize: 14 },
    Modal: { titleFontSize: 15 },
    Card: { paddingLG: 16 },
  };
}

/** 组件级 token 合并：一层深即可，antd 的 components 就是「组件名 → token 表」两级结构。 */
function mergeComponents(
  base: NonNullable<ThemeConfig['components']>,
  override: ThemeConfig['components'],
): NonNullable<ThemeConfig['components']> {
  if (!override) {
    return base;
  }
  const out: Record<string, Record<string, unknown>> = { ...(base as Record<string, Record<string, unknown>>) };
  for (const [name, tokens] of Object.entries(override)) {
    if (!tokens || typeof tokens !== 'object') {
      continue;
    }
    out[name] = { ...(out[name] ?? {}), ...(tokens as Record<string, unknown>) };
  }
  return out as NonNullable<ThemeConfig['components']>;
}

/** antd 解析后的完整 token。用 ReturnType 而不是深路径 import，避免依赖 antd 内部目录结构。 */
export type ResolvedToken = ReturnType<typeof antdTheme.getDesignToken>;

/** 一次算齐「配置 + 解析结果 + 三个主色档」，避免调用方各自再推一遍导致分裂。 */
export interface ConsoleTheme {
  config: ThemeConfig;
  token: ResolvedToken;
  primary: string;
  ink: string;
  /** 品牌色当正文用时的可读档（4.5:1）。ink 只保证 3:1，够画描边不够读字。 */
  primaryText: string;
  /** 侧栏品牌占位字的可读档：侧栏底色可能与内容区不是一个基调，单独定档。 */
  brandText: string;
  /** mono 基线：中性色由 global.css 给出，不写根变量。 */
  baseline: boolean;
  /**
   * 内置预设的组件语义层（ConfigProvider 的 classNames / styles / arrow / wave）。
   *
   * <p>必须与 {@code config} 一起下发到**每一个**消费主题的 ConfigProvider ——
   * 只给 theme 不给 props，预设的半透明底、硬阴影与涟漪就会在控制台生效而在预览里消失。</p>
   */
  props: PresetProps;
}

export function resolveConsoleTheme(brand: BrandConfig, mode: ThemeMode = 'light'): ConsoleTheme {
  const preset = presetOf(brand.themePreset);
  const effectiveMode = presetModeOf(preset, mode);
  const built = buildConsoleTheme(brand, mode);
  /*
   * cssVar 在所有预设上恒定开启，含 mono 基线。
   *
   * antd 的 wrapCSSVar（@ant-design/cssinjs-utils 的 genStyleUtils）在 cssVar 开启时将子树包为
   * `<><CSSVarRegister/>{node}</>`，关闭时原样返回。因此 mono 与预设之间切换会改变 App children
   * 的元素位置，React 按位置对齐时类型不符，导致控制台整体卸载重建：SessionProvider /
   * I18nProvider / ConsoleLayout 与当前页重挂，/auth/me 与两张词条表重新请求，
   * 页面筛选、分页、滚动位置与已打开弹窗全部丢失，单次切换额外产生 6 个请求。
   *
   * 仅在控制台路径补 key：门户与两处登录页预览走 buildConsoleTheme，mono 路径仍不开启 cssVar。
   * 嵌套 ConfigProvider 未显式指定 key 时 antd 按 useId 生成唯一 key（useTheme 的 cssVarKey），
   * 故密度层、门户隔离层与预设缩略图各自持有独立作用域，与此处的 'antd' 不冲突。
   */
  const config: ThemeConfig = preset === 'mono' ? { ...built, cssVar: { key: 'antd' } } : built;
  const token = antdTheme.getDesignToken(config);
  const primary = token.colorPrimary;
  const ink = preset === 'mono'
    ? brandInk(brand, effectiveMode)
    : inkOn(primary, token.colorBgContainer, token.colorText);
  const primaryText = primaryTextInk(primary, token, config.components?.Layout);
  const brandText = brandTextInk(primary, token, config.components?.Layout);
  return { config, token, primary, ink, primaryText, brandText, baseline: preset === 'mono', props: presetProps(preset, token) };
}

/**
 * 品牌色当**正文**用时的可读档。
 *
 * <p>{@link inkOn} 的门槛是 3:1 —— 那是非文本控件（描边、图标）的档，够画选中态的边框，
 * 不够读 12px 的字。暗色预设下 colorPrimary #1677FF 派生成 #1668dc，压在近黑底上只有
 * 4.05:1，标签栏当前页、面包屑可点级、无 Logo 时的品牌占位字全部掉出 AA。</p>
 *
 * <p>三处文本落在三层不同底色上，且均不由全局 token 单独决定：
 * 标签栏 chip 使用 {@code --nx-bg}（colorBgLayout），面包屑位于内容区，使用
 * {@code components.Layout.bodyBg}。晴空蓝预设即存在该差异：colorBgLayout #f5f5f5、
 * bodyBg #f0f2f5，仅按全局 token 定档会使面包屑停留在 4.38:1。
 * 因此候选底色须纳入组件级覆盖，取对比度最低的一层作为校正基准。</p>
 *
 * <p>候选集刻意排除 headerBg 与 siderBg：部分内置预设将这两层设为异色
 * （海拔规格的顶栏即主色 #1976d2，暖棕的侧栏为深棕 #2c241c）。
 * 纳入后会把校正基准定位到正文并不落入的底色上：海拔规格将被推至 #fbfdfe，
 * 形成 1.02:1 的白底白字。侧栏品牌占位字由 {@link brandTextInk} 单独处理。</p>
 */
function primaryTextInk(
  primary: string,
  token: ResolvedToken,
  layout?: Record<string, unknown>,
): string {
  const surfaces = [
    token.colorBgLayout,
    token.colorBgContainer,
    layoutSurface(layout, 'bodyBg', token.colorBgLayout),
  ];
  const harder = surfaces.reduce((worst, bg) => (
    contrastRatio(primary, bg) < contrastRatio(primary, worst) ? bg : worst
  ));
  return readableInk(primary, harder);
}

/**
 * 侧栏品牌占位字（未配置 Logo 时显示的字符）的对比度档位。
 *
 * <p>该文本落在侧栏底色上，而内置预设中侧栏与内容区常为不同基调：暖棕为深棕侧栏配米白正文，
 * 晴空蓝为浅色侧栏配深色顶栏。因此须单独按 siderBg 定档，不可复用正文档位——
 * 后者在暖棕预设下为灰色，落在深棕侧栏上仅 2.6:1。</p>
 */
function brandTextInk(
  primary: string,
  token: ResolvedToken,
  layout?: Record<string, unknown>,
): string {
  return readableInk(primary, layoutSurface(layout, 'siderBg', token.colorBgContainer));
}

/**
 * 组件级 Layout 覆盖优先于全局 token；没配过就退回全局值。
 *
 * <p>取到的值要先合成成不透明色再交给对比度计算：玻璃预设这三层写的是
 * {@code rgba(255,255,255,.12/.18/.32)}，而 {@link rgbOf} 只接受 #rrggbb，
 * 拿 rgba 字符串去算会把整层当成纯黑 —— 于是「白底上的蓝字」被判成 5.2:1 达标，
 * 玻璃预设的品牌色文字停在 4.1:1 一动不动。半透明层实际压在全局底色上，
 * 所以就用那个全局底色当合成基底。</p>
 */
function layoutSurface(layout: Record<string, unknown> | undefined, key: string, fallback: string): string {
  const value = layout?.[key];
  if (typeof value !== 'string' || !value) {
    return fallback;
  }
  return opaqueHex(value, fallback) ?? fallback;
}

/** 品牌色压在给定底色上够不够读；不够就退回该底色下的正文色。 */
function inkOn(primary: string, panel: string, fallback: string): string {
  return contrastRatio(primary, panel) >= MIN_CONTRAST ? primary : fallback;
}

/**
 * 把解析后的 antd token 投影成手写 CSS 用的 {@code --nx-*} 变量。
 *
 * <p>为什么必须由 JS 写而不是在 CSS 里 {@code var(--ant-color-text)}：antd 5 的 cssVar 把
 * {@code --ant-*} 挂在**组件根节点**上，手写的 {@code .nx-section} 之类不是 antd 组件，
 * 无法取得该作用域。所以这里把值取出来写到 documentElement，全站一个真值。</p>
 *
 * <p>只在非 mono 预设下调用。mono 的中性色由 global.css 的 {@code :root} / {@code [data-theme='dark']}
 * 直接给出，与 NEUTRAL / NEUTRAL_DARK 逐值相等；走 antd 派生会得到 {@code rgba(38,38,38,0.88)}
 * 这类带透明度的等价值，压在彩色底上就不再等价了，基线必须避开这条路。</p>
 */
export function presetRootVars(
  token: ResolvedToken,
  primary: string,
  ink: string,
  primaryText: string,
  brandText: string,
): Record<string, string> {
  return {
    '--nx-black': token.colorTextHeading,
    '--nx-text': token.colorText,
    // 灰阶按 5:1 定档而不是刚好 4.5：辅助文字大量落在 --nx-fill（表头、JSON 块）上，
    // 那层底比面板略深/略浅，留一点余量才不会在填充面上掉出 AA
    '--nx-muted': readableInk(token.colorTextSecondary, token.colorBgContainer, 5),
    '--nx-faint': readableInk(token.colorTextTertiary, token.colorBgContainer, 5),
    '--nx-line': token.colorBorderSecondary,
    '--nx-line-strong': token.colorBorder,
    '--nx-fill': token.colorFillQuaternary,
    '--nx-bg': token.colorBgLayout,
    '--nx-panel': token.colorBgContainer,
    '--nx-danger': readableInk(token.colorErrorText, token.colorErrorBg),
    '--nx-danger-bg': token.colorErrorBg,
    '--nx-warn': readableInk(token.colorWarningText, token.colorWarningBg),
    '--nx-warn-bg': token.colorWarningBg,
    '--nx-success': readableInk(token.colorSuccessText, token.colorSuccessBg),
    '--nx-success-bg': token.colorSuccessBg,
    '--nx-info': readableInk(token.colorInfoText, token.colorInfoBg),
    '--nx-info-bg': token.colorInfoBg,
    '--nx-primary': primary,
    '--nx-primary-ink': ink,
    '--nx-primary-text': primaryText,
    '--nx-brand-text': brandText,
    '--nx-link': linkInk(token),
    '--nx-radius': `${token.borderRadius}px`,
    '--nx-radius-lg': `${token.borderRadiusLG}px`,
    '--nx-radius-sm': `${token.borderRadiusSM}px`,
    '--nx-shadow': token.boxShadow,
    '--nx-shadow-lg': token.boxShadowSecondary,
    '--nx-shadow-sm': token.boxShadowTertiary,
    '--nx-line-width': `${token.lineWidth}px`,
    '--nx-motion': token.motionDurationMid,
    '--nx-motion-slow': token.motionDurationSlow,
    '--nx-ease': token.motionEaseInOut,
    '--nx-ease-out': token.motionEaseOut,
    '--nx-hover-fill': token.colorFillTertiary,
    '--nx-active-fill': token.colorFillSecondary,
    '--nx-elevated': token.colorBgElevated,
    '--nx-font': token.fontFamily,
  };
}

/**
 * 出厂基线主题：黑白灰、直角、无渐变、无阴影。
 *
 * 平台默认品牌色就是 #111111（见 07_brand_template.sql），所以默认渲染结果与全站黑白基调一致；
 * 租户改了品牌色，控制台随之变色 —— 这正是"配置驱动 UI"要的效果。
 * 颜色与圆角都做了白名单校验：品牌配置是管理员在界面上填的自由文本，
 * 一个非法值不该让 antd 的取色算法抛异常进而白屏。
 */
function baselineTheme(brand: BrandConfig, mode: ThemeMode): ThemeConfig {
  const palette = mode === 'dark' ? NEUTRAL_DARK : NEUTRAL;
  const primary = brandPrimary(brand, mode);
  /*
   * 选中态有两种用法，对比度分开算，不能都写死 palette.strong：
   *
   * - **铺底**（Segmented 的选中药丸）：品牌色当背景。前景色沿用后端已有的那条规则
   *   （brand/impl/css/ColorUtils#contrastText，也就是接口下发、由 store/brand.tsx 注到
   *   documentElement 上的 --primary-text-color），同出一条才不会「主按钮白字、旁边药丸黑字」。
   * - **描边与文字**（Tabs 的下划线与选中页签、侧栏选中项）：品牌色是压在面板底色上的，
   *   亮色基调下一个很浅的品牌色（如 #ffd400）等于看不见，拉不开才退回最强前景色。
   *
   * 品牌色没配时 primary 恒等于 palette.strong，两条路径都退化为原有行为——
   * 默认观感保持不变，仅显式配置品牌色的租户会看到颜色传导。
   */
  const onPrimary = contrastTextOn(primary);
  const inkPrimary = brandInk(brand, mode);
  const radius = clampRadius(brand.borderRadius);
  const fontFamily = typeof brand.fontFamily === 'string' && brand.fontFamily.trim()
    ? `${brand.fontFamily.trim()}, ${FONT_STACK}`
    : FONT_STACK;

  const draft: ThemeConfig = {
    algorithm: mode === 'dark' ? antdTheme.darkAlgorithm : antdTheme.defaultAlgorithm,
    token: {
      colorPrimary: primary,
      colorInfo: INFO_SEED,
      colorLink: primary,
      colorLinkHover: palette.muted,
      colorTextBase: palette.text,
      colorBorder: palette.lineStrong,
      colorBorderSecondary: palette.line,
      colorBgLayout: palette.panel,
      ...brandSemantic(brand, 'mono'),
      borderRadius: radius,
      borderRadiusLG: radius + 1,
      borderRadiusSM: radius,
      fontSize: 14,
      fontFamily,
      wireframe: true,
      boxShadow: 'none',
      boxShadowSecondary: 'none',
    },
    components: {
      Layout: {
        headerBg: palette.panel,
        headerHeight: 52,
        headerPadding: '0 20px',
        siderBg: palette.panel,
        bodyBg: palette.panel,
        footerBg: palette.panel,
      },
      Menu: {
        itemBg: 'transparent',
        subMenuItemBg: 'transparent',
        itemSelectedBg: palette.fill,
        itemSelectedColor: inkPrimary,
        itemColor: palette.text,
        itemBorderRadius: radius,
        itemHeight: 36,
        iconSize: 15,
        activeBarWidth: 0,
        activeBarBorderWidth: 0,
      },
      Table: {
        headerBg: palette.fill,
        headerColor: palette.muted,
        headerSplitColor: 'transparent',
        borderColor: palette.line,
        rowHoverBg: palette.fill,
        cellPaddingBlock: 10,
        headerBorderRadius: 0,
      },
      Button: {
        primaryShadow: 'none',
        defaultShadow: 'none',
        dangerShadow: 'none',
        fontWeight: 400,
      },
      Card: {
        paddingLG: 16,
        boxShadowTertiary: 'none',
      },
      Descriptions: {
        titleMarginBottom: 12,
        itemPaddingBottom: 10,
      },
      Tabs: {
        inkBarColor: inkPrimary,
        itemSelectedColor: inkPrimary,
        itemHoverColor: palette.text,
        titleFontSize: 14,
      },
      Modal: {
        titleFontSize: 15,
        headerBg: palette.panel,
      },
      Tag: {
        defaultBg: palette.fill,
        defaultColor: palette.text,
      },
      Segmented: {
        itemSelectedBg: primary,
        itemSelectedColor: onPrimary,
      },
    },
  };
  applySurfaceRamp(draft);
  return draft;
}

function normalizeColor(value?: string): string | null {
  return typeof value === 'string' && /^#[0-9a-fA-F]{3,8}$/.test(value.trim()) ? value.trim() : null;
}

/** 行距密度对应的 antd 控件尺寸档。 */
export function densityComponentSize(density: DensityId): 'small' | 'medium' | 'large' {
  return density === 'compact' ? 'small' : density === 'comfortable' ? 'large' : 'medium';
}

/**
 * 行距密度对应的留白 token。
 *
 * <p>只覆盖留白，配色 / 圆角 / 描边一律不碰：那三样是产品基线（黑白灰、直角、无阴影），
 * 由品牌配置决定，不该被一个本机偏好改掉。返回的是**片段**，由 ConsoleLayout 套一层嵌套
 * ConfigProvider 与 {@link buildConsoleTheme} 合并 —— antd 继承父级 theme，这里不必重述基线。</p>
 *
 * <p>标准档返回空对象：让 buildConsoleTheme 中的 {@code cellPaddingBlock: 10} 原样生效，
 * 而不是在这儿再抄一个 10 —— 抄一遍就有了两个真值，改基线时必然漏掉一处。</p>
 */
export function densityTheme(density: DensityId): ThemeConfig {
  if (density === 'default') {
    return {};
  }
  const compact = density === 'compact';
  return {
    components: {
      Table: { cellPaddingBlock: compact ? 6 : 16, cellPaddingInline: compact ? 6 : 12 },
      Descriptions: { itemPaddingBottom: compact ? 6 : 14 },
      Card: { paddingLG: compact ? 12 : 20 },
      Form: { itemMarginBottom: compact ? 12 : 28 },
    },
  };
}

/**
 * 最低可接受对比度（WCAG 2 对图形元素与大字的 3:1）。
 *
 * 为什么不是文字的 4.5：antd 自己的默认链接色 #1677ff 压在白底上就是 4.15，
 * 本站把 4.5 当门槛的话，页签文字会退回黑色而链接仍是品牌色——那副「一半跟着品牌色、
 * 一半不跟随」的表现比全黑更像缺陷。品牌色用于文字时只要对比度达标即采用，不达标才退回。
 */
const MIN_CONTRAST = 3;

/**
 * 把 #rgb / #rgba / #rrggbb / #rrggbbaa 归一成 r、g、b 三个 0-255 通道。
 *
 * 透明度不参与取色：品牌色是实底色，带 alpha 的写法只会让算出来的亮度偏低。
 * 非法串走 `|| 0` 归到黑，与 {@link isDarkColor} 原有行为一致——调用方那边已经有
 * {@link normalizeColor} 白名单把关，这里只是不另崩一次。
 */
function rgbOf(hex: string): [number, number, number] {
  const body = hex.replace('#', '');
  const shorthand = body.length <= 4;
  const channel = (index: number) => {
    const digits = shorthand ? body[index] + body[index] : body.slice(index * 2, index * 2 + 2);
    return Number.parseInt(digits, 16) || 0;
  };
  return [channel(0), channel(1), channel(2)];
}
/** rgb → hsv。色相 0-360，饱和度与明度 0-1；无彩色时色相记 0，调用方按饱和度分流。 */
function rgbToHsv([r, g, b]: [number, number, number]): [number, number, number] {
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const delta = max - min;
  let hue = 0;
  if (delta !== 0) {
    if (max === r) {
      hue = ((g - b) / delta) % 6;
    } else if (max === g) {
      hue = (b - r) / delta + 2;
    } else {
      hue = (r - g) / delta + 4;
    }
    hue *= 60;
    if (hue < 0) {
      hue += 360;
    }
  }
  return [hue, max === 0 ? 0 : delta / max, max / 255];
}

function hsvToHex(hue: number, saturation: number, value: number): string {
  const chroma = value * saturation;
  const second = chroma * (1 - Math.abs(((hue / 60) % 2) - 1));
  const base = value - chroma;
  const sector = Math.floor(hue / 60) % 6;
  const channels = [
    [chroma, second, 0], [second, chroma, 0], [0, chroma, second],
    [0, second, chroma], [second, 0, chroma], [chroma, 0, second],
  ][sector];
  const hex = channels
    .map((channel) => Math.round((channel + base) * 255).toString(16).padStart(2, '0'))
    .join('');
  return `#${hex}`;
}

/** sRGB 的 WCAG 2 相对亮度；线性化那一步不能省，否则深蓝与深灰会被算成不同的深浅。 */
function wcagLuminance(hex: string): number {
  const [r, g, b] = rgbOf(hex);
  // 常量与后端 ColorUtils#luminance 写成一样的（0.03928 / 12.92）：两边算出的亮度必须逐位相等，
  // 否则「前端认为该给白字、后端下发深色字」这种分裂会在某个临界品牌色上真的发生
  const channel = (value: number) => {
    const v = value / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
}

/**
 * 品牌色上该放深色还是浅色文字。
 *
 * 与后端 ColorUtils#contrastText 同式同阈值（0.45），改一边必须改另一边。
 */
export function contrastTextOn(hex: string): string {
  return wcagLuminance(hex) > 0.45 ? NEUTRAL.strong : '#ffffff';
}

/** 两个颜色的对比度（1–21）。 */
function contrastRatio(a: string, b: string): number {
  const la = wcagLuminance(a);
  const lb = wcagLuminance(b);
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
}

/** 相对亮度低于阈值即视为深色；仅用于「暗底上是否放弃该品牌色」这一个判断。 */
function isDarkColor(hex: string): boolean {
  const [r, g, b] = rgbOf(hex);
  const luminance = (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255;
  return luminance < 0.4;
}

/**
 * 把语义前景色沿自身色相压深（暗底则提亮）到与给定底色至少 4.5:1。
 *
 * <p>antd 的语义前景取色板第 7 档、底色取第 1 档，这一对对比度不足：
 * 亮色下 {@code #52c41a} 位于 {@code #f6ffed} 上只有 2.21:1，金色那一组更低至 1.83:1。
 * 状态标签是长表格中运维最先查看的一列，无法辨读即失去该列的作用。</p>
 *
 * <p>只动前景、不动底色，所以预设的语义调性原样保留；朝黑/朝白线性混合保持色相不变，
 * 二分 14 次取「刚好达标」的最小混合量，避免一律压成近黑而丢掉绿/金/红的区分。</p>
 */
const READABLE_INK_CACHE = new Map<string, string>();

export function readableInk(ink: string, bg: string, min = 4.5): string {
  const cacheKey = `${ink}|${bg}|${min}`;
  const cached = READABLE_INK_CACHE.get(cacheKey);
  if (cached !== undefined) {
    return cached;
  }
  const result = computeReadableInk(ink, bg, min);
  READABLE_INK_CACHE.set(cacheKey, result);
  return result;
}

/**
 * 把 {@code rgb()/rgba()} 按给定底色压成不透明 #rrggbb。
 *
 * <p>antd 默认算法派生的文字色是 {@code rgba(0,0,0,0.65)} 这类半透明写法，
 * 直接用其计算对比度会视为纯黑，使视觉上很淡的辅助文字被算成 21:1。
 * 先按真实底色合成一次，后续的亮度公式才成立。</p>
 */
function opaqueHex(color: string, bg: string): string | null {
  if (color.startsWith('#')) {
    return color;
  }
  const matched = /^rgba?\(([^)]+)\)$/.exec(color.trim());
  if (!matched || !bg.startsWith('#')) {
    return null;
  }
  const parts = matched[1].split(/[,/\s]+/).filter(Boolean).map(Number);
  if (parts.length < 3 || parts.some((value) => Number.isNaN(value))) {
    return null;
  }
  const alpha = parts.length > 3 ? Math.min(1, Math.max(0, parts[3])) : 1;
  const base = rgbOf(bg);
  return `#${[0, 1, 2]
    .map((index) => Math.round(parts[index] * alpha + base[index] * (1 - alpha)).toString(16).padStart(2, '0'))
    .join('')}`;
}

function computeReadableInk(ink: string, bg: string, min: number): string {
  const flat = opaqueHex(ink, bg);
  // 底色恒为 #rrggbb；出现其他写法时原样放过，不在这里抛异常导致白屏
  if (!flat || !bg.startsWith('#') || contrastRatio(flat, bg) >= min) {
    return ink;
  }
  const channels = rgbOf(flat);
  const target = wcagLuminance(bg) > 0.35 ? 0 : 255;
  const mix = (ratio: number) => `#${channels
    .map((channel) => Math.round(channel + (target - channel) * ratio).toString(16).padStart(2, '0'))
    .join('')}`;
  let lo = 0;
  let hi = 1;
  for (let step = 0; step < 14; step += 1) {
    const mid = (lo + hi) / 2;
    if (contrastRatio(mix(mid), bg) >= min) {
      hi = mid;
    } else {
      lo = mid;
    }
  }
  return mix(hi);
}

/**
 * 圆角上限。须与后端 {@code BrandThemeCatalog.MAX_BORDER_RADIUS} 保持同值。
 *
 * <p>粗描边预设的圆角为 18px，上限低于该值会被截断，导致预览与实际渲染不一致。</p>
 */
export const MAX_BORDER_RADIUS = 20;

function clampRadius(value?: number): number {
  if (typeof value !== 'number' || Number.isNaN(value)) {
    return FACTORY_RADIUS;
  }
  return Math.min(MAX_BORDER_RADIUS, Math.max(0, Math.round(value)));
}
