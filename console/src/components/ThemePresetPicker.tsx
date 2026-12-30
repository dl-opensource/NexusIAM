import { useCallback, useEffect, useMemo, useState, type KeyboardEvent } from 'react';
import { Button, Card, ConfigProvider, Input, Tag, Tooltip } from 'antd';
import { CheckOutlined } from '@ant-design/icons';
import { get, reasonOf } from '@/api/client';
import { Hint, ToneTag } from '@/components/ui';
import { presetOf } from '@/theme/presets';
import {
  contrastTextOn,
  portalThemeScope,
  presetModeOf,
  resolveConsoleTheme,
  themeModeOf,
} from '@/theme/tokens';

/** com.nexusiam.brand.vo.BrandThemeCatalogVO.Preset：字段名与保存草稿的请求体一一对应 */
export interface ThemePreset {
  /** 选择器内的唯一键。内置就是预设编码；自建是 `${scope}:${code}`，两个范围可以同名 */
  code: string;
  name: string;
  description?: string | null;
  primaryColor: string;
  secondaryColor: string;
  successColor: string;
  warningColor: string;
  errorColor: string;
  colorScheme: string;
  borderRadius: number;
  fontFamily?: string | null;
  loginBackgroundType: string;
  loginBackgroundValue?: string | null;
  notes: string[];
  /** 该组标量对应的内置预设 code。自建主题同样具备：即作者选定的基础预设 */
  themePreset?: string | null;
  /** 仅自建主题具备：用于回主题库定位对应条目 */
  custom?: { scope: ThemeScope; code: string };
}

export type ThemeScope = 'PLATFORM' | 'TENANT';

/** com.nexusiam.brand.vo.BrandThemeVO.Spec */
export interface ThemeSpec {
  code: string;
  name: string;
  description?: string | null;
  primaryColor: string;
  secondaryColor: string;
  successColor: string;
  warningColor: string;
  errorColor: string;
  colorScheme: string;
  borderRadius: number;
  fontFamily?: string | null;
  loginBackgroundType: string;
  loginBackgroundValue?: string | null;
  notes: string[];
  themePreset?: string | null;
}

/** com.nexusiam.brand.vo.BrandThemeVO */
export interface ThemeLibraryEntry {
  code: string;
  scope: ThemeScope;
  tenantId: number;
  published?: ThemeSpec | null;
  draft?: ThemeSpec | null;
  publishedVersion?: number | null;
  draftVersion?: number | null;
  publishedAt?: string | null;
  publishedBy?: string | null;
  editable: boolean;
}

interface ThemePresetGroup {
  category: string;
  items: ThemePreset[];
}

export interface ColorSwatch {
  color: string;
  name: string;
}

export interface ThemeCatalog {
  presets: ThemePresetGroup[];
  swatches: ColorSwatch[];
  radiusMax?: number;
}

interface ThemeCatalogState {
  catalog: ThemeCatalog | null;
  /** 自建主题（含未发布草稿），主题库抽屉的数据源 */
  library: ThemeLibraryEntry[];
  loading: boolean;
  error: string | null;
  reload: () => void;
}

const CUSTOM_GROUPS: Array<{ scope: ThemeScope; category: string }> = [
  { scope: 'PLATFORM', category: '平台自建主题' },
  { scope: 'TENANT', category: '本租户自建主题' },
];

/**
 * 自建主题 → 选择器卡片。
 *
 * <p><b>只收已发布版</b>：草稿是作者尚未定稿的内容，并入选择器会使其他管理员应用到
 * 随时可能变更的配色。草稿在主题库抽屉中单独载入。</p>
 */
function customGroups(entries: ThemeLibraryEntry[]): ThemePresetGroup[] {
  const groups: ThemePresetGroup[] = [];
  CUSTOM_GROUPS.forEach(({ scope, category }) => {
    const items = entries
      .filter((entry) => entry.scope === scope && entry.published)
      .map((entry) => ({
        ...(entry.published as ThemeSpec),
        code: `${scope}:${entry.code}`,
        custom: { scope, code: entry.code },
      }));
    if (items.length > 0) {
      groups.push({ category, items });
    }
  });
  return groups;
}

/**
 * 取预设目录 + 自建主题库。形态与 AppsPage 的 useAppTemplateCatalog 一致：
 * 静默请求、失败可重试、卸载后不写 state。
 *
 * <p>两个端点一并获取：静态目录与租户级主题库对界面是同一件事（「有哪些主题可选」），
 * 分成两个 hook 会使选择器出现「内置先渲染、自建随后插入」的跳动。</p>
 */
export function useThemeCatalog(enabled = true): ThemeCatalogState {
  const [catalog, setCatalog] = useState<ThemeCatalog | null>(null);
  const [library, setLibrary] = useState<ThemeLibraryEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    if (!enabled) {
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    Promise.all([
      get<ThemeCatalog>('/api/v1/brand/themes', undefined, { silent: true }),
      get<ThemeLibraryEntry[]>('/api/v1/brand/themes/library', undefined, { silent: true }),
    ]).then(
      ([data, entries]) => {
        if (cancelled) {
          return;
        }
        const list = entries ?? [];
        setLibrary(list);
        setCatalog({
          presets: [...(data?.presets ?? []), ...customGroups(list)],
          swatches: data?.swatches ?? [],
          radiusMax: data?.radiusMax,
        });
        setLoading(false);
      },
      (cause: unknown) => {
        if (cancelled) {
          return;
        }
        setCatalog(null);
        setLibrary([]);
        setError(reasonOf(cause));
        setLoading(false);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [enabled, nonce]);

  const reload = useCallback(() => setNonce((value) => value + 1), []);
  return { catalog, library, loading, error, reload };
}

/**
 * 一套主题的缩略预览：**真的 antd 组件**，不是手画的色块。
 *
 * <p>缩略图不能只用三个 div（一条灰杠 + 一个描边框 + 一块主色）：那只能表达主色和圆角，
 * 描边宽度、投影、字体、语义色、控件密度均无法体现。15 套中有一半的主色是同一个蓝，
 * 卡片外观完全相同，选择主题只能依赖名称。每张卡片内是一个独立 ConfigProvider 下的
 * Card + Input + Button + Tag，圆角 / 描边 / 投影 / 主色 / 成功色全部由 antd 按该套契约实际计算。</p>
 *
 * <p>三处隔离缺一不可：
 * <ul>
 *   <li>{@code inherit: false} —— 嵌套 ConfigProvider 默认合并父级 token 与 components，
 *       不断开继承时每张卡片都会被控制台当前主题覆盖，15 张再次变得相同。</li>
 *   <li>每张卡片一个独立的 {@code cssVar.key} —— antd 6 默认开启 CSS 变量，同一个 key
 *       只有一份变量声明，后注入的会覆盖先注入的，15 张会一起变成最后一套的颜色。</li>
 *   <li>独立的 {@code --nx-*} 作用域 —— 手写质感层读取这些变量，继承文档上的值
 *       会使亮色主题在暗色控制台中渲染为暗底。</li>
 * </ul></p>
 *
 * <p>预览中的控件全部 {@code tabIndex=-1} 且整块 {@code pointerEvents:none} + {@code aria-hidden}：
 * 卡片本身才是可点击可聚焦的元素，读屏与 Tab 键都不应落入缩略图内的输入框。</p>
 */
export function PresetThumb({ preset }: { preset: ThemeSpec }) {
  // 内置目录的 VO 只有 code，没有 themePreset；自建主题才带 themePreset 声明其基于哪套预设。
  // 只读 themePreset 会使 15 张内置缩略图全部退回 mono：主色与圆角为显式传入因此显示正确，
  // 语义色、组件契约与手写质感层却全为基线值，预览与真实门户不一致。
  const pid = presetOf(preset.themePreset ?? preset.code);
  const mode = presetModeOf(pid, themeModeOf(preset.colorScheme));
  const resolved = useMemo(
    () => resolveConsoleTheme(
      {
        themePreset: pid,
        primaryColor: preset.primaryColor,
        colorScheme: preset.colorScheme,
        borderRadius: preset.borderRadius,
        fontFamily: preset.fontFamily ?? undefined,
      },
      mode,
    ),
    [pid, preset.primaryColor, preset.colorScheme, preset.borderRadius, preset.fontFamily, mode],
  );
  const theme = useMemo(
    () => ({
      ...resolved.config,
      inherit: false as const,
      // key 里的冒号来自自建主题的 `${scope}:${code}`，换成连字符才是合法的 CSS 标识符片段
      cssVar: { key: `nxpv-${preset.code.replace(/[^a-zA-Z0-9]/g, '-')}` },
    }),
    [resolved, preset.code],
  );
  const scope = useMemo(
    () => portalThemeScope(mode, resolved.primary, resolved),
    [mode, resolved],
  );

  // IMAGE 的取值是地址而不是 CSS 背景值，直接写入 background 会使整块无法渲染。
  // 包装方式与 LoginShell.backgroundStyle 一致：JSON.stringify 为合法 CSS 字符串，同时阻止引号注入
  const image = preset.loginBackgroundType === 'IMAGE' && preset.loginBackgroundValue
    ? `url(${JSON.stringify(preset.loginBackgroundValue)})`
    : undefined;
  const background = image ? 'var(--nx-panel)' : preset.loginBackgroundValue || 'var(--nx-panel)';

  return (
    <div
      className="nx-preset-thumb"
      data-preset={pid}
      aria-hidden="true"
      style={{
        ...scope,
        height: 104,
        background,
        backgroundImage: image,
        backgroundSize: image ? 'cover' : undefined,
        backgroundPosition: image ? 'center' : undefined,
        border: 'var(--nx-line-width) solid var(--nx-line)',
        borderRadius: 'var(--nx-radius)',
        display: 'flex',
        alignItems: 'center',
        padding: '0 10px',
        overflow: 'hidden',
        pointerEvents: 'none',
      }}
    >
      <ConfigProvider theme={theme} {...resolved.props} componentSize="small">
        <Card size="small" style={{ width: '100%' }} styles={{ body: { padding: '8px 10px' } }}>
          <div style={{ display: 'grid', gap: 6 }}>
            <Input size="small" tabIndex={-1} placeholder="用户名" />
            <Button size="small" type="primary" block tabIndex={-1}>登录</Button>
            <div style={{ display: 'flex', gap: 4 }}>
              <ToneTag tone="success" tabIndex={-1} style={{ margin: 0, fontSize: 11 }}>已启用</ToneTag>
              <Tag tabIndex={-1} style={{ margin: 0, fontSize: 11 }}>默认</Tag>
            </div>
          </div>
        </Card>
      </ConfigProvider>
    </div>
  );
}

export interface ThemePresetPickerProps {
  catalog: ThemeCatalog | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
  /** 当前表单里的观感项，用来标出「正在用哪一套」 */
  current: {
    themePreset?: string | null;
    primaryColor?: string;
    colorScheme?: string;
    borderRadius?: number | null;
  };
  disabled?: boolean;
  onApply: (preset: ThemePreset) => void;
}

/** 自建主题没有自己的 code 列，只能按它声明的那几项标量是否与表单全等来认 */
function sameScalars(preset: ThemePreset, current: ThemePresetPickerProps['current']): boolean {
  return preset.primaryColor.toLowerCase() === (current.primaryColor ?? '').toLowerCase()
    && preset.colorScheme === (current.colorScheme || 'LIGHT')
    && preset.borderRadius === (current.borderRadius ?? 2);
}

/**
 * 内置预设选择器。
 *
 * <p>内置预设按 {@code themePreset} 列识别，不用「主色 + 明暗 + 圆角」三项全等反推：
 * 该反推在操作员修改主色后即无法识别，面板会显示「当前配色不对应任何主题」，
 * 而实际使用的仍是该预设、仅主色不同。按 code 识别并在卡片上标出
 * 「已改主色 / 圆角」，与实际情况一致。</p>
 *
 * <p>自建主题仍按标量全等识别：其落库后即为对应的品牌字段加一个基础预设 code，
 * 库中不存在记录「使用了哪条自建主题」的列。两者同时命中时优先自建（更具体）。</p>
 */
export function ThemePresetPicker({
  catalog,
  loading,
  error,
  onRetry,
  current,
  disabled,
  onApply,
}: ThemePresetPickerProps) {
  const groups = catalog?.presets ?? [];
  const all = groups.flatMap((group) => group.items);
  const code = presetOf(current.themePreset);
  const custom = all.find((preset) => preset.custom && sameScalars(preset, current));
  const active = custom ?? all.find((preset) => !preset.custom && preset.code === code);
  const tweaked = active && !active.custom && !sameScalars(active, current);

  if (error) {
    return (
      <Hint>
        主题目录读取失败：{error}
        <Button size="small" type="link" onClick={onRetry}>重试</Button>
      </Hint>
    );
  }
  if (loading && all.length === 0) {
    return <Hint>主题目录加载中…</Hint>;
  }
  if (all.length === 0) {
    return <Hint>没有可用的主题</Hint>;
  }

  const onKey = (event: KeyboardEvent<HTMLDivElement>, preset: ThemePreset) => {
    if (disabled) {
      return;
    }
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      onApply(preset);
    }
  };

  return (
    <div>
      {groups.map((group) => (
        <div key={group.category} style={{ marginBottom: 12 }}>
          <div style={{ fontSize: 12, color: 'var(--nx-muted)', marginBottom: 6 }}>{group.category}</div>
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fill, minmax(180px, 1fr))',
              gap: 10,
            }}
          >
            {group.items.map((preset) => {
              const selected = active?.code === preset.code;
              return (
                <Tooltip key={preset.code} title={preset.description}>
                  <div
                    role="button"
                    tabIndex={disabled ? -1 : 0}
                    aria-disabled={disabled}
                    aria-pressed={selected}
                    aria-label={`${preset.name}，主色 ${preset.primaryColor}，圆角 ${preset.borderRadius} 像素`}
                    onClick={() => { if (!disabled) { onApply(preset); } }}
                    onKeyDown={(event) => onKey(event, preset)}
                    className="nx-preset-card"
                    style={{
                      padding: 4,
                      textAlign: 'left',
                      background: 'var(--nx-panel)',
                      cursor: disabled ? 'not-allowed' : 'pointer',
                      opacity: disabled ? 0.55 : 1,
                      border: `var(--nx-line-width) solid ${selected ? 'var(--nx-primary-ink)' : 'var(--nx-line)'}`,
                      borderRadius: 'var(--nx-radius)',
                    }}
                  >
                    <PresetThumb preset={preset} />
                    <div style={{ display: 'flex', alignItems: 'center', gap: 4, padding: '5px 2px 1px' }}>
                      <span style={{ fontSize: 13 }}>{preset.name}</span>
                      {selected ? <CheckOutlined style={{ fontSize: 11, color: 'var(--nx-primary-ink)' }} /> : null}
                      {selected && tweaked ? (
                        <span style={{ fontSize: 11, color: 'var(--nx-muted)' }}>已改配色</span>
                      ) : null}
                    </div>
                    <div className="nx-mono" style={{ fontSize: 11, color: 'var(--nx-muted)', padding: '0 2px 2px' }}>
                      {preset.primaryColor} · {preset.borderRadius}px · {preset.colorScheme === 'DARK' ? '暗' : '亮'}
                    </div>
                  </div>
                </Tooltip>
              );
            })}
          </div>
        </div>
      ))}
      {active ? (
        <div style={{ fontSize: 12, color: 'var(--nx-muted)', lineHeight: 1.7 }}>
          <div>{active.description}</div>
          {active.notes.map((note) => (
            <div key={note}>· {note}</div>
          ))}
          {tweaked ? (
            <div>· 主色或圆角已被修改为与该预设不同的值；再次点击卡片即可整套复位。</div>
          ) : null}
        </div>
      ) : (
        <Hint>当前观感不对应任何主题。点击一张卡片即可整套应用。</Hint>
      )}
    </div>
  );
}

export interface PrimarySwatchesProps {
  swatches: ColorSwatch[];
  value?: string;
  disabled?: boolean;
  onPick: (color: string) => void;
}

/** 主色快捷色板；自定义色仍走旁边的取色器。 */
export function PrimarySwatches({ swatches, value, disabled, onPick }: PrimarySwatchesProps) {
  if (swatches.length === 0) {
    return null;
  }
  const selected = (value ?? '').toLowerCase();
  return (
    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
      {swatches.map((swatch) => {
        const active = swatch.color.toLowerCase() === selected;
        return (
          <Tooltip key={swatch.color} title={`${swatch.name} ${swatch.color}`}>
            <button
              type="button"
              disabled={disabled}
              aria-label={`${swatch.name} ${swatch.color}`}
              aria-pressed={active}
              onClick={() => onPick(swatch.color)}
              style={{
                width: 22,
                height: 22,
                padding: 0,
                background: swatch.color,
                border: active ? '2px solid var(--nx-primary-ink)' : 'var(--nx-line-width) solid var(--nx-line-strong)',
                borderRadius: 'var(--nx-radius-sm)',
                cursor: disabled ? 'not-allowed' : 'pointer',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              {/* 勾的颜色按色块自己算：浅色块（#ffd400 / #ffffff）上画白勾等于看不见 */}
              {active ? <CheckOutlined style={{ fontSize: 11, color: contrastTextOn(swatch.color) }} /> : null}
            </button>
          </Tooltip>
        );
      })}
    </div>
  );
}
