import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useState,
  type ReactNode,
} from 'react';

/**
 * 控制台外壳的界面偏好（布局 / 尺寸 / 面包屑 / 标签页 / 小部件）。
 *
 * <p>它是**每台设备各自的观感选择**，因此存 localStorage，不进后端、不跟随账号：
 * 同一用户更换设备后重新排版属于正常预期，布局变更不应影响其他用户。
 * 品牌配色（主色、圆角、明暗基调的默认值）仍完全由后端下发，两者不重叠。</p>
 *
 * <p>明暗模式刻意**不**并入：{@code store/theme.tsx} 已有「用户显式选择 ↔ 跟随品牌
 * colorScheme」的三档语义与独立存储键，重复存储会产生两个真值来源。</p>
 */
const STORAGE_KEY = 'nexusiam.console.preferences';
/**
 * 导览进度单独一个键，不并入偏好。
 *
 * <p>偏好描述界面外观，导览进度描述该用户是否已查看介绍。两者合并的后果明确：
 * dirty 由整份偏好与默认值比对得出，查看一次导览就会使「恢复默认」持续可用，
 * 而用户并未修改任何外观项。</p>
 */
const TOUR_KEY = 'nexusiam.console.tour';

/** 外壳布局种类，取值见 {@link LAYOUT_OPTIONS}。 */
export type LayoutId = 'vertical' | 'two-column' | 'sidebar-nav' | 'mixed-vertical' | 'mixed-two-column';

/**
 * 一个布局的构成参数：外壳不按 id 分支写五套 JSX，而是读取这三个正交参数组合生成。
 *
 * <p>本仓菜单只有「分组 → 页面」两级，所以「双列」这件事只可能发生在分组与页面之间；
 * 五档的差别因此全部落在**同一份数据画在哪个位置**上，而不是五种互不相干的结构。</p>
 */
export interface LayoutShape {
  /** 品牌标识（Logo + 平台名）画在哪里 */
  brand: 'header' | 'sider';
  /** 一级分组放在哪里：侧栏内的可展开子菜单 / 侧栏图标窄列 / 顶栏横向菜单 */
  groups: 'sider' | 'rail' | 'header';
  /** 顶栏排数；2 表示品牌与工具占第一排、一级分组单独占第二排 */
  headerRows: 1 | 2;
}

export interface LayoutOption {
  id: LayoutId;
  label: string;
  /** 直接说明这档把分组和页面各放在哪，避免用户靠名字猜 */
  description: string;
  shape: LayoutShape;
}

/**
 * 五种布局。菜单只有「分组 → 页面」两级，形状按此定义：
 *
 * <p>「混合双列」落到**顶栏双排**而不是左侧双列：左侧双列已经被「双列菜单」占用
 * （两级数据只能切出一对图标列 + 列表）。顶栏双排让一级分组不再和工具、头像抢同一行的
 * 宽度，也避免同一批分组在三个位置各画一遍。</p>
 */
export const LAYOUT_OPTIONS: LayoutOption[] = [
  {
    id: 'vertical',
    label: '垂直',
    description: '顶栏一条，侧栏是「分组 → 页面」两级嵌套菜单',
    shape: { brand: 'header', groups: 'sider', headerRows: 1 },
  },
  {
    id: 'two-column',
    label: '双列菜单',
    description: '最左侧分组图标窄列，第二列是当前分组的页面',
    shape: { brand: 'header', groups: 'rail', headerRows: 1 },
  },
  {
    id: 'sidebar-nav',
    label: '侧边导航',
    description: '品牌与两级菜单都在侧栏，顶栏只剩面包屑与小部件、头像',
    shape: { brand: 'sider', groups: 'sider', headerRows: 1 },
  },
  {
    id: 'mixed-vertical',
    label: '混合垂直',
    description: '一级分组横向放在顶栏（与工具同排，窄屏自动让出第二排），侧栏只列当前分组的页面',
    shape: { brand: 'header', groups: 'header', headerRows: 1 },
  },
  {
    id: 'mixed-two-column',
    label: '混合双列',
    description: '顶栏双排：品牌与小部件一排、一级分组一排，侧栏只列当前分组的页面',
    shape: { brand: 'header', groups: 'header', headerRows: 2 },
  },
];

export const LAYOUT_IDS: LayoutId[] = LAYOUT_OPTIONS.map((option) => option.id);

export function layoutOption(id: LayoutId): LayoutOption {
  return LAYOUT_OPTIONS.find((option) => option.id === id) ?? LAYOUT_OPTIONS[0];
}

/** 各可调项的边界；界面上的 Slider/InputNumber 与这里的钳制必须同一段，否则会出现「存进去回不来」。 */
export const LAYOUT_LIMITS = {
  siderWidth: { min: 160, max: 320 },
  siderCollapsedWidth: { min: 48, max: 96 },
  headerHeight: { min: 44, max: 72 },
  tabsMax: { min: 5, max: 30 },
} as const;

export interface BreadcrumbPrefs {
  show: boolean;
  /** 第一项是否渲染「首页」；关闭后直接从分组名开始 */
  showHome: boolean;
  /** 层级上是否带图标；窄屏下该列会先被省略号截断 */
  showIcon: boolean;
}

export interface TabsPrefs {
  show: boolean;
  showIcon: boolean;
  /** 关掉后标签集合只活在本次会话，刷新即回到「仅当前页」 */
  persist: boolean;
  /** 超出上限时从最左边（最早打开的）开始淘汰，当前页永不被淘汰 */
  max: number;
}

export type WidgetId = 'search' | 'refresh' | 'fullscreen' | 'language' | 'theme' | 'shortcuts';

/**
 * 行距密度。它是本机偏好而不是品牌配置：同一个人盯审计日志时想要一屏更多行，
 * 看详情时想要松一点，行距变更不应影响其他用户。
 *
 * <p>只影响留白与控件尺寸，不动配色、圆角与描边 —— 那三样是产品基线，由品牌配置决定。</p>
 */
export type DensityId = 'compact' | 'default' | 'comfortable';

export const DENSITY_OPTIONS: { id: DensityId; label: string; description: string }[] = [
  { id: 'compact', label: '紧凑', description: '表格行更矮、控件更小，一屏能看更多行' },
  { id: 'default', label: '标准', description: '出厂留白' },
  { id: 'comfortable', label: '宽松', description: '行距与控件更大，适合触屏与长时间阅读' },
];

const DENSITY_IDS: DensityId[] = DENSITY_OPTIONS.map((option) => option.id);

export interface WidgetPrefs {
  search: boolean;
  refresh: boolean;
  fullscreen: boolean;
  language: boolean;
  theme: boolean;
  /** 键盘快捷键帮助，只在桌面渲染 */
  shortcuts: boolean;
}

export interface ConsolePreferences {
  layout: LayoutId;
  siderWidth: number;
  siderCollapsedWidth: number;
  headerHeight: number;
  /** 开：顶栏与侧栏吸顶，内容随整页滚；关：整页一起滚，顶栏随之划走 */
  fixedHeader: boolean;
  /** 侧栏分组互斥展开（手风琴） */
  menuAccordion: boolean;
  density: DensityId;
  breadcrumb: BreadcrumbPrefs;
  tabs: TabsPrefs;
  widgets: WidgetPrefs;
  /** 操作者水印：把当前账号与租户淡淡铺在内容层下面，截屏外传时能追到人 */
  watermark: boolean;
}

export const DEFAULT_PREFERENCES: ConsolePreferences = {
  layout: 'vertical',
  siderWidth: 212,
  siderCollapsedWidth: 56,
  headerHeight: 52,
  fixedHeader: true,
  menuAccordion: false,
  density: 'default',
  breadcrumb: { show: true, showHome: true, showIcon: false },
  tabs: { show: true, showIcon: false, persist: true, max: 12 },
  widgets: { search: true, refresh: true, fullscreen: true, language: true, theme: true, shortcuts: true },
  watermark: false,
};

interface PreferencesValue {
  prefs: ConsolePreferences;
  setLayout: (layout: LayoutId) => void;
  setNumber: (key: 'siderWidth' | 'siderCollapsedWidth' | 'headerHeight' | 'max', value: number) => void;
  setBreadcrumb: (patch: Partial<BreadcrumbPrefs>) => void;
  setTabs: (patch: Partial<TabsPrefs>) => void;
  setWidgets: (patch: Partial<WidgetPrefs>) => void;
  setFixedHeader: (fixed: boolean) => void;
  setMenuAccordion: (accordion: boolean) => void;
  setDensity: (density: DensityId) => void;
  setWatermark: (on: boolean) => void;
  reset: () => void;
  /** 是否偏离默认值，用于决定「恢复默认」按钮是否可用 */
  dirty: boolean;
  /** 看过导览没有：只决定概览页那条邀请还显不显示，不影响任何外观 */
  tourSeen: boolean;
  tourOpen: boolean;
  openTour: () => void;
  /** 关闭即视为看过：中途退出的人不该每次进概览都被再问一遍 */
  closeTour: () => void;
}

const PreferencesContext = createContext<PreferencesValue | null>(null);

export function PreferencesProvider({ children }: { children: ReactNode }) {
  const [prefs, setPrefs] = useState<ConsolePreferences>(() => merge(readStored()));
  const [tourSeen, setTourSeen] = useState(() => {
    try {
      return localStorage.getItem(TOUR_KEY) === 'seen';
    } catch {
      // 读不到就当没看过：最坏结果是多显示一条可关闭的邀请，不影响任何功能
      return false;
    }
  });
  const [tourOpen, setTourOpen] = useState(false);

  const openTour = useCallback(() => setTourOpen(true), []);
  const closeTour = useCallback(() => {
    setTourOpen(false);
    setTourSeen(true);
    try {
      localStorage.setItem(TOUR_KEY, 'seen');
    } catch {
      // 隐私模式下写不进去：本次会话里不再问，下次重新邀请也可以接受
    }
  }, []);

  const write = useCallback((next: ConsolePreferences) => {
    setPrefs(next);
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } catch {
      // 隐私模式下 localStorage 会抛：偏好只在本次会话里生效即可，不该弹错误打断操作
    }
  }, []);

  const setLayout = useCallback((layout: LayoutId) => write({ ...prefs, layout }), [prefs, write]);
  const setFixedHeader = useCallback(
    (fixedHeader: boolean) => write({ ...prefs, fixedHeader }),
    [prefs, write],
  );
  const setMenuAccordion = useCallback(
    (menuAccordion: boolean) => write({ ...prefs, menuAccordion }),
    [prefs, write],
  );
  const setBreadcrumb = useCallback(
    (patch: Partial<BreadcrumbPrefs>) => write({ ...prefs, breadcrumb: { ...prefs.breadcrumb, ...patch } }),
    [prefs, write],
  );
  const setDensity = useCallback((density: DensityId) => write({ ...prefs, density }), [prefs, write]);
  const setWatermark = useCallback((watermark: boolean) => write({ ...prefs, watermark }), [prefs, write]);
  const setTabs = useCallback(
    (patch: Partial<TabsPrefs>) => write({ ...prefs, tabs: { ...prefs.tabs, ...patch } }),
    [prefs, write],
  );
  const setWidgets = useCallback(
    (patch: Partial<WidgetPrefs>) => write({ ...prefs, widgets: { ...prefs.widgets, ...patch } }),
    [prefs, write],
  );

  /**
   * 数字项统一走这一条：`max` 属于标签页段，其余是顶层标量。
   *
   * 为什么不信任界面上限：偏好是 JSON，直接改过 localStorage 或旧版本存下的字段都可能在
   * 下一次读取时带进一个把布局挤没的值（侧栏 5000px 时页面仍然能渲染，只是谁也点不到）。
   */
  const setNumber = useCallback<PreferencesValue['setNumber']>(
    (key, value) => {
      const safe = sanitizeNumber(key, value);
      if (key === 'max') {
        write({ ...prefs, tabs: { ...prefs.tabs, max: safe } });
        return;
      }
      write({ ...prefs, [key]: safe } as ConsolePreferences);
    },
    [prefs, write],
  );

  const reset = useCallback(() => {
    setPrefs(DEFAULT_PREFERENCES);
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {
      // 删不掉也无所谓：state 已经回到默认值，下次写入会覆盖
    }
  }, []);

  const dirty = useMemo(() => JSON.stringify(prefs) !== JSON.stringify(DEFAULT_PREFERENCES), [prefs]);

  const value = useMemo<PreferencesValue>(
    () => ({
      prefs,
      setLayout,
      setNumber,
      setBreadcrumb,
      setTabs,
      setWidgets,
      setFixedHeader,
      setMenuAccordion,
      setDensity,
      setWatermark,
      reset,
      dirty,
      tourSeen,
      tourOpen,
      openTour,
      closeTour,
    }),
    [prefs, setLayout, setNumber, setBreadcrumb, setTabs, setWidgets, setFixedHeader, setMenuAccordion, setDensity, setWatermark, reset, dirty, tourSeen, tourOpen, openTour, closeTour],
  );

  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>;
}

export function usePreferences(): PreferencesValue {
  const context = useContext(PreferencesContext);
  if (!context) {
    throw new Error('usePreferences 必须在 PreferencesProvider 内部使用');
  }
  return context;
}

function sanitizeNumber(key: 'siderWidth' | 'siderCollapsedWidth' | 'headerHeight' | 'max', value: number): number {
  const limit = key === 'max' ? LAYOUT_LIMITS.tabsMax : LAYOUT_LIMITS[key];
  const rounded = Math.round(Number(value));
  if (!Number.isFinite(rounded)) {
    return DEFAULT_PREFERENCES[key === 'max' ? 'siderWidth' : key];
  }
  return Math.min(limit.max, Math.max(limit.min, rounded));
}

/**
 * 把 localStorage 里的任意 JSON 归一成一份完整、边界内的偏好。
 *
 * <p>逐字段取而不是整体覆盖：新增一个偏好项时，老版本存储的值不能清除新字段，
 * 也不能因为缺字段就在渲染时读到 undefined（`calc(100vh - undefined px)` 会让侧栏塌掉）。</p>
 */
function merge(raw: unknown): ConsolePreferences {
  const source = isRecord(raw) ? raw : {};
  const number = (value: unknown, fallback: number, limit: { min: number; max: number }): number => {
    if (typeof value !== 'number' && typeof value !== 'string') {
      return fallback;
    }
    const rounded = Math.round(Number(value));
    if (!Number.isFinite(rounded)) {
      return fallback;
    }
    return Math.min(limit.max, Math.max(limit.min, rounded));
  };
  const bool = (value: unknown, fallback: boolean): boolean => (typeof value === 'boolean' ? value : fallback);
  const flags = <K extends string>(value: unknown, fallback: Record<K, boolean>, keys: K[]): Record<K, boolean> => {
    const input = isRecord(value) ? value : {};
    const output = { ...fallback } as Record<K, boolean>;
    keys.forEach((key) => {
      output[key] = bool(input[key], fallback[key]);
    });
    return output as Record<K, boolean>;
  };

  // 折叠宽度不能大过展开宽度，否则「展开侧栏」会让菜单更窄
  const siderWidth = number(source.siderWidth, DEFAULT_PREFERENCES.siderWidth, LAYOUT_LIMITS.siderWidth);
  const siderCollapsedWidth = Math.min(
    number(source.siderCollapsedWidth, DEFAULT_PREFERENCES.siderCollapsedWidth, LAYOUT_LIMITS.siderCollapsedWidth),
    siderWidth,
  );

  return {
    layout: LAYOUT_IDS.includes(source.layout as LayoutId) ? (source.layout as LayoutId) : DEFAULT_PREFERENCES.layout,
    siderWidth,
    siderCollapsedWidth,
    headerHeight: number(source.headerHeight, DEFAULT_PREFERENCES.headerHeight, LAYOUT_LIMITS.headerHeight),
    fixedHeader: bool(source.fixedHeader, DEFAULT_PREFERENCES.fixedHeader),
    menuAccordion: bool(source.menuAccordion, DEFAULT_PREFERENCES.menuAccordion),
    density: DENSITY_IDS.includes(source.density as DensityId)
      ? (source.density as DensityId)
      : DEFAULT_PREFERENCES.density,
    breadcrumb: flags(source.breadcrumb, DEFAULT_PREFERENCES.breadcrumb, ['show', 'showHome', 'showIcon']),
    tabs: {
      ...flags(source.tabs, { show: true, showIcon: false, persist: true }, ['show', 'showIcon', 'persist']),
      max: number(isRecord(source.tabs) ? source.tabs.max : undefined, DEFAULT_PREFERENCES.tabs.max, LAYOUT_LIMITS.tabsMax),
    },
    widgets: flags(source.widgets, DEFAULT_PREFERENCES.widgets, [
      'search', 'refresh', 'fullscreen', 'language', 'theme', 'shortcuts',
    ]),
    watermark: bool(source.watermark, DEFAULT_PREFERENCES.watermark),
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readStored(): unknown {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : {};
  } catch {
    // 隐私模式读取会抛，或者存着半截坏 JSON：回到默认布局
    return {};
  }
}

/**
 * 顶栏实际分几排。
 *
 * <p>混合两档天生两排；混合单排在窄屏也退化成两排。分组菜单与品牌、小部件、租户切换器
 * 同挤一排时，弹性空间会被固定宽度的那几块占满 —— 823px 窗口下分组菜单仅分得 17px，
 * 连「…」溢出指示器都放不下，主导航在窄窗口里不可用。让出第二排 40px 换回一条可用的
 * 分组导航。</p>
 *
 * <p>narrow 由调用方用 Grid.useBreakpoint 判后传进来：这个 store 只管偏好，不读窗口尺寸。</p>
 */
export function twoRowHeaderOf(prefs: ConsolePreferences, narrow: boolean): boolean {
  const shape = layoutOption(prefs.layout).shape;
  return shape.headerRows === 2 || (shape.groups === 'header' && narrow);
}

/**
 * 顶栏总高度（含第二排），侧栏吸顶与内容滚动高度都靠它算。
 *
 * 第二排固定 40px：它只装一行横向菜单，跟着 headerHeight 放大到 72 会多占 32px 可用高度，
 * 而 headerHeight 的语义是「品牌与工具那一排的高度」。
 */
export const SUB_HEADER_HEIGHT = 40;

export function headerTotalHeight(prefs: ConsolePreferences, narrow = false): number {
  return prefs.headerHeight + (twoRowHeaderOf(prefs, narrow) ? SUB_HEADER_HEIGHT : 0);
}
