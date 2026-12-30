import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import enUS from 'antd/locale/en_US';
import zhCN from 'antd/locale/zh_CN';
import { i18nApi, PORTAL_NAMESPACES, type I18nNamespace } from '@/api/i18n';
import { useBrand } from '@/store/brand';

const STORAGE_KEY = 'nexusiam.locale';
const FALLBACK_LOCALE = 'zh-CN';

/** 只关乎「当前说哪种语言」的那一层，不含词条表。 */
export interface LocaleValue {
  /** 当前生效语言，一定落在 locales 里 */
  locale: string;
  /** 租户开放的语言，来自 /auth/login-options */
  locales: string[];
  setLocale: (locale: string) => void;
}

interface I18nValue extends LocaleValue {
  /** 本作用域命名空间合并后的词条表 */
  catalog: Record<string, string>;
  /** 取文案：词条表命中则用，否则用调用方给的内置默认，再否则回显 key */
  t: (key: string, fallback?: string) => string;
}

const LocaleContext = createContext<LocaleValue | null>(null);
const I18nContext = createContext<I18nValue | null>(null);

/**
 * 语言选择（全局一份）。
 *
 * <p>它必须比 {@link I18nProvider} 高一层，位于 ConfigProvider 外部：antd 自带的文案
 * （分页、表格筛选、空状态、Modal 按钮）只接受 ConfigProvider 的 locale，而该层在路由之下、
 * 词条作用域之上。将两者分成两个 Provider，语言切换按钮与 antd 内置文案才能由同一个开关控制。</p>
 *
 * <p>与门户共用一个存储键（{@code nexusiam.locale}）：同一用户登录前选择的英文，进入控制台后
 * 不应变回中文；退出登录后也不应在门户中重新选择一次。</p>
 */
export function LocaleProvider({ children }: { children: ReactNode }) {
  const { locales: brandLocales } = useBrand();
  const locales = brandLocales.length > 0 ? brandLocales : [FALLBACK_LOCALE];

  // 只存用户的显式选择，生效语言一律实时计算：租户收窄语言列表后，
  // 已存储的值可能不在列表内，state 中存固定值会显示一个无法切换回去的语言
  const [preferred, setPreferred] = useState<string | null>(() => readStored());
  const locale = useMemo(() => pickLocale(preferred, locales), [preferred, locales]);

  const setLocale = useCallback((next: string) => {
    setPreferred(next);
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // 隐私模式下 localStorage 会抛，语言切换只在这一次会话里生效即可
    }
  }, []);

  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  const value = useMemo<LocaleValue>(() => ({ locale, locales, setLocale }), [locale, locales, setLocale]);

  return <LocaleContext.Provider value={value}>{children}</LocaleContext.Provider>;
}

export function useLocale(): LocaleValue {
  const context = useContext(LocaleContext);
  if (!context) {
    throw new Error('useLocale 必须在 LocaleProvider 内部使用');
  }
  return context;
}

/**
 * 当前语言对应的 antd 内置文案包。
 *
 * <p>只内置 zh-CN 与 en-US 两份：antd 每种语言都要打一个包，把租户可能开的所有语言都引进来
 * 是十几份用不上的字节。其余语言（例如租户只配了 ja-JP）落回中文，而页面自己的文案
 * 仍按词条表翻——此时会出现「antd 内置文案是中文、业务文案是日语」，这是取舍而不是漏做。</p>
 */
export function antdLocaleOf(locale: string): typeof zhCN {
  return locale.toLowerCase().startsWith('en') ? enUS : zhCN;
}

/**
 * 语言码的自称。下拉里摆 `zh-CN` / `en-US` 是让使用者去认 BCP 47 标签，
 * 而语言选择这件事的惯例是「每种语言用自己的名字写」——无法识别 English 的人
 * 正是最需要切换为英文的用户。未收录的码原样显示，不猜一个名字。
 */
const LOCALE_NAMES: Record<string, string> = {
  'zh-cn': '简体中文',
  'zh-tw': '繁體中文',
  'en-us': 'English',
  'en-gb': 'English (UK)',
  'ja-jp': '日本語',
  'ko-kr': '한국어',
  'de-de': 'Deutsch',
  'fr-fr': 'Français',
  'es-es': 'Español',
  'ru-ru': 'Русский',
};

export function localeLabel(locale: string): string {
  const key = (locale ?? '').trim().toLowerCase();
  return LOCALE_NAMES[key] ?? locale;
}

export interface I18nProviderProps {
  children: ReactNode;
  /**
   * 本作用域要拉的命名空间。缺省取门户那三张表。
   *
   * <p>传字面量数组会让每次渲染都重新拉一遍词条，调用方一律用
   * {@code PORTAL_NAMESPACES} / {@code CONSOLE_NAMESPACES} 这两个常量。</p>
   */
  namespaces?: readonly I18nNamespace[];
}

/**
 * 词条上下文：只负责「这一作用域需要的几张表」。
 *
 * <p>门户（{@code common/login/register}）与控制台（{@code common/console}）各自一份，
 * 两层不会同时挂载（门户是匿名路由，控制台在 RequireAuth 之后），所以同一个语言下面
 * 只有一份词条在跑。控制台不拉门户那三张表，是因为登录页几百条词条对运营界面毫无用处，
 * 而外壳每进一个页面都要重算一次 t 的映射。</p>
 *
 * <p>必须放在 {@link LocaleProvider} 与 BrandProvider 内部。</p>
 */
export function I18nProvider({ children, namespaces = PORTAL_NAMESPACES }: I18nProviderProps) {
  const { locale, locales, setLocale } = useLocale();
  // 拿 join 而不是数组本身当依赖：调用方传内联数组时引用每帧都新，会变成无限取词
  const signature = namespaces.join('|');

  const [catalog, setCatalog] = useState<Record<string, string>>({});

  useEffect(() => {
    let active = true;
    const list = signature.split('|').filter(Boolean);
    // 各命名空间并行获取；任一失败不影响其余，缺失的键由 t() 的内置默认补齐
    void Promise.all(
      list.map((namespace) =>
        i18nApi.messages(locale, namespace).catch(() => ({} as Record<string, string>)),
      ),
    ).then((tables) => {
      if (active) {
        setCatalog(Object.assign({}, ...tables));
      }
    });
    return () => {
      active = false;
    };
  }, [locale, signature]);

  const t = useCallback(
    (key: string, fallback?: string) => {
      const value = catalog[key];
      if (value != null && value !== '') {
        return value;
      }
      return fallback ?? key;
    },
    [catalog],
  );

  const value = useMemo<I18nValue>(
    () => ({ locale, locales, setLocale, catalog, t }),
    [locale, locales, setLocale, catalog, t],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  const context = useContext(I18nContext);
  if (!context) {
    throw new Error('useI18n 必须在 I18nProvider 内部使用');
  }
  return context;
}

function readStored(): string | null {
  try {
    return localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

/**
 * 选出生效语言：用户选过的 → 浏览器语言 → 租户列表第一项。
 *
 * 后两步都做语言主标签匹配，浏览器报 en-GB 时能落到租户配的 en-US 上，
 * 而不是因为字符串不完全相等就跳到列表首项（那往往是 zh-CN，英文用户会看到整页中文）。
 */
function pickLocale(preferred: string | null, locales: string[]): string {
  const exact = preferred && locales.includes(preferred) ? preferred : null;
  if (exact) {
    return exact;
  }
  const candidates = [preferred, ...browserLanguages()].filter((v): v is string => Boolean(v));
  for (const candidate of candidates) {
    const language = candidate.split(/[-_]/)[0].toLowerCase();
    const matched = locales.find((item) => item.split(/[-_]/)[0].toLowerCase() === language);
    if (matched) {
      return matched;
    }
  }
  return locales.includes(FALLBACK_LOCALE) ? FALLBACK_LOCALE : locales[0];
}

function browserLanguages(): string[] {
  if (typeof navigator === 'undefined') {
    return [];
  }
  return navigator.languages && navigator.languages.length > 0
    ? [...navigator.languages]
    : [navigator.language];
}
