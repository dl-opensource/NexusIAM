import { Segmented, Space } from 'antd';
import { useI18n } from '@/store/i18n';
import { useThemeMode } from '@/store/theme';

/**
 * 常见语言的自称写法。
 *
 * 语言切换器必须用该语言自己的文字显示，否则无法阅读中文的用户在切换为英文之前
 * 无法识别哪一项是英文。表中没有的一律回显 locale 编码本身，不推测也不构造。
 */
const LOCALE_LABELS: Record<string, string | undefined> = {
  zh: '简体中文',
  'zh-CN': '简体中文',
  'zh-Hans': '简体中文',
  'zh-TW': '繁體中文',
  'zh-HK': '繁體中文',
  'zh-Hant': '繁體中文',
  en: 'English',
  'en-US': 'English',
  'en-GB': 'English',
  ja: '日本語',
  'ja-JP': '日本語',
  ko: '한국어',
  'ko-KR': '한국어',
};

function localeLabel(locale: string): string {
  // en-GB 这类地区变体退到主标签，租户只配了 en-US 而浏览器报 en-GB 时也认得出是 English
  const primary = locale.split(/[-_]/)[0].toLowerCase();
  return LOCALE_LABELS[locale] ?? LOCALE_LABELS[primary] ?? locale;
}

/**
 * 门户右上角的语言与明暗切换。
 *
 * 门户里只有这一个组件读 I18nProvider 与 ThemeProvider：LoginShell 同时被控制台的两处预览
 * 复用，那两层没有这两个 Provider，把上下文依赖收在这里，外壳才能保持无上下文。
 *
 * 两个开关都关时返回 null，头部不会留下一条空的占位行。
 */
export function PortalTools({
  t,
  showLanguageSwitch,
  showThemeSwitch,
}: {
  /** 门户页面的取词函数，带「本页面多语言覆盖」，比 useI18n 的 t 更具体 */
  t: (key: string, fallback?: string) => string;
  showLanguageSwitch: boolean;
  showThemeSwitch: boolean;
}) {
  const { locale, locales, setLocale } = useI18n();
  const { mode, setMode, presetForcesMode } = useThemeMode();

  /*
   * 预设锁档时不渲染明暗开关：14 套内置预设各自写死了算法与组件级底色，
   * 点「深色」不会有任何变化，无效的开关会让访客以为页面故障。
   * 租户想要这个开关，把预设改回简约黑白即可（品牌配置 → 控制台主题）。
   */
  const themeSwitch = showThemeSwitch && !presetForcesMode;

  if (!showLanguageSwitch && !themeSwitch) {
    return null;
  }

  return (
    <Space size={8}>
      {showLanguageSwitch ? (
        <Segmented
          size="small"
          aria-label={t('login.language', '语言')}
          value={locale}
          onChange={(value) => setLocale(String(value))}
          options={locales.map((item) => ({ label: localeLabel(item), value: item }))}
        />
      ) : null}
      {themeSwitch ? (
        <Segmented
          size="small"
          value={mode}
          onChange={(value) => setMode(value === 'dark' ? 'dark' : 'light')}
          options={[
            { label: t('login.theme.light', '浅色'), value: 'light' },
            { label: t('login.theme.dark', '深色'), value: 'dark' },
          ]}
        />
      ) : null}
    </Space>
  );
}
