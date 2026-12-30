import { useEffect, useState, type CSSProperties, type ReactNode } from 'react';
import type {
  BrandConfig,
  LoginPageConfig,
  LoginPageSnapshot,
  LoginPageType,
} from '@/api/auth';
import { portalTitleText } from '@/hooks/usePortalPage';
import { isSafeLinkTarget } from './redirect';

const PANEL_WIDTH = 384;

/** 窄屏断点，与 antd 的 md 断点取值一致，门户不再自己维护一套数字。 */
const NARROW_WIDTH = 768;

/** 后端 LoginPageService.PAGE_TYPES；配置回显的 pageType 只有属于这五个取值时才生效。 */
const PAGE_TYPES: LoginPageType[] = ['LOGIN', 'REGISTER', 'FORGOT', 'MFA', 'CONSENT'];

/**
 * 取词兜底：调用方未传 t 时原样回显内置默认文案。
 *
 * 控制台的两处预览（品牌配置、登录页配置）都直接渲染本组件，其外层没有 I18nProvider，
 * 因此文案一律通过参数注入，不在这里读取任何上下文。
 */
function builtinText(key: string, fallback?: string): string {
  return fallback ?? key;
}

function pageTypeOf(raw?: string): LoginPageType | undefined {
  const upper = raw?.trim().toUpperCase();
  return PAGE_TYPES.find((item) => item === upper);
}

/**
 * 窄屏判定，只服务于 mobileOptimized。
 *
 * 关闭移动端优化时恒为 false：租户需要在移动端保持桌面版式（例如分栏的品牌位不能被压缩），
 * 此时不能再按视口宽度修改布局。用 matchMedia 而不是 CSS 媒体查询，是因为版式与内边距都写在
 * 本组件的行内样式中，媒体查询无法作用于行内值，而全局样式表不属于本组件的修改范围。
 */
function useNarrowViewport(enabled: boolean): boolean {
  const [narrow, setNarrow] = useState(false);

  useEffect(() => {
    if (!enabled || typeof window.matchMedia !== 'function') {
      setNarrow(false);
      return;
    }
    const query = window.matchMedia(`(max-width: ${NARROW_WIDTH}px)`);
    const apply = (event: MediaQueryListEvent) => setNarrow(event.matches);
    setNarrow(query.matches);
    query.addEventListener('change', apply);
    return () => query.removeEventListener('change', apply);
  }, [enabled]);

  return narrow;
}

export interface LoginShellProps {
  brand: BrandConfig;
  loginPage: LoginPageConfig;
  children: ReactNode;
  /**
   * 本页面类型，决定标题的内置兜底文案。
   *
   * 不传时按配置回显的 pageType 推断，最后才退回 LOGIN：四种页面共用一句「登录」时，
   * 注册页未配 titleText 会被标题为「登录」。
   */
  pageType?: LoginPageType;
  /** 取词函数；门户页面传 usePortalPage 的 t，控制台预览不传则使用内置中文。 */
  t?: (key: string, fallback?: string) => string;
  /** 头部右上角插槽，门户用来放语言与明暗切换；预览不传就没有。 */
  tools?: ReactNode;
}

/**
 * 登录门户外壳，按租户配置的 layout 渲染四种版式。
 *
 * 全站黑白极简：不使用渐变，不使用带投影的卡片，分栏与容器一律 1px 实线。
 * 底色一律取 CSS 变量，暗色基调由 documentElement 上的 data-theme 切换。
 *
 * 本组件刻意不读任何 React 上下文：品牌配置页与登录页配置页的实时预览也渲染它，
 * 那两层只有 BrandProvider 之上的 ConfigProvider，没有 I18nProvider / ThemeProvider。
 */
export function LoginShell({
  brand,
  loginPage,
  children,
  pageType,
  t = builtinText,
  tools,
}: LoginShellProps) {
  const snapshot: LoginPageSnapshot = loginPage.config ?? {};
  const layout = (loginPage.layout ?? 'CENTER_CARD').toUpperCase();
  const resolvedType = pageType ?? pageTypeOf(loginPage.pageType) ?? 'LOGIN';
  const narrow = useNarrowViewport(snapshot.mobileOptimized !== 0);
  const background = backgroundStyle(brand, snapshot);

  const title = snapshot.titleText || t(portalTitleText(resolvedType).key, portalTitleText(resolvedType).fallback);

  const panel = (
    <div style={{ width: '100%', maxWidth: PANEL_WIDTH }}>
      <LoginHeader brand={brand} loginPage={loginPage} title={title} tools={tools} />
      {children}
      <LoginFooter brand={brand} snapshot={snapshot} />
    </div>
  );

  // 窄屏下的外边距与卡片内边距一起收，否则 384px 的表单区加上 32px 内边距会顶出横向滚动条
  const gutter = narrow ? 16 : 24;
  const cardPadding = narrow ? '24px 18px' : '36px 32px';

  if (layout === 'SPLIT_SCREEN') {
    const ratio = Math.min(80, Math.max(20, snapshot.splitRatio ?? 50));
    return (
      <div style={{ ...background, minHeight: '100vh', display: 'flex', flexDirection: narrow ? 'column' : 'row' }}>
        {/* 移动端优化打开时窄屏收起品牌栏：手机上它挤掉的是表单本身的可视高度 */}
        {narrow ? null : <SplitPanel snapshot={snapshot} brand={brand} width={`${ratio}%`} />}
        <div
          style={{
            flex: 1,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: narrow ? 16 : 32,
            background: 'var(--nx-panel)',
            minWidth: 0,
          }}
        >
          {panel}
        </div>
      </div>
    );
  }

  if (layout === 'FULLSCREEN') {
    return (
      <div
        style={{
          ...background,
          minHeight: '100vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          padding: gutter,
        }}
      >
        <div
          style={{
            background: 'var(--nx-panel)',
            border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
            padding: cardPadding,
            width: '100%',
            maxWidth: PANEL_WIDTH + 64,
          }}
        >
          {panel}
        </div>
      </div>
    );
  }

  if (layout === 'MINIMAL') {
    return (
      <div
        style={{
          ...background,
          minHeight: '100vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          padding: gutter,
        }}
      >
        {panel}
      </div>
    );
  }

  // CENTER_CARD：默认版式，居中一块带边框的表单区
  return (
    <div
      style={{
        ...background,
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: gutter,
      }}
    >
      <div
        style={{
          border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
          background: 'var(--nx-panel)',
          padding: cardPadding,
          width: '100%',
          maxWidth: PANEL_WIDTH + 64,
        }}
      >
        {panel}
      </div>
    </div>
  );
}

function backgroundStyle(brand: BrandConfig, snapshot: LoginPageSnapshot): CSSProperties {
  // 「启用背景」关闭时一律纯色：品牌中配置了背景图也不渲染，否则该开关在门户上无可观测效果
  if (snapshot.showBackground === 0) {
    return { background: 'var(--nx-bg)' };
  }
  /*
   * 类型与取值都先取 brand：登录页表没有这两列，快照中的值本就从品牌复制而来。
   * 先读快照再读 brand 时，控制台的品牌配置页预览会出现「左侧修改、右侧不变」，
   * 因为快照携带的是上一个已发布版本的背景。
   */
  const type = (firstValue(brand.loginBackgroundType, snapshot.loginBackgroundType) ?? 'COLOR').toUpperCase();
  const value = firstValue(brand.loginBackgroundValue, snapshot.loginBackgroundValue);
  if (!value) {
    return { background: 'var(--nx-bg)' };
  }
  if (type === 'IMAGE') {
    return {
      background: 'var(--nx-bg)',
      // 地址是租户在品牌配置中填写的自由文本，JSON.stringify 将其包装为合法的 CSS 字符串字面量，
      // 同时阻止引号与反斜杠造成的样式注入
      backgroundImage: `url(${JSON.stringify(value)})`,
      backgroundSize: 'cover',
      backgroundPosition: 'center',
    };
  }
  // COLOR 与 GRADIENT 都是「整段背景值直接交给 CSS」：#rrggbb 与 linear-gradient(...) 均合法；
  // DDL 中的 VIDEO 未实现，落到下面的纯色分支，不会渲染为空白
  return { background: value };
}

/**
 * 取第一个实际配置了值的字符串。
 *
 * 一律用 ?? 不正确：租户清空输入框后下发的是空串而不是 null，空串会覆盖另一处的有效值，
 * 结果就是「品牌里明明写了版权文字，页脚却是空的」。
 */
function firstValue(...values: Array<string | null | undefined>): string | undefined {
  for (const value of values) {
    if (typeof value === 'string' && value.trim()) {
      return value.trim();
    }
  }
  return undefined;
}

function SplitPanel({
  snapshot,
  brand,
  width,
}: {
  snapshot: LoginPageSnapshot;
  brand: BrandConfig;
  width: string;
}) {
  const platformName = firstValue(brand.platformName, snapshot.platformName) ?? 'NexusIAM';
  const slogan = firstValue(brand.slogan, snapshot.slogan);
  /*
   * 品牌栏恒为深底（--nx-inverse-bg），因此这里取的是「暗色背景用」的 Logo，
   * 不看当前的明暗开关：它跟右侧表单区不是一个底色。
   */
  const logo = snapshot.showLogo !== 0 ? logoForDarkSurface(snapshot, brand) : undefined;
  return (
    <div
      style={{
        width,
        flexShrink: 0,
        borderRight: 'var(--nx-line-width, 1px) solid var(--nx-line)',
        /*
         * 品牌栏用反色变量而不是 var(--nx-panel)：它的作用是与右侧表单区拉开对比，
         * 跟着明暗切换的话浅色模式下就成了白底白栏，分栏版式当场失去意义。
         * --nx-inverse-* 恒为深底浅字，定义处已写明不参与主题切换。
         * 右边框仍用普通变量，暗色下接缝才看得见。
         */
        background: 'var(--nx-inverse-bg)',
        backgroundImage: snapshot.splitImageUrl ? `url(${JSON.stringify(snapshot.splitImageUrl)})` : undefined,
        backgroundSize: 'cover',
        backgroundPosition: 'center',
        color: 'var(--nx-inverse-text)',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'flex-end',
        padding: 40,
        minHeight: '100vh',
      }}
    >
      {logo ? (
        <div className="nx-logo-box nx-logo-box--split">
          <img src={logo} alt="" />
        </div>
      ) : null}
      <div style={{ fontSize: 22, fontWeight: 600, letterSpacing: '0.01em' }}>{platformName}</div>
      {slogan ? (
        <div style={{ marginTop: 10, fontSize: 13, color: 'var(--nx-inverse-muted)', lineHeight: 1.7 }}>{slogan}</div>
      ) : null}
    </div>
  );
}

/**
 * 取 Logo 地址。
 *
 * 平台名称、Logo、背景、版权、页脚链接这一组字段只有品牌配置具备（登录页表没有这几列），
 * 快照中出现的值是后端 resolveLoginPage 从品牌复制的只读副本。因此这里先读 brand、
 * 再读 snapshot：两处同源时结果不变，而控制台预览中 brand 是未保存的草稿、snapshot 是上一个
 * 已发布版本，先读 brand 才能使左侧修改同步反映到右侧预览。
 *
 * 不按 colorScheme 在 JS 中二选一：生效明暗由 ThemeProvider 写入 documentElement 的
 * data-theme，用户手动切换也使用同一个开关。仅判断 colorScheme === 'DARK' 时，
 * 租户配置 AUTO/LIGHT 而用户切到暗色会使表单区在深色背景上显示浅色 Logo。
 * 两份都渲染，由 global.css 的 .nx-logo-light / .nx-logo-dark 按 data-theme 选择。
 */
function logoUrlsOf(snapshot: LoginPageSnapshot, brand: BrandConfig): { light?: string; dark?: string } {
  return {
    light: firstValue(brand.logoLightUrl, snapshot.logoLightUrl),
    dark: firstValue(brand.logoDarkUrl, snapshot.logoDarkUrl),
  };
}

/** 用于「恒为深底」的表面（分栏品牌栏）：优先取暗色背景对应的 Logo。 */
function logoForDarkSurface(snapshot: LoginPageSnapshot, brand: BrandConfig): string | undefined {
  const { light, dark } = logoUrlsOf(snapshot, brand);
  return dark ?? light;
}

function LoginHeader({
  brand,
  loginPage,
  title,
  tools,
}: {
  brand: BrandConfig;
  loginPage: LoginPageConfig;
  title: string;
  tools?: ReactNode;
}) {
  const snapshot: LoginPageSnapshot = loginPage.config ?? {};
  const logos = snapshot.showLogo !== 0 ? logoUrlsOf(snapshot, brand) : { light: undefined, dark: undefined };
  const subtitle = snapshot.showSlogan !== 0
    ? firstValue(snapshot.subtitleText, brand.slogan, snapshot.slogan)
    : undefined;

  return (
    <div style={{ marginBottom: 24, display: 'flex', alignItems: 'flex-start', gap: 12 }}>
      <div style={{ flex: 1, minWidth: 0 }}>
        {/*
         * 两份 Logo 都渲染，由 CSS 按 data-theme 只显一份。尺寸走 .nx-logo-box--portal：
         * 只定高 30px 而不限制宽度时，横长条 Logo 会按比例超出 320px 面板宽，
         * 方块 Logo 又只有 30px 显得很小。
         *
         * <p>亮暗类名只在两份都配了时才加：[data-theme=dark] .nx-logo-light 是 display:none，
         * 而绝大多数租户只有亮色那一张，跟着类名走的结果是用户切到暗色时Logo 不再显示。
         * 只有一份时它就是「无论明暗都用它」，所以不给主题类名（与控制台顶栏同一口径）。</p>
         */}
        {logos.light || logos.dark ? (
          <div className="nx-logo-box nx-logo-box--portal">
            {logos.light ? (
              <img
                className={logos.dark ? 'nx-logo nx-logo-light' : 'nx-logo'}
                src={logos.light}
                alt=""
              />
            ) : null}
            {logos.dark ? (
              <img
                className={logos.light ? 'nx-logo nx-logo-dark' : 'nx-logo'}
                src={logos.dark}
                alt=""
              />
            ) : null}
          </div>
        ) : null}
        <div style={{ fontSize: 20, fontWeight: 600, color: 'var(--nx-black)' }}>{title}</div>
        {subtitle ? (
          <div style={{ marginTop: 6, fontSize: 13, color: 'var(--nx-muted)' }}>{subtitle}</div>
        ) : null}
      </div>
      {/* 切换器靠右且不参与压缩，标题再长也挤不掉它 */}
      {tools ? <div style={{ flexShrink: 0 }}>{tools}</div> : null}
    </div>
  );
}

function LoginFooter({ brand, snapshot }: { brand: BrandConfig; snapshot: LoginPageSnapshot }) {
  if (snapshot.showFooter === 0) {
    return null;
  }
  const links = (brand.footerLinks ?? snapshot.footerLinks ?? []).filter((link) => link?.text);
  const copyright = firstValue(brand.copyrightText, snapshot.copyrightText);
  if (links.length === 0 && !copyright) {
    // 既没有链接也没有版权文字时不留那条 1px 分隔线，否则页脚会变成一条孤零零的横线
    return null;
  }
  return (
    <div
      style={{
        marginTop: 28,
        paddingTop: 16,
        borderTop: 'var(--nx-line-width, 1px) solid var(--nx-line)',
        fontSize: 12,
        color: 'var(--nx-faint)',
      }}
    >
      {links.length > 0 ? (
        <div style={{ display: 'flex', gap: 14, marginBottom: copyright ? 8 : 0, flexWrap: 'wrap' }}>
          {links.map((link, index) => (
            /* 地址是租户手填的自由文本，href 是执行位：不合规的一律降级成纯文本 */
            isSafeLinkTarget(link.url) ? (
              <a
                key={index}
                href={link.url}
                target={link.target || '_blank'}
                rel="noreferrer"
                style={{ color: 'var(--nx-muted)', fontSize: 12 }}
              >
                {link.text}
              </a>
            ) : (
              <span key={index} style={{ color: 'var(--nx-muted)', fontSize: 12 }}>
                {link.text}
              </span>
            )
          ))}
        </div>
      ) : null}
      {copyright ? <div>{copyright}</div> : null}
    </div>
  );
}
