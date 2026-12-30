import { useCallback, useEffect, useMemo } from 'react';
import type {
  BrandConfig,
  LoginPageConfig,
  LoginPageSnapshot,
  LoginPageType,
} from '@/api/auth';
import { i18nOverridesFor, useLoginPage } from '@/hooks/useLoginPage';
import { useBrand } from '@/store/brand';
import { useI18n } from '@/store/i18n';

export interface PortalPage {
  pageType: LoginPageType;
  /** 品牌与主题：全站一份，来自 BrandProvider */
  brand: BrandConfig;
  /** 本页面类型自身的登录页配置 */
  loginPage: LoginPageConfig;
  /** loginPage.config 的便捷别名，元素开关都在这里 */
  snapshot: LoginPageSnapshot;
  locale: string;
  locales: string[];
  setLocale: (locale: string) => void;
  /** 语言切换：配置里开了、且租户确实开放了两种以上语言才显示 */
  showLanguageSwitch: boolean;
  /** 明暗切换：配置开启时才显示，门户将选择写入 documentElement 的 data-theme */
  showThemeSwitch: boolean;
  /**
   * 本页面类型是否需要图形验证码。
   *
   * 取自 login-options 的 captchaEnabled：后端用 {@code CaptchaService.requiredForPage}
   * 对运维全局开关 {@code nexusiam.captcha.enabled} 与租户开关取交集，与登录/注册提交时的
   * 校验是同一个方法、同一个 host 口径。门户一律以该值为准，不读取 snapshot.enableCaptcha：
   * 该列只是租户开关，全局开关关闭后它仍显示为开，按其渲染会得到一个后端不校验的输入框。
   */
  captchaEnabled: boolean;
  loading: boolean;
  /**
   * 取文案，优先级：本页面配置里的「多语言覆盖」 → 国际化词条表 → 调用方给的内置默认。
   *
   * 页面级覆盖排最前，因为它在「品牌与登录体验 → 登录页配置」中针对该页面类型配置，
   * 比全站词条表更具体；内置默认覆盖后端不可达或词条缺失的情况，页面始终有文案可显示。
   */
  t: (key: string, fallback?: string) => string;
}

/**
 * 门户页面（登录 / 注册 / 找回密码 / 二段认证）的统一上下文。
 *
 * 一次取得本页面的品牌、布局快照、语言与文案，页面组件无需各自组合
 * useBrand + useLoginPage + useI18n，也不会出现「A 页面读取 showFooter、B 页面未读取」这类漂移。
 */
export function usePortalPage(pageType: LoginPageType): PortalPage {
  const { brand, loading: brandLoading } = useBrand();
  const { options, loading } = useLoginPage(pageType);
  const { locale, locales, setLocale, t: catalogText } = useI18n();

  const loginPage = options?.loginPage ?? {};
  const snapshot = loginPage.config ?? {};
  const captchaEnabled = options?.captchaEnabled === true;

  const overrides = useMemo(
    () => i18nOverridesFor(loginPage.i18n, locale),
    [loginPage.i18n, locale],
  );

  const t = useCallback(
    (key: string, fallback?: string) => overrides[key] ?? catalogText(key, fallback),
    [overrides, catalogText],
  );

  /*
   * 浏览器标题：「页面名 · 平台名」。
   *
   * 不能放在 BrandProvider 中固定写「${platformName} 控制台」：BrandProvider 同时包裹门户与
   * 控制台两套路由，登录页的标签页也会显示「控制台」。控制台的标题在 ConsoleLayout，
   * 门户的标题在这里；找回密码与两步验证是登录页内的步骤，访问时标签页改为对应名称。
   */
  const platformName = brand.platformName;
  const headline = snapshot.titleText || t(portalTitleText(pageType).key, portalTitleText(pageType).fallback);
  useEffect(() => {
    document.title = platformName ? `${headline} · ${platformName}` : headline;
  }, [headline, platformName]);

  return useMemo<PortalPage>(
    () => ({
      pageType,
      brand,
      loginPage,
      snapshot,
      locale,
      locales,
      setLocale,
      showLanguageSwitch: snapshot.showLanguageSwitch !== 0 && locales.length > 1,
      showThemeSwitch: snapshot.showThemeSwitch === 1,
      captchaEnabled,
      // 品牌还在路上时页面用的是 DEFAULT_BRAND，也算 loading，避免闪一帧默认品牌
      loading: loading || brandLoading,
      t,
    }),
    [pageType, brand, loginPage, snapshot, locale, locales, setLocale, captchaEnabled, loading, brandLoading, t],
  );
}

/**
 * 按页面类型给出标题的词条 key 与内置默认文案，调用方写
 * {@code t(portalTitleText(pageType).key, portalTitleText(pageType).fallback)}。
 *
 * 四种页面不能共用一句「登录」：注册页没配 titleText 时标题会错成「登录」。
 * 这里按类型分开，租户不配也能显示对的名字。
 */
export function portalTitleText(pageType: LoginPageType): { key: string; fallback: string } {
  switch (pageType) {
    case 'REGISTER':
      return { key: 'register.title', fallback: '注册账号' };
    case 'FORGOT':
      return { key: 'login.forgot.title', fallback: '找回密码' };
    case 'MFA':
      return { key: 'login.mfa.title', fallback: '两步验证' };
    case 'CONSENT':
      return { key: 'login.consent.title', fallback: '授权确认' };
    default:
      return { key: 'login.title', fallback: '登录' };
  }
}
