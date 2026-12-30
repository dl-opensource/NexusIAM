package com.nexusiam.brand.spi;

import java.util.List;
import java.util.Map;

/**
 * 品牌与登录页配置端口。登录门户渲染、邮件模板品牌继承、控制台换肤均依赖此端口。
 */
public interface BrandPort {

    /** 解析某租户当前生效的品牌配置（含 CSS 变量）。 */
    BrandView resolveBrand(Long tenantId, String host);

    /** 解析某租户某类型页面（LOGIN/REGISTER/MFA/...）的当前生效配置。 */
    LoginPageView resolveLoginPage(Long tenantId, String pageType, String host);

    Map<String, String> resolveI18n(Long tenantId, String locale, String namespace);

    List<String> supportedLocales(Long tenantId);

    interface BrandView {
        Long tenantId();

        String tenantCode();

        String platformName();

        String shortName();

        String slogan();

        String copyrightText();

        String logoLightUrl();

        String logoDarkUrl();

        String faviconUrl();

        String primaryColor();

        String colorScheme();

        String loginBackgroundType();

        String loginBackgroundValue();

        Integer borderRadius();

        String fontFamily();

        /**
         * 内置预设 code；{@code null} = 出厂黑白基线。
         *
         * <p>只下发 code：完整 Design Token 契约在前端 {@code theme/presets.ts} 按 code 查表，
         * 库里存的也只是这个枚举标量。渲染层拿不到任意 token/CSS/JS。</p>
         */
        String themePreset();

        /** 编译好的 CSS 变量表，前端直接注入 :root */
        Map<String, String> cssVariables();

        Map<String, Object> themeTokens();

        List<Map<String, Object>> footerLinks();

        String customCss();

        String customJs();

        String customHeadHtml();

        String consoleLayout();
    }

    interface LoginPageView {
        Long tenantId();

        String pageType();

        String layout();

        Map<String, Object> config();

        List<Map<String, Object>> socialProviders();

        List<Map<String, Object>> registerFields();

        List<String> enabledMethods();

        String defaultMethod();

        Map<String, String> i18n();

        Map<String, String> cssVariables();

        boolean allowSelfRegister();

        Integer configVersion();
    }
}
