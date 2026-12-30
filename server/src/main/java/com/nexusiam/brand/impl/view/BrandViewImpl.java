package com.nexusiam.brand.impl.view;

import com.nexusiam.brand.spi.BrandPort;

import java.util.List;
import java.util.Map;

public record BrandViewImpl(
        Long tenantId,
        String tenantCode,
        String platformName,
        String shortName,
        String slogan,
        String copyrightText,
        String logoLightUrl,
        String logoDarkUrl,
        String faviconUrl,
        String primaryColor,
        String colorScheme,
        String loginBackgroundType,
        String loginBackgroundValue,
        Integer borderRadius,
        String fontFamily,
        String themePreset,
        Map<String, String> cssVariables,
        Map<String, Object> themeTokens,
        List<Map<String, Object>> footerLinks,
        String customCss,
        String customJs,
        String customHeadHtml,
        String consoleLayout
) implements BrandPort.BrandView {
}
