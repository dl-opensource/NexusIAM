package com.nexusiam.brand.impl.view;

import com.nexusiam.brand.spi.BrandPort;

import java.util.List;
import java.util.Map;

public record LoginPageViewImpl(
        Long tenantId,
        String pageType,
        String layout,
        Map<String, Object> config,
        List<Map<String, Object>> socialProviders,
        List<Map<String, Object>> registerFields,
        List<String> enabledMethods,
        String defaultMethod,
        Map<String, String> i18n,
        Map<String, String> cssVariables,
        boolean allowSelfRegister,
        Integer configVersion
) implements BrandPort.LoginPageView {
}
