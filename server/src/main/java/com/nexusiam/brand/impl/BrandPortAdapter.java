package com.nexusiam.brand.impl;

import com.nexusiam.brand.spi.BrandPort;
import com.nexusiam.i18n.I18nService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;

/**
 * BrandPort 组合实现：品牌解析 + 登录页解析 + 多语言，供登录门户/邮件模板/控制台换肤注入。
 */
@Service
@RequiredArgsConstructor
public class BrandPortAdapter implements BrandPort {

    private final BrandService brandService;
    private final LoginPageService loginPageService;
    private final I18nService i18nService;

    @Override
    public BrandView resolveBrand(Long tenantId, String host) {
        return brandService.resolveBrand(tenantId, host);
    }

    @Override
    public LoginPageView resolveLoginPage(Long tenantId, String pageType, String host) {
        return loginPageService.resolveLoginPage(tenantId, pageType, host);
    }

    @Override
    public Map<String, String> resolveI18n(Long tenantId, String locale, String namespace) {
        return i18nService.resolveI18n(tenantId, locale, namespace);
    }

    @Override
    public List<String> supportedLocales(Long tenantId) {
        return i18nService.supportedLocales(tenantId);
    }
}
