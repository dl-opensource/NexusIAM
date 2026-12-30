package com.nexusiam.brand.impl;

import com.nexusiam.brand.spi.BrandPort;
import com.nexusiam.common.api.R;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * 匿名品牌/登录页接口：未登录用户必须能看到登录门户的品牌化渲染。
 */
@Tag(name = "品牌与登录页（公开）", description = "登录门户匿名访问")
@RestController
@RequestMapping("/api/v1/public")
@RequiredArgsConstructor
public class PublicBrandController {

    private final BrandService brandService;
    private final LoginPageService loginPageService;

    @Operation(summary = "按域名/租户解析当前生效品牌（含 CSS 变量）")
    @GetMapping("/brand")
    public R<BrandPort.BrandView> brand(@RequestParam(required = false) Long tenantId,
                                        @RequestHeader(value = "Host", required = false) String hostHeader,
                                        HttpServletRequest request) {
        String host = request.getServerName();
        if (host == null || host.isBlank() || "localhost".equals(host)) {
            host = hostHeader;
        }
        return R.ok(brandService.resolveBrand(tenantId == null ? 0L : tenantId, host));
    }

    @Operation(summary = "品牌实时预览上下文（iframe 预览用）")
    @GetMapping("/brand/preview")
    public R<Map<String, Object>> brandPreview(@RequestParam(required = false) Long tenantId,
                                               @RequestParam(defaultValue = "light") String mode,
                                               @RequestHeader(value = "Host", required = false) String host) {
        Long tenant = brandService.resolveTenantByHost(tenantId == null ? 0L : tenantId, host);
        return R.ok(brandService.previewContext(tenant, mode, false));
    }

    @Operation(summary = "登录门户渲染契约（布局/开关/社交按钮/登录方式/i18n/CSS 变量）")
    @GetMapping("/login-page")
    public R<BrandPort.LoginPageView> loginPage(@RequestParam(required = false) Long tenantId,
                                                @RequestParam(defaultValue = "LOGIN") String pageType,
                                                @RequestHeader(value = "Host", required = false) String host,
                                                HttpServletRequest request) {
        String effectiveHost = request.getServerName();
        if (effectiveHost == null || effectiveHost.isBlank() || "localhost".equals(effectiveHost)) {
            effectiveHost = host;
        }
        return R.ok(loginPageService.resolveLoginPage(tenantId == null ? 0L : tenantId, pageType, effectiveHost));
    }
}
