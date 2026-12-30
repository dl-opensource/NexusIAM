package com.nexusiam.i18n;

import com.nexusiam.common.api.R;
import com.nexusiam.common.tenant.TenantContext;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * 匿名多语言接口：登录门户在未认证状态下需要拉取文案。
 */
@Tag(name = "多语言文案（公开）", description = "登录门户匿名访问")
@RestController
@RequestMapping("/api/v1/public/i18n")
@RequiredArgsConstructor
public class PublicI18nController {

    private final I18nService i18nService;

    /**
     * tenantId 缺省取 TenantResolveFilter 按 Host 解析出的租户。
     *
     * <p>登录门户是最缺乏租户 ID 的调用方，固定 defaultValue="0" 会导致
     * 只返回平台内置词条，租户配置的覆盖文案在门户上不生效。</p>
     */
    @Operation(summary = "按 namespace/locale 解析文案（租户覆盖平台，含回退）")
    @GetMapping("/messages")
    public R<Map<String, String>> messages(@RequestParam(required = false) Long tenantId,
                                           @RequestParam String locale,
                                           @RequestParam(defaultValue = "common") String namespace) {
        return R.ok(i18nService.resolveI18n(tenantId != null ? tenantId : TenantContext.tenantId(),
                locale, namespace));
    }

    @Operation(summary = "支持的语言列表")
    @GetMapping("/locales")
    public R<List<String>> locales(@RequestParam(required = false) Long tenantId) {
        return R.ok(i18nService.supportedLocales(tenantId != null ? tenantId : TenantContext.tenantId()));
    }
}
