package com.nexusiam.brand.impl;

import com.nexusiam.brand.catalog.BrandThemeCatalog;
import com.nexusiam.brand.impl.dto.PublishRequest;
import com.nexusiam.brand.impl.dto.ThemePublishRequest;
import com.nexusiam.brand.impl.dto.ThemeSaveRequest;
import com.nexusiam.brand.impl.entity.BrandConfigEntity;
import com.nexusiam.brand.impl.entity.ConfigVersionEntity;
import com.nexusiam.brand.impl.dto.BrandSaveRequest;
import com.nexusiam.brand.vo.BrandThemeCatalogVO;
import com.nexusiam.brand.vo.BrandThemeVO;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Tag(name = "品牌配置", description = "草稿-预览-发布-回滚、CSS 变量、导入导出")
@RestController
@RequestMapping("/api/v1/brand")
@RequiredArgsConstructor
public class BrandController {

    private final BrandService brandService;
    private final LoginPageService loginPageService;
    private final BrandVersionService versionService;
    private final BrandThemeService themeService;

    @Data
    public static class ImportRequest {
        private Map<String, Object> brand;
        private List<Map<String, Object>> loginPages;
    }

    @Operation(summary = "当前生效品牌配置")
    @GetMapping
    public R<BrandConfigEntity> current() {
        return R.ok(brandService.effective(SecurityUtils.currentTenantId()));
    }

    @Operation(summary = "实时预览渲染上下文（品牌 + CSS 变量 + Logo URL）")
    @GetMapping("/preview")
    public R<Map<String, Object>> preview(@RequestParam(required = false) Long tenantId,
                                          @RequestParam(defaultValue = "light") String mode,
                                          @RequestParam(defaultValue = "false") boolean draft) {
        Long tenant = tenantId != null && SecurityUtils.isPlatformAdmin()
                ? tenantId : SecurityUtils.currentTenantId();
        return R.ok(brandService.previewContext(tenant, mode, draft));
    }

    /**
     * 预设主题目录。
     *
     * <p>刻意挂在 {@code /api/v1/brand} 前缀下：{@code ApiAccessRules} 的模块前缀规则会把它判成
     * {@code brand:read}，那个权限点早已播种并绑给租户管理员与品牌运营。另起一个模块只会派生出
     * 永远没人用的 {@code write}/{@code delete} 死权限点。</p>
     */
    @Operation(summary = "预设主题目录：内置预设与主色快捷色板")
    @GetMapping("/themes")
    public R<BrandThemeCatalogVO> themes() {
        return R.ok(BrandThemeCatalogVO.of(BrandThemeCatalog.presets(), BrandThemeCatalog.swatches()));
    }

    /**
     * 自建主题库：平台级 + 本租户，已发布版与草稿版并列。
     *
     * <p>与 {@link #themes()} 分开两个端点，是因为一个是编译期常量、一个是按租户过滤的库表数据。
     * 合成一个端点会让静态目录也带上租户上下文，缓存与测试都得跟着复杂化。</p>
     */
    @Operation(summary = "自建主题库（平台级 + 本租户，含未发布草稿）")
    @GetMapping("/themes/library")
    public R<List<BrandThemeVO>> themeLibrary() {
        return R.ok(themeService.library());
    }

    @Operation(summary = "保存自建主题草稿（发布后才进别人的主题选择器）")
    @PostMapping("/themes/draft")
    public R<BrandThemeVO> saveThemeDraft(@Valid @RequestBody ThemeSaveRequest request) {
        return R.ok(themeService.saveDraft(request));
    }

    @Operation(summary = "发布自建主题（最新草稿或指定版本）")
    @PostMapping("/themes/publish")
    public R<BrandThemeVO> publishTheme(@Valid @RequestBody ThemePublishRequest request) {
        return R.ok(themeService.publish(request.getCode(), request.getScope(),
                request.getVersion(), request.getChangeNote()));
    }

    @Operation(summary = "回滚自建主题到历史版本")
    @PostMapping("/themes/rollback")
    public R<BrandThemeVO> rollbackTheme(@Valid @RequestBody ThemePublishRequest request) {
        return R.ok(themeService.rollback(request.getCode(), request.getScope(), request.getVersion()));
    }

    @Operation(summary = "下架自建主题：立刻从所有人的主题选择器里移除，草稿保留")
    @PostMapping("/themes/unpublish")
    public R<Void> unpublishTheme(@Valid @RequestBody ThemePublishRequest request) {
        themeService.unpublish(request.getCode(), request.getScope());
        return R.ok();
    }

    @Operation(summary = "自建主题的版本历史")
    @GetMapping("/themes/versions")
    public R<PageResult<ConfigVersionEntity>> themeVersions(@RequestParam String code,
                                                            @RequestParam(required = false) String scope,
                                                            PageQuery query) {
        return R.ok(themeService.versions(code, scope, query));
    }

    @Operation(summary = "保存草稿（不直接生效）")
    @PostMapping("/draft")
    public R<ConfigVersionEntity> saveDraft(@Valid @RequestBody BrandSaveRequest request) {
        return R.ok(brandService.saveDraft(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "最新草稿快照")
    @GetMapping("/draft/latest")
    public R<Map<String, Object>> latestDraft() {
        ConfigVersionEntity draft = versionService.latestDraft(SecurityUtils.currentTenantId(),
                BrandVersionService.TYPE_BRAND, BrandService.CONFIG_KEY);
        return R.ok(draft == null ? null : com.nexusiam.common.util.JsonUtils.toMap(draft.getSnapshot()));
    }

    @Operation(summary = "发布（最新草稿或指定版本），回写主表并生效")
    @PostMapping("/publish")
    public R<BrandConfigEntity> publish(@RequestBody(required = false) PublishRequest request) {
        PublishRequest req = request == null ? new PublishRequest() : request;
        return R.ok(brandService.publish(SecurityUtils.currentTenantId(), req.getVersion(), req.getChangeNote()));
    }

    @Operation(summary = "回滚到历史版本")
    @PostMapping("/rollback")
    public R<BrandConfigEntity> rollback(@RequestBody PublishRequest request) {
        return R.ok(brandService.rollback(SecurityUtils.currentTenantId(), request.getVersion()));
    }

    @Operation(summary = "版本历史")
    @GetMapping("/versions")
    public R<PageResult<ConfigVersionEntity>> versions(PageQuery query) {
        return R.ok(versionService.list(SecurityUtils.currentTenantId(),
                BrandVersionService.TYPE_BRAND, BrandService.CONFIG_KEY, query));
    }

    @Operation(summary = "版本 diff 对比")
    @GetMapping("/diff")
    public R<List<Map<String, Object>>> diff(@RequestParam Long leftVersionId, @RequestParam Long rightVersionId) {
        return R.ok(versionService.diff(SecurityUtils.currentTenantId(), leftVersionId, rightVersionId));
    }

    @Operation(summary = "导出品牌 + 登录页配置（JSON，多环境迁移）")
    @GetMapping("/export")
    public R<Map<String, Object>> export() {
        Long tenantId = SecurityUtils.currentTenantId();
        Map<String, Object> export = new LinkedHashMap<>(brandService.exportSnapshot(tenantId));
        export.put("loginPages", loginPageService.exportAll(tenantId));
        return R.ok(export);
    }

    @Operation(summary = "导入为草稿（发布后生效）")
    @PostMapping("/import")
    public R<Map<String, Object>> importConfig(@RequestBody ImportRequest request) {
        Long tenantId = SecurityUtils.currentTenantId();
        Map<String, Object> result = new LinkedHashMap<>();
        if (request.getBrand() != null) {
            result.put("brandDraftVersion",
                    brandService.importAsDraft(tenantId, request.getBrand()).getVersion());
        }
        if (request.getLoginPages() != null) {
            result.put("loginPageDrafts", loginPageService.importAsDraft(tenantId, request.getLoginPages()));
        }
        return R.ok(result);
    }
}
