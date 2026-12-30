package com.nexusiam.brand.impl;

import com.nexusiam.brand.impl.dto.LoginPageSaveRequest;
import com.nexusiam.brand.impl.dto.PublishRequest;
import com.nexusiam.brand.impl.entity.ConfigVersionEntity;
import com.nexusiam.brand.impl.entity.LoginPageConfigEntity;
import com.nexusiam.brand.spi.BrandPort;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.JsonUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@Tag(name = "登录页配置", description = "按页面类型草稿-预览-发布-回滚，社交按钮与注册字段配置")
@RestController
@RequestMapping("/api/v1/login-pages")
@RequiredArgsConstructor
public class LoginPageController {

    private final LoginPageService loginPageService;
    private final BrandVersionService versionService;

    @Operation(summary = "当前生效配置")
    @GetMapping("/{pageType}")
    public R<LoginPageConfigEntity> current(@PathVariable String pageType) {
        return R.ok(loginPageService.effective(SecurityUtils.currentTenantId(),
                LoginPageService.normalizePageType(pageType)));
    }

    @Operation(summary = "渲染契约预览（含社交按钮/登录方式/CSS 变量）")
    @GetMapping("/{pageType}/preview")
    public R<BrandPort.LoginPageView> preview(@PathVariable String pageType,
                                              @RequestParam(defaultValue = "false") boolean draft) {
        Long tenantId = SecurityUtils.currentTenantId();
        String type = LoginPageService.normalizePageType(pageType);
        if (draft) {
            ConfigVersionEntity draftVersion = versionService.latestDraft(tenantId,
                    BrandVersionService.TYPE_LOGIN_PAGE, type);
            if (draftVersion != null) {
                Map<String, Object> snapshot = JsonUtils.toMap(draftVersion.getSnapshot());
                LoginPageConfigEntity entity = loginPageService.fromSnapshot(tenantId, snapshot);
                return R.ok(previewOfDraft(tenantId, entity, draftVersion.getVersion()));
            }
        }
        return R.ok(loginPageService.resolveLoginPage(tenantId, type, null));
    }

    private BrandPort.LoginPageView previewOfDraft(Long tenantId, LoginPageConfigEntity entity, Integer version) {
        // 用草稿实体临时替换解析结果中的可变部分
        BrandPort.LoginPageView base = loginPageService.resolveLoginPage(tenantId, entity.getPageType(), null);
        Map<String, Object> config = loginPageService.toSnapshot(entity);
        return new com.nexusiam.brand.impl.view.LoginPageViewImpl(
                tenantId,
                entity.getPageType(),
                entity.getLayout(),
                config,
                loginPageService.socialProviders(tenantId, entity),
                com.nexusiam.common.util.JsonUtils.parse(entity.getRegisterFields(),
                        new com.fasterxml.jackson.core.type.TypeReference<>() {
                        }),
                LoginPageService.enabledMethods(entity),
                entity.getDefaultMethod(),
                LoginPageService.flattenI18nOverrides(entity.getI18nOverrides()),
                base.cssVariables(),
                entity.getAllowSelfRegister() != null && entity.getAllowSelfRegister() == 1,
                version);
    }

    @Operation(summary = "保存草稿")
    @PostMapping("/draft")
    public R<ConfigVersionEntity> saveDraft(@Valid @RequestBody LoginPageSaveRequest request) {
        return R.ok(loginPageService.saveDraft(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "最新草稿快照")
    @GetMapping("/{pageType}/draft/latest")
    public R<Map<String, Object>> latestDraft(@PathVariable String pageType) {
        ConfigVersionEntity draft = versionService.latestDraft(SecurityUtils.currentTenantId(),
                BrandVersionService.TYPE_LOGIN_PAGE, LoginPageService.normalizePageType(pageType));
        return R.ok(draft == null ? null : JsonUtils.toMap(draft.getSnapshot()));
    }

    @Operation(summary = "发布")
    @PostMapping("/{pageType}/publish")
    public R<LoginPageConfigEntity> publish(@PathVariable String pageType,
                                            @RequestBody(required = false) PublishRequest request) {
        PublishRequest req = request == null ? new PublishRequest() : request;
        return R.ok(loginPageService.publish(SecurityUtils.currentTenantId(), pageType,
                req.getVersion(), req.getChangeNote()));
    }

    @Operation(summary = "回滚到历史版本")
    @PostMapping("/{pageType}/rollback")
    public R<LoginPageConfigEntity> rollback(@PathVariable String pageType,
                                             @RequestBody PublishRequest request) {
        return R.ok(loginPageService.rollback(SecurityUtils.currentTenantId(), pageType, request.getVersion()));
    }

    @Operation(summary = "版本历史")
    @GetMapping("/{pageType}/versions")
    public R<PageResult<ConfigVersionEntity>> versions(@PathVariable String pageType, PageQuery query) {
        return R.ok(versionService.list(SecurityUtils.currentTenantId(),
                BrandVersionService.TYPE_LOGIN_PAGE, LoginPageService.normalizePageType(pageType), query));
    }

    @Operation(summary = "版本 diff 对比")
    @GetMapping("/diff")
    public R<List<Map<String, Object>>> diff(@RequestParam Long leftVersionId, @RequestParam Long rightVersionId) {
        return R.ok(versionService.diff(SecurityUtils.currentTenantId(), leftVersionId, rightVersionId));
    }

    @Operation(summary = "可用社交 IdP 列表（读 nxi_upstream_idp，供前端拖拽排序）")
    @GetMapping("/available-idps")
    public R<List<Map<String, Object>>> availableIdps() {
        return R.ok(loginPageService.availableIdps(SecurityUtils.currentTenantId()));
    }

    /**
     * 注册页的出厂默认字段。
     *
     * <p>已经存过配置行的租户走不到 {@code defaults()}，控制台上「填入默认字段配置」这个按钮
     * 只能从这里取；在前端另抄一份字面量的话，出厂默认改了而按钮没改，
     * 管理员按出来的就和全新安装拿到的不是同一套字段。</p>
     */
    @Operation(summary = "注册页出厂默认字段")
    @GetMapping("/default-register-fields")
    public R<List<Map<String, Object>>> defaultRegisterFields() {
        return R.ok(LoginPageService.DEFAULT_REGISTER_FIELDS);
    }
}
