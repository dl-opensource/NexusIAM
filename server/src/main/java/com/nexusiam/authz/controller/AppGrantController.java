package com.nexusiam.authz.controller;

import com.nexusiam.authz.dto.AppGrantQuery;
import com.nexusiam.authz.dto.AppGrantSaveRequest;
import com.nexusiam.authz.service.AppGrantService;
import com.nexusiam.authz.vo.AppGrantVO;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@Tag(name = "应用授权", description = "谁可以 SSO 到哪个应用，以及在应用内映射的角色（支持用户/组/角色/组织）")
@RestController
@RequestMapping("/api/v1/app-grants")
@RequiredArgsConstructor
public class AppGrantController {

    private final AppGrantService appGrantService;

    @Operation(summary = "分页查询应用授权，默认过滤已过期记录")
    @GetMapping
    public R<PageResult<AppGrantVO>> page(AppGrantQuery query) {
        return R.ok(appGrantService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "授予应用访问权，同一主体重复授予时更新应用内角色与到期时间")
    @PostMapping
    public R<Long> grant(@Valid @RequestBody AppGrantSaveRequest request) {
        SecurityUtils.requirePermission("app:grant");
        return R.ok(appGrantService.grant(SecurityUtils.currentTenantId(), request, SecurityUtils.currentUsername()));
    }

    @Operation(summary = "撤销应用授权")
    @DeleteMapping("/{id}")
    public R<Void> revoke(@PathVariable Long id, @RequestParam(required = false) String reason) {
        SecurityUtils.requirePermission("app:revoke");
        appGrantService.revoke(SecurityUtils.currentTenantId(), id, reason, SecurityUtils.currentUsername());
        return R.ok();
    }

    @Operation(summary = "按主体查询可见的应用授权（含组/组织/角色继承）")
    @GetMapping("/by-subject")
    public R<PageResult<AppGrantVO>> bySubject(@RequestParam String subjectType,
                                               @RequestParam Long subjectId,
                                               @RequestParam(required = false, defaultValue = "false")
                                               boolean includeExpired,
                                               PageQuery query) {
        return R.ok(appGrantService.pageBySubject(SecurityUtils.currentTenantId(), subjectType, subjectId,
                includeExpired, query));
    }

    @Operation(summary = "按应用查询授权主体列表")
    @GetMapping("/by-app")
    public R<PageResult<AppGrantVO>> byApp(@RequestParam Long appId, AppGrantQuery query) {
        return R.ok(appGrantService.pageByApp(SecurityUtils.currentTenantId(), appId, query));
    }
}
