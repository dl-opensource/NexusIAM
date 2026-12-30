package com.nexusiam.authz.controller;

import com.nexusiam.authz.dto.SubjectRoleGrantRequest;
import com.nexusiam.authz.dto.SubjectRoleQuery;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.vo.SubjectRoleVO;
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
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@Tag(name = "主体角色绑定", description = "用户/组/组织/服务账号/Agent 的角色授予与回收，支持有效期与职责分离校验")
@RestController
@RequestMapping("/api/v1/subject-roles")
@RequiredArgsConstructor
public class SubjectRoleController {

    private final SubjectRoleService subjectRoleService;

    @Operation(summary = "授予角色，冲突的职责分离约束会被拒绝并审计")
    @PostMapping
    public R<Long> grant(@Valid @RequestBody SubjectRoleGrantRequest request) {
        SecurityUtils.requirePermission("role:grant");
        return R.ok(subjectRoleService.grant(SecurityUtils.currentTenantId(), request,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "回收角色，orgId 为空表示回收该角色下的全部组织范围绑定")
    @DeleteMapping
    public R<Integer> revoke(@RequestParam String subjectType,
                             @RequestParam Long subjectId,
                             @RequestParam Long roleId,
                             @RequestParam(required = false) Long orgId,
                             @RequestParam(required = false) String reason) {
        SecurityUtils.requirePermission("role:revoke");
        return R.ok(subjectRoleService.revoke(SecurityUtils.currentTenantId(), subjectType, subjectId, roleId,
                orgId, reason, SecurityUtils.currentUsername()));
    }

    @Operation(summary = "按主体分页查询绑定，默认过滤已过期与未生效记录")
    @GetMapping("/by-subject")
    public R<PageResult<SubjectRoleVO>> bySubject(SubjectRoleQuery query) {
        return R.ok(subjectRoleService.pageBySubject(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "到期预警：未来 N 天内到期的生效绑定，默认 7 天")
    @GetMapping("/expired-soon")
    public R<PageResult<SubjectRoleVO>> expiredSoon(@RequestParam(required = false, defaultValue = "7") int days,
                                                    PageQuery query) {
        return R.ok(subjectRoleService.pageExpiringSoon(SecurityUtils.currentTenantId(), days, query));
    }
}
