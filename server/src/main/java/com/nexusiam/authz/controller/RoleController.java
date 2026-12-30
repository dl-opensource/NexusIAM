package com.nexusiam.authz.controller;

import com.nexusiam.authz.dto.RolePermissionBindRequest;
import com.nexusiam.authz.dto.RoleQuery;
import com.nexusiam.authz.dto.RoleSaveRequest;
import com.nexusiam.authz.dto.RoleStatusRequest;
import com.nexusiam.authz.dto.SubjectRoleQuery;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.vo.PermissionVO;
import com.nexusiam.authz.vo.RoleVO;
import com.nexusiam.authz.vo.SubjectRoleVO;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@Tag(name = "角色", description = "角色 CRUD、启停、权限绑定（含继承与职责分离约束）与成员查询")
@RestController
@RequestMapping("/api/v1/roles")
@RequiredArgsConstructor
public class RoleController {

    private final RoleService roleService;
    private final SubjectRoleService subjectRoleService;

    @Operation(summary = "分页查询角色，默认包含平台级下发的内置角色")
    @GetMapping
    public R<PageResult<RoleVO>> page(RoleQuery query) {
        return R.ok(roleService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "角色详情，含生效成员数")
    @GetMapping("/{id}")
    public R<RoleVO> get(@PathVariable Long id) {
        return R.ok(roleService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "角色生效的权限点（含继承角色，只取 ALLOW）")
    @GetMapping("/{id}/permissions")
    public R<List<PermissionVO>> permissions(@PathVariable Long id) {
        return R.ok(roleService.effectivePermissions(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "角色的主体绑定分页查询")
    @GetMapping("/{id}/subjects")
    public R<PageResult<SubjectRoleVO>> subjects(@PathVariable Long id, SubjectRoleQuery query) {
        return R.ok(subjectRoleService.pageByRole(SecurityUtils.currentTenantId(), id, query));
    }

    @Operation(summary = "创建角色，可同时绑定权限")
    @PostMapping
    public R<Long> create(@Valid @RequestBody RoleSaveRequest request) {
        SecurityUtils.requirePermission("role:create");
        return R.ok(roleService.create(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "更新角色，内置角色的编码与类型不可修改")
    @PutMapping("/{id}")
    public R<Void> update(@PathVariable Long id, @Valid @RequestBody RoleSaveRequest request) {
        SecurityUtils.requirePermission("role:update");
        roleService.update(SecurityUtils.currentTenantId(), id, request);
        return R.ok();
    }

    @Operation(summary = "启用/停用角色，停用后立即失效于权限计算")
    @PatchMapping("/{id}/status")
    public R<Void> changeStatus(@PathVariable Long id, @Valid @RequestBody RoleStatusRequest request) {
        SecurityUtils.requirePermission("role:update");
        roleService.changeStatus(SecurityUtils.currentTenantId(), id, request.getStatus());
        return R.ok();
    }

    @Operation(summary = "删除角色，内置角色拒绝；仍有绑定时需 force=true")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id,
                          @RequestParam(required = false, defaultValue = "false") boolean force) {
        SecurityUtils.requirePermission("role:delete");
        roleService.delete(SecurityUtils.currentTenantId(), id, force);
        return R.ok();
    }

    @Operation(summary = "全量替换角色的权限绑定，按差异发布 permission.granted/revoked 事件")
    @PutMapping("/{id}/permissions")
    public R<RoleService.BindingDiff> bindPermissions(@PathVariable Long id,
                                                      @Valid @RequestBody RolePermissionBindRequest request) {
        SecurityUtils.requirePermission("role:bind");
        return R.ok(roleService.bindPermissions(SecurityUtils.currentTenantId(), id, request.getPermissionIds()));
    }
}
