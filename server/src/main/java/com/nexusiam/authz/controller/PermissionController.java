package com.nexusiam.authz.controller;

import com.nexusiam.authz.dto.PermissionQuery;
import com.nexusiam.authz.dto.PermissionSaveRequest;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.vo.PermissionTreeVO;
import com.nexusiam.authz.vo.PermissionVO;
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
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@Tag(name = "权限点", description = "权限点 CRUD、按模块/资源分组的权限树，内置权限点不可编辑与删除")
@RestController
@RequestMapping("/api/v1/permissions")
@RequiredArgsConstructor
public class PermissionController {

    private final PermissionService permissionService;

    @Operation(summary = "分页查询权限点，默认包含平台级下发的内置权限点")
    @GetMapping
    public R<PageResult<PermissionVO>> page(PermissionQuery query) {
        return R.ok(permissionService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "权限树：模块（category）→ 资源（resource_type）→ 权限点",
            description = "appId 可选。给了就只返回该应用命名空间下的权限点，角色配权限点必须带上它——"
                    + "跨命名空间的绑定后端会指名拒绝；不给则返回本租户可见的全部权限点，模块筛选下拉用的是这一档。")
    @GetMapping("/tree")
    public R<List<PermissionTreeVO>> tree(@RequestParam(name = "appId", required = false) Long appId) {
        return R.ok(permissionService.tree(SecurityUtils.currentTenantId(), appId));
    }

    @Operation(summary = "权限点详情")
    @GetMapping("/{id}")
    public R<PermissionVO> get(@PathVariable Long id) {
        return R.ok(permissionService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "创建权限点，编码在租户内唯一")
    @PostMapping
    public R<Long> create(@Valid @RequestBody PermissionSaveRequest request) {
        SecurityUtils.requirePermission("permission:create");
        return R.ok(permissionService.create(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "更新权限点，系统内置权限点拒绝修改")
    @PutMapping("/{id}")
    public R<Void> update(@PathVariable Long id, @Valid @RequestBody PermissionSaveRequest request) {
        SecurityUtils.requirePermission("permission:update");
        permissionService.update(SecurityUtils.currentTenantId(), id, request);
        return R.ok();
    }

    @Operation(summary = "删除权限点，内置或已被角色引用时拒绝")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        SecurityUtils.requirePermission("permission:delete");
        permissionService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }
}
