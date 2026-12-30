package com.nexusiam.identity.controller;

import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.identity.dto.GroupMemberRequest;
import com.nexusiam.identity.dto.UserGroupSaveRequest;
import com.nexusiam.identity.dto.UserGroupVO;
import com.nexusiam.identity.service.UserGroupService;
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

@Tag(name = "用户组", description = "静态组与动态组（规则表达式）、成员管理与动态组重算")
@RestController
@RequestMapping("/api/v1/user-groups")
@RequiredArgsConstructor
public class UserGroupController {

    private final UserGroupService userGroupService;

    @Operation(summary = "分页查询用户组，type=STATIC/DYNAMIC")
    @GetMapping
    public R<PageResult<UserGroupVO>> page(PageQuery query,
                                           @RequestParam(required = false) String type) {
        return R.ok(userGroupService.page(SecurityUtils.currentTenantId(), query, type));
    }

    @Operation(summary = "创建用户组，动态组创建后立即重算成员")
    @PostMapping
    public R<Long> create(@Valid @RequestBody UserGroupSaveRequest request) {
        return R.ok(userGroupService.create(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "用户组详情")
    @GetMapping("/{id}")
    public R<UserGroupVO> get(@PathVariable Long id) {
        return R.ok(userGroupService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "更新用户组，动态组规则变更时立即重算")
    @PutMapping("/{id}")
    public R<Void> update(@PathVariable Long id, @Valid @RequestBody UserGroupSaveRequest request) {
        userGroupService.update(SecurityUtils.currentTenantId(), id, request);
        return R.ok();
    }

    @Operation(summary = "删除用户组及其成员关系")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        userGroupService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }

    @Operation(summary = "分页查询组成员（自动过滤已过期成员）")
    @GetMapping("/{id}/members")
    public R<PageResult<UserGroupVO.MemberVO>> pageMembers(@PathVariable Long id, PageQuery query) {
        return R.ok(userGroupService.pageMembers(SecurityUtils.currentTenantId(), id, query));
    }

    @Operation(summary = "添加组成员，返回新增数量")
    @PostMapping("/{id}/members")
    public R<Integer> addMembers(@PathVariable Long id, @Valid @RequestBody GroupMemberRequest request) {
        return R.ok(userGroupService.addMembers(SecurityUtils.currentTenantId(), id, request));
    }

    @Operation(summary = "移除组成员，返回移除数量")
    @DeleteMapping("/{id}/members")
    public R<Integer> removeMembers(@PathVariable Long id, @Valid @RequestBody GroupMemberRequest request) {
        return R.ok(userGroupService.removeMembers(SecurityUtils.currentTenantId(), id, request));
    }

    @Operation(summary = "手动触发动态组重算，返回命中成员数")
    @PostMapping("/{id}/recompute")
    public R<Integer> recompute(@PathVariable Long id) {
        return R.ok(userGroupService.recompute(SecurityUtils.currentTenantId(), id, true));
    }
}
