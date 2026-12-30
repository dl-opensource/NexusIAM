package com.nexusiam.identity.controller;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.identity.dto.OrgMoveRequest;
import com.nexusiam.identity.dto.OrgSaveRequest;
import com.nexusiam.identity.dto.OrgVO;
import com.nexusiam.identity.dto.UserQuery;
import com.nexusiam.identity.dto.UserVO;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.UserService;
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

@Tag(name = "组织架构", description = "组织树 CRUD、节点移动、按组织查询用户")
@RestController
@RequestMapping("/api/v1/orgs")
@RequiredArgsConstructor
public class OrgController {

    private final OrgService orgService;
    private final UserService userService;

    @Operation(summary = "组织树，rootId 非空时返回该节点的子树，keyword 命中节点及其祖先")
    @GetMapping("/tree")
    public R<List<OrgVO>> tree(@RequestParam(required = false) Long rootId,
                               @RequestParam(required = false) String keyword) {
        return R.ok(orgService.tree(SecurityUtils.currentTenantId(), rootId, keyword));
    }

    @Operation(summary = "创建组织")
    @PostMapping
    public R<Long> create(@Valid @RequestBody OrgSaveRequest request) {
        return R.ok(orgService.create(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "查询组织详情")
    @GetMapping("/{id}")
    public R<OrgVO> get(@PathVariable Long id) {
        return R.ok(orgService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "更新组织")
    @PutMapping("/{id}")
    public R<Void> update(@PathVariable Long id, @Valid @RequestBody OrgSaveRequest request) {
        orgService.update(SecurityUtils.currentTenantId(), id, request);
        return R.ok();
    }

    @Operation(summary = "移动组织节点，级联更新子孙的物化路径与层级")
    @PostMapping("/{id}/move")
    public R<Void> move(@PathVariable Long id, @Valid @RequestBody OrgMoveRequest request) {
        orgService.move(SecurityUtils.currentTenantId(), id, request);
        return R.ok();
    }

    @Operation(summary = "删除组织（存在下级组织或用户时拒绝）")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        orgService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }

    @Operation(summary = "直接下级组织")
    @GetMapping("/{id}/children")
    public R<List<OrgVO>> children(@PathVariable Long id) {
        return R.ok(orgService.children(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "组织及其全部子孙的 ID 集合")
    @GetMapping("/{id}/subtree")
    public R<List<Long>> subtree(@PathVariable Long id) {
        return R.ok(orgService.subtreeOrgIds(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "组织链（自下而上，含自身）")
    @GetMapping("/{id}/ancestors")
    public R<List<Long>> ancestors(@PathVariable Long id) {
        return R.ok(orgService.ancestors(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "组织下的用户分页列表（默认连同子组织，主组织或兼职归属命中即算）")
    @GetMapping("/{id}/users")
    public R<PageResult<UserVO>> users(@PathVariable Long id, UserQuery query) {
        query.setOrgId(id);
        return R.ok(userService.page(SecurityUtils.currentTenantId(), query));
    }
}
