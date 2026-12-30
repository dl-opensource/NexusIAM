package com.nexusiam.identity.controller;

import com.nexusiam.common.api.R;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.identity.dto.InvitationQuery;
import com.nexusiam.identity.dto.InvitationUpsertRequest;
import com.nexusiam.identity.dto.InvitationVO;
import com.nexusiam.identity.dto.StatusChangeRequest;
import com.nexusiam.identity.service.InvitationService;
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
import org.springframework.web.bind.annotation.RestController;

@Tag(name = "注册邀请码", description = "按批次限定自助注册人数，并指定落地组织、用户类型与默认角色")
@RestController
@RequestMapping("/api/v1/invitations")
@RequiredArgsConstructor
public class InvitationController {

    private final InvitationService invitationService;

    @Operation(summary = "分页查询邀请码，usable=true 仅返回当前可用的")
    @GetMapping
    public R<PageResult<InvitationVO>> page(InvitationQuery query) {
        return R.ok(invitationService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "邀请码详情")
    @GetMapping("/{id}")
    public R<InvitationVO> get(@PathVariable Long id) {
        return R.ok(invitationService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "创建邀请码，code 留空由服务端生成随机码")
    @PostMapping
    public R<Long> create(@Valid @RequestBody InvitationUpsertRequest request) {
        return R.ok(invitationService.create(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "更新邀请码；默认组织/角色/失效时间留空即清空，code 与已用次数不可改")
    @PutMapping("/{id}")
    public R<Void> update(@PathVariable Long id, @Valid @RequestBody InvitationUpsertRequest request) {
        invitationService.update(SecurityUtils.currentTenantId(), id, request);
        return R.ok();
    }

    @Operation(summary = "删除邀请码（逻辑删除，已发出的码立即失效）")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        invitationService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }

    @Operation(summary = "启用/停用邀请码")
    @PatchMapping("/{id}/status")
    public R<Void> changeStatus(@PathVariable Long id, @Valid @RequestBody StatusChangeRequest request) {
        invitationService.changeStatus(SecurityUtils.currentTenantId(), id, request.getStatus());
        return R.ok();
    }
}