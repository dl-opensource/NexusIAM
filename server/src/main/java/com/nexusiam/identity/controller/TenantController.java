package com.nexusiam.identity.controller;

import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.identity.dto.StatusChangeRequest;
import com.nexusiam.identity.dto.TenantAdminBootstrapRequest;
import com.nexusiam.identity.dto.TenantAdminBootstrapVO;
import com.nexusiam.identity.dto.TenantFederationSaveRequest;
import com.nexusiam.identity.dto.TenantSaveRequest;
import com.nexusiam.identity.dto.TenantVO;
import com.nexusiam.identity.entity.TenantFederationEntity;
import com.nexusiam.identity.service.TenantBootstrapService;
import com.nexusiam.identity.service.TenantService;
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
import java.util.Map;

@Tag(name = "租户管理", description = "租户 CRUD、状态流转、默认租户、配额统计、首个管理员初始化与跨租户联邦授权")
@RestController
@RequestMapping("/api/v1/tenants")
@RequiredArgsConstructor
public class TenantController {

    private final TenantService tenantService;
    private final TenantBootstrapService tenantBootstrapService;

    @Operation(summary = "分页查询租户")
    @GetMapping
    public R<PageResult<TenantVO>> page(PageQuery query,
                                        @RequestParam(required = false) String status,
                                        @RequestParam(required = false) String type) {
        return R.ok(tenantService.page(query, status, type));
    }

    @Operation(summary = "创建租户")
    @PostMapping
    public R<Long> create(@Valid @RequestBody TenantSaveRequest request) {
        return R.ok(tenantService.create(request));
    }

    @Operation(summary = "查询租户详情")
    @GetMapping("/{id}")
    public R<TenantVO> get(@PathVariable Long id) {
        return R.ok(tenantService.get(id));
    }

    @Operation(summary = "更新租户")
    @PutMapping("/{id}")
    public R<Void> update(@PathVariable Long id, @Valid @RequestBody TenantSaveRequest request) {
        tenantService.update(id, request);
        return R.ok();
    }

    @Operation(summary = "删除租户")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        tenantService.delete(id);
        return R.ok();
    }

    @Operation(summary = "变更租户状态：ACTIVE/SUSPENDED/ARCHIVED")
    @PostMapping("/{id}/status")
    public R<Void> changeStatus(@PathVariable Long id, @Valid @RequestBody StatusChangeRequest request) {
        tenantService.changeStatus(id, request);
        return R.ok();
    }

    @Operation(summary = "设为默认租户")
    @PostMapping("/{id}/default")
    public R<Void> markDefault(@PathVariable Long id) {
        tenantService.markDefault(id);
        return R.ok();
    }

    @Operation(summary = "以指定租户的身份操作（平台管理员切换租户）")
    @PostMapping("/{id}/act-as")
    public R<TenantVO> actAs(@PathVariable Long id) {
        return R.ok(tenantService.actAs(id));
    }

    @Operation(summary = "租户用量统计（用户数与配额）")
    @GetMapping("/{id}/stats")
    public R<Map<String, Object>> stats(@PathVariable Long id) {
        return R.ok(tenantService.stats(id));
    }

    /**
     * 新建租户在初始化前无法登录：{@code TenantService.create} 只插入一行租户，
     * 建号端点将租户固定为调用者自身的租户。本端点是界面上唯一能向新租户
     * 写入首个管理员的入口，详见 {@link TenantBootstrapService}。
     */
    @Operation(summary = "初始化租户首个管理员（口令系统生成，仅本次响应返回明文）")
    @PostMapping("/{id}/bootstrap-admin")
    public R<TenantAdminBootstrapVO> bootstrapAdmin(@PathVariable Long id,
                                                    @Valid @RequestBody TenantAdminBootstrapRequest request) {
        TenantAdminBootstrapVO vo = tenantBootstrapService.bootstrapAdmin(id, request);
        return R.ok(vo, "管理员已创建。口令仅本次返回，关闭后无法再次查看，请立即通过安全渠道告知对方");
    }

    @Operation(summary = "查询跨租户联邦授权")
    @GetMapping("/federations")
    public R<List<TenantFederationEntity>> listFederations(
            @RequestParam(required = false) Long homeTenantId,
            @RequestParam(required = false) Long guestTenantId) {
        return R.ok(tenantService.listFederations(homeTenantId, guestTenantId));
    }

    @Operation(summary = "创建跨租户联邦授权")
    @PostMapping("/federations")
    public R<Long> createFederation(@Valid @RequestBody TenantFederationSaveRequest request) {
        return R.ok(tenantService.createFederation(request));
    }

    @Operation(summary = "更新跨租户联邦授权")
    @PutMapping("/federations/{id}")
    public R<Void> updateFederation(@PathVariable Long id,
                                    @Valid @RequestBody TenantFederationSaveRequest request) {
        tenantService.updateFederation(id, request);
        return R.ok();
    }

    @Operation(summary = "删除跨租户联邦授权")
    @DeleteMapping("/federations/{id}")
    public R<Void> deleteFederation(@PathVariable Long id) {
        tenantService.deleteFederation(id);
        return R.ok();
    }
}
