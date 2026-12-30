package com.nexusiam.app.controller;

import com.nexusiam.app.provisioning.AppProvisioningService;
import com.nexusiam.app.provisioning.vo.ProvisioningDeliveryVO;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 应用级 SCIM 下游开通的管理端点。
 *
 * <p>挂在 {@code /api/v1/apps} 前缀下，因此由 {@code ApiAccessRules} 的 {@code app} 模块规则
 * 统一收口：GET → {@code app:read}，POST → {@code app:write}。三个 POST 都会使服务器向
 * 外部地址发起请求：权限点放行不等于目标地址可信。</p>
 *
 * <p>所有端点都以 {@code /{id}}（应用主键）开头：应用是租户归属的锚点，
 * {@code AppService#require} 会先做同租户断言，再允许访问其投递记录。</p>
 */
@Tag(name = "应用开通", description = "应用级 SCIM 下游开通：投递日志、人工重推、全量同步、连通性自检")
@RestController
@RequestMapping("/api/v1/apps")
@RequiredArgsConstructor
public class AppProvisioningController {

    private static final String PERMISSION_READ = "app:read";
    private static final String PERMISSION_WRITE = "app:write";

    private final AppProvisioningService provisioningService;

    @Operation(summary = "分页查询开通投递日志")
    @GetMapping("/{id}/provisioning/deliveries")
    public R<PageResult<ProvisioningDeliveryVO>> deliveries(@PathVariable Long id,
                                                            @RequestParam(required = false) String status,
                                                            PageQuery query) {
        SecurityUtils.requirePermission(PERMISSION_READ);
        return R.ok(provisioningService.page(id, status, query));
    }

    @Operation(summary = "开通投递明细（含请求载荷）")
    @GetMapping("/{id}/provisioning/deliveries/{deliveryId}")
    public R<ProvisioningDeliveryVO> delivery(@PathVariable Long id, @PathVariable Long deliveryId) {
        SecurityUtils.requirePermission(PERMISSION_READ);
        return R.ok(provisioningService.detail(id, deliveryId));
    }

    @Operation(summary = "人工重推一条投递")
    @PostMapping("/{id}/provisioning/deliveries/{deliveryId}/retry")
    public R<Void> retry(@PathVariable Long id, @PathVariable Long deliveryId) {
        SecurityUtils.requirePermission(PERMISSION_WRITE);
        provisioningService.retry(id, deliveryId);
        return R.ok();
    }

    @Operation(summary = "全量同步：把本租户所有用户推一遍（补齐存量）")
    @PostMapping("/{id}/provisioning/sync")
    public R<AppProvisioningService.SyncResult> sync(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERMISSION_WRITE);
        return R.ok(provisioningService.syncAll(id));
    }

    @Operation(summary = "连通性自检：只读下游 /Users，不入投递台账")
    @PostMapping("/{id}/provisioning/test")
    public R<AppProvisioningService.ProbeResult> test(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERMISSION_WRITE);
        return R.ok(provisioningService.testConnection(id));
    }
}
