package com.nexusiam.device;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.device.entity.DeviceEntity;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.Data;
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

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 设备管理接口。自助侧仅处理我的设备，管理侧可拉黑、设置合规状态。
 */
@Tag(name = "设备管理", description = "设备指纹、可信设备、黑名单与合规状态")
@RestController
@RequestMapping("/api/v1/devices")
@RequiredArgsConstructor
public class DeviceController {

    private final DeviceService deviceService;
    private final TrustedDeviceService trustedDeviceService;
    private final DeviceSecurityProperties deviceProperties;

    @Data
    public static class ComplianceRequest {
        /** COMPLIANT / NON_COMPLIANT / UNKNOWN */
        private String status;
        private Map<String, Object> detail;
    }

    @Operation(summary = "设备分页列表（管理侧）")
    @GetMapping
    public R<PageResult<DeviceEntity>> page(PageQuery query,
                                            @RequestParam(required = false) Long userId,
                                            @RequestParam(required = false) String ip,
                                            @RequestParam(required = false) String fingerprint,
                                            @RequestParam(required = false) String complianceStatus,
                                            @RequestParam(required = false) Boolean trusted,
                                            @RequestParam(required = false) Boolean blocked) {
        requireAdmin();
        DeviceService.DeviceQuery deviceQuery = DeviceService.DeviceQuery.builder()
                .userId(userId)
                .ip(ip)
                .fingerprint(fingerprint)
                .complianceStatus(complianceStatus)
                .trusted(trusted)
                .blocked(blocked)
                .keyword(query.getKeyword())
                .pageNum(query.getPageNum())
                .pageSize(query.getPageSize())
                .build();
        return R.ok(deviceService.pageAll(SecurityUtils.currentTenantId(), deviceQuery));
    }

    @Operation(summary = "合规状态统计")
    @GetMapping("/compliance-stats")
    public R<List<Map<String, Object>>> complianceStats() {
        requireAdmin();
        return R.ok(deviceService.complianceStats(SecurityUtils.currentTenantId()));
    }

    @Operation(summary = "我的设备列表")
    @GetMapping("/mine")
    public R<List<DeviceEntity>> mine() {
        Long userId = SecurityUtils.currentUserId();
        if (userId == null) {
            throw new BizException(ErrorCode.UNAUTHENTICATED);
        }
        return R.ok(deviceService.listMine(SecurityUtils.homeTenantId(), userId));
    }

    @Operation(summary = "将当前设备标记为可信设备，并下发签名 Cookie")
    @PostMapping("/trust-current")
    public R<Map<String, Object>> trustCurrent(@RequestParam(required = false) Integer days,
                                               HttpServletRequest request, HttpServletResponse response) {
        Long userId = SecurityUtils.currentUserId();
        if (userId == null) {
            throw new BizException(ErrorCode.UNAUTHENTICATED);
        }
        // 可信设备绑定当前用户本人，与管理员正在操作的租户无关：
        // 取生效租户会在目标租户中签出归属其他用户 id 的可信凭证（可信设备 Cookie 名不分租户，
        // 在该租户下不会被命中），而界面显示已设为可信设备
        long tenantId = SecurityUtils.homeTenantId();
        String reported = request.getHeader(deviceProperties.getDeviceFingerprintHeader());
        String ip = IpUtils.clientIp(request);
        String fingerprint = DeviceService.deriveFingerprint(reported, request.getHeader("User-Agent"), ip);
        DeviceEntity device = deviceService.findByFingerprint(tenantId, fingerprint);
        if (device == null) {
            // 传原始上报值而非已派生的指纹：observe 内部会再派生一次，而 deriveFingerprint 不幂等，
            // 传派生值会登记出第二台设备，凭证中的指纹与库中记录不一致，isValid 恒校验失败
            device = deviceService.observe(tenantId, userId, reported, request.getHeader("User-Agent"), ip, null)
                    .getDevice();
        }
        int trustDays = days == null || days <= 0 ? deviceProperties.getDefaultTrustDays() : days;
        deviceService.trust(tenantId, userId, device.getId(), trustDays);
        String token = trustedDeviceService.issue(tenantId, userId, device.getId(), fingerprint, trustDays);
        trustedDeviceService.writeCookies(response, token, Duration.ofDays(trustDays), fingerprint);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("deviceId", device.getId());
        result.put("fingerprint", fingerprint);
        result.put("trustDays", trustDays);
        result.put("trustedUntil", device.getTrustedUntil());
        return R.ok(result);
    }

    @Operation(summary = "清除当前设备的可信凭证")
    @DeleteMapping("/trust-current")
    public R<Void> untrustCurrent(HttpServletRequest request, HttpServletResponse response) {
        Long userId = SecurityUtils.currentUserId();
        if (userId == null) {
            throw new BizException(ErrorCode.UNAUTHENTICATED);
        }
        trustedDeviceService.clearCookies(response);
        /*
         * 仅清除 Cookie 不足：豁免判定同时依据 nxi_device.trusted 与该加密凭证，而登录收尾会为
         * 库中仍受信任的设备续签凭证。只清 Cookie 时，用户执行清除可信凭证后下一次登录
         * 补一次 MFA 即重新获得凭证，而界面已提示清除完成。指纹口径与 trustCurrent 一致，
         * 且仅取消本人的设备。
         */
        long tenantId = SecurityUtils.homeTenantId();
        String reported = request.getHeader(deviceProperties.getDeviceFingerprintHeader());
        String ip = IpUtils.clientIp(request);
        String fingerprint = DeviceService.deriveFingerprint(reported, request.getHeader("User-Agent"), ip);
        DeviceEntity device = deviceService.findByFingerprint(tenantId, fingerprint);
        if (device != null && userId.equals(device.getUserId())) {
            deviceService.untrust(tenantId, device.getId());
        }
        return R.ok();
    }

    @Operation(summary = "设备详情")
    @GetMapping("/{id}")
    public R<DeviceEntity> detail(@PathVariable Long id) {
        return R.ok(requireSelfOrAdminDevice(id));
    }

    @Operation(summary = "标记设备为可信")
    @PostMapping("/{id}/trust")
    public R<DeviceEntity> trust(@PathVariable Long id, @RequestParam(required = false) Integer days) {
        DeviceEntity existing = requireSelfOrAdminDevice(id);
        return R.ok(deviceService.trust(existing.getTenantId(), existing.getUserId(), id, days));
    }

    @Operation(summary = "取消设备可信标记")
    @DeleteMapping("/{id}/trust")
    public R<Void> untrust(@PathVariable Long id) {
        DeviceEntity existing = requireSelfOrAdminDevice(id);
        deviceService.untrust(existing.getTenantId(), id);
        return R.ok();
    }

    @Operation(summary = "拉黑设备")
    @PostMapping("/{id}/block")
    public R<Void> block(@PathVariable Long id) {
        requireAdmin();
        long tenantId = SecurityUtils.currentTenantId();
        requireDevice(tenantId, id);
        deviceService.setBlocked(tenantId, id, true);
        return R.ok();
    }

    @Operation(summary = "解除设备拉黑")
    @DeleteMapping("/{id}/block")
    public R<Void> unblock(@PathVariable Long id) {
        requireAdmin();
        long tenantId = SecurityUtils.currentTenantId();
        requireDevice(tenantId, id);
        deviceService.setBlocked(tenantId, id, false);
        return R.ok();
    }

    @Operation(summary = "更新设备合规状态")
    @PutMapping("/{id}/compliance")
    public R<DeviceEntity> compliance(@PathVariable Long id, @RequestBody ComplianceRequest body) {
        requireAdmin();
        long tenantId = SecurityUtils.currentTenantId();
        requireDevice(tenantId, id);
        ComplianceRequest safe = body == null ? new ComplianceRequest() : body;
        return R.ok(deviceService.updateCompliance(tenantId, id, safe.getStatus(), safe.getDetail()));
    }

    private DeviceEntity requireDevice(long tenantId, Long id) {
        DeviceEntity entity = deviceService.findById(tenantId, id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "设备不存在");
        }
        return entity;
    }

    /**
     * 行内操作按 id 查找设备，同时接受生效租户与归属租户。
     *
     * <p><b>不能只认其中一个。</b>同一组端点在两个页面被调用：个人中心的我的设备列表按
     * 归属租户取（{@code /devices/mine} 使用 {@link SecurityUtils#homeTenantId()}），安全中心的
     * 设备管理列表按生效租户取（{@code /devices} 分页使用 {@link SecurityUtils#currentTenantId()}）。
     * 平台管理员切换租户期间两者不同，只认其中一个会使一侧表现为列表可见但操作返回设备不存在。</p>
     *
     * <p><b>先按生效租户、再按归属租户，而非去掉租户过滤查询后再校验。</b>后者会使跨租户的设备
     * id 从 404 变为 403，向调用方泄露该 id 在其他租户中存在。设备 id 是主键、
     * 全局唯一，两次查询不可能同时命中，不存在结果歧义。</p>
     */
    private DeviceEntity requireSelfOrAdminDevice(Long id) {
        long effective = SecurityUtils.currentTenantId();
        DeviceEntity entity = deviceService.findById(effective, id);
        long home = SecurityUtils.homeTenantId();
        if (entity == null && home != effective) {
            entity = deviceService.findById(home, id);
        }
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "设备不存在");
        }
        requireSelfOrAdmin(entity);
        return entity;
    }

    private void requireSelfOrAdmin(DeviceEntity entity) {
        SecurityUtils.requireSameTenant(entity.getTenantId());
        if (SecurityUtils.isTenantAdmin()) {
            return;
        }
        Long userId = SecurityUtils.currentUserId();
        if (userId == null || !userId.equals(entity.getUserId())) {
            throw new BizException(ErrorCode.FORBIDDEN, "无权操作该设备");
        }
    }

    private void requireAdmin() {
        if (!SecurityUtils.isTenantAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "需要租户管理员权限");
        }
    }
}
