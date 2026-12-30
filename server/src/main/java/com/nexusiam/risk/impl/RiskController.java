package com.nexusiam.risk.impl;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.risk.impl.entity.IpReputationEntity;
import com.nexusiam.risk.impl.entity.RiskScoreEntity;
import com.nexusiam.risk.spi.RiskEnginePort.RiskAssessment;
import com.nexusiam.risk.spi.RiskEnginePort.RiskContext;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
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

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 风险引擎与 IP 信誉库接口。
 */
@Tag(name = "风险引擎", description = "风险评分解释、评分快照与 IP 信誉名单")
@RestController
@RequestMapping("/api/v1/risk")
@RequiredArgsConstructor
public class RiskController {

    /** 与过滤器链 module("/api/v1/risk", "risk") 的 POST/PUT/PATCH→risk:write 映射同口径 */
    private static final String PERM_WRITE = "risk:write";

    private final RiskEngineImpl riskEngine;
    private final RiskSettingsResolver settingsResolver;
    private final IpReputationService ipReputationService;
    private final GeoLocationService geoLocationService;

    @Data
    public static class AssessRequest {
        private Long userId;
        private String username;
        private String ip;
        private String userAgent;
        private String deviceFingerprint;
        private Long appId;
        private String authType;
        private boolean trustedDeviceCookiePresent;
    }

    @Operation(summary = "风险评分解释（不写快照）")
    @GetMapping("/explain")
    public R<RiskEngineImpl.ExplainResult> explain(@RequestParam(required = false) Long userId,
                                                   @RequestParam(required = false) String ip,
                                                   @RequestParam(required = false) String deviceFp,
                                                   @RequestParam(required = false) Long appId,
                                                   @RequestParam(required = false) Integer mfaThreshold,
                                                   HttpServletRequest request) {
        long tenantId = SecurityUtils.currentTenantId();
        if (userId != null && !userId.equals(SecurityUtils.currentUserId()) && !SecurityUtils.isTenantAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "无权查看其他用户的风险评分");
        }
        String targetIp = ip == null || ip.isBlank() ? IpUtils.clientIp(request) : ip.trim();
        RiskContext context = RiskContext.builder()
                .tenantId(tenantId)
                .userId(userId)
                .username(SecurityUtils.currentUsername())
                .ip(targetIp)
                .userAgent(request.getHeader("User-Agent"))
                .deviceFingerprint(deviceFp)
                .appId(appId)
                .authType("EXPLAIN")
                .build();
        return R.ok(riskEngine.explain(context, mfaThreshold));
    }

    @Operation(summary = "执行一次风险评估（写入评分快照）")
    @PostMapping("/assess")
    public R<RiskAssessment> assess(@RequestBody AssessRequest body) {
        long tenantId = SecurityUtils.currentTenantId();
        AssessRequest safe = body == null ? new AssessRequest() : body;
        if (safe.getUserId() != null && !safe.getUserId().equals(SecurityUtils.currentUserId())
                && !SecurityUtils.isTenantAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "无权评估其他用户的风险");
        }
        return R.ok(riskEngine.assess(RiskContext.builder()
                .tenantId(tenantId)
                .userId(safe.getUserId())
                .username(safe.getUsername())
                .ip(safe.getIp())
                .userAgent(safe.getUserAgent())
                .deviceFingerprint(safe.getDeviceFingerprint())
                .appId(safe.getAppId())
                .authType(safe.getAuthType())
                .trustedDeviceCookiePresent(safe.isTrustedDeviceCookiePresent())
                .build()));
    }

    @Operation(summary = "风险因子权重与阈值（当前租户生效值）",
            description = "返回引擎实际使用的生效值：租户级覆盖优先，未覆盖的键沿用部署默认 nexusiam.risk.*。"
                    + "附加键 defaults 为部署默认、overrides 为已被显式覆盖的键，形状与主体一致。")
    @GetMapping("/weights")
    public R<Map<String, Object>> weights() {
        RiskSettingsResolver.EffectiveSettings effective =
                settingsResolver.resolve(SecurityUtils.currentTenantId());
        return R.ok(modelResponse(effective));
    }

    @Operation(summary = "保存租户级风险评分模型覆盖（运行时生效，无需重新部署）",
            description = "请求体即完整覆盖集：出现的键生效，未出现的键恢复部署默认，{} 表示全部恢复默认。"
                    + "权重为 0-100 的整数；减分项 trustedDeviceCredit / allowListCredit 必须为 -100 到 0"
                    + "（负数=降低风险分）；denyListFloorScore 为 0-100 的保底分；"
                    + "阈值必须满足 medium < high < critical。校验不通过直接拒绝，保存立即生效并写审计。")
    @PutMapping("/weights")
    public R<Map<String, Object>> updateWeights(@RequestBody RiskSettingsResolver.WeightsUpdateRequest request) {
        // 双层校验：过滤器链已按模块映射 risk:write，此处再显式校验一次（与 NhiServiceAccountController 同口径）
        SecurityUtils.requirePermission(PERM_WRITE);
        if (request == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "请求体不能为空");
        }
        // 租户一律取自登录上下文，不接受请求参数，防止跨租户写入覆盖
        RiskSettingsResolver.EffectiveSettings effective =
                settingsResolver.update(SecurityUtils.currentTenantId(), request);
        return R.ok(modelResponse(effective));
    }

    /** GET/PUT /weights 的共用响应：既有键与顺序不变，defaults/overrides 为纯增量扩展。 */
    private Map<String, Object> modelResponse(RiskSettingsResolver.EffectiveSettings effective) {
        Map<String, Object> weights = settingsResolver.weightsMap(effective);
        weights.put("defaults", settingsResolver.defaultsMap());
        weights.put("overrides", settingsResolver.overridesMap(effective));
        return weights;
    }

    @Operation(summary = "评分快照历史")
    @GetMapping("/scores")
    public R<PageResult<RiskScoreEntity>> scores(PageQuery query,
                                                 @RequestParam(required = false) Long userId,
                                                 @RequestParam(required = false) String level,
                                                 @RequestParam(required = false) String ip) {
        requireAdmin();
        return R.ok(riskEngine.pageScores(SecurityUtils.currentTenantId(), userId, level, ip,
                query.getPageNum(), query.getPageSize()));
    }

    // ==================== IP 信誉 ====================

    @Operation(summary = "IP 信誉名单分页查询")
    @GetMapping("/ip-reputation")
    public R<PageResult<IpReputationEntity>> ipReputation(PageQuery query,
                                                          @RequestParam(required = false) String listType,
                                                          @RequestParam(required = false) String source) {
        requireAdmin();
        return R.ok(ipReputationService.page(SecurityUtils.currentTenantId(), query.getKeyword(),
                listType, source, query.getPageNum(), query.getPageSize()));
    }

    @Operation(summary = "查询某个 IP 的信誉命中情况")
    @GetMapping("/ip-reputation/check")
    public R<Map<String, Object>> checkIp(@RequestParam String ip) {
        requireAdmin();
        IpReputationEntity entry = ipReputationService.lookup(ip, SecurityUtils.currentTenantId());
        GeoLocationService.GeoInfo geo = geoLocationService.resolve(ip, SecurityUtils.currentTenantId());
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ip", ip);
        result.put("blocked", ipReputationService.isBlocked(ip, SecurityUtils.currentTenantId()));
        result.put("entry", entry);
        result.put("geo", geo);
        return R.ok(result);
    }

    @Operation(summary = "IP 信誉详情")
    @GetMapping("/ip-reputation/{id}")
    public R<IpReputationEntity> ipReputationDetail(@PathVariable Long id) {
        requireAdmin();
        return R.ok(ipReputationService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "新增 IP 信誉记录")
    @PostMapping("/ip-reputation")
    public R<IpReputationEntity> createIpReputation(@RequestBody IpReputationEntity form) {
        requireAdmin();
        return R.ok(ipReputationService.create(SecurityUtils.currentTenantId(), form,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "更新 IP 信誉记录")
    @PutMapping("/ip-reputation/{id}")
    public R<IpReputationEntity> updateIpReputation(@PathVariable Long id, @RequestBody IpReputationEntity form) {
        requireAdmin();
        return R.ok(ipReputationService.update(SecurityUtils.currentTenantId(), id, form));
    }

    @Operation(summary = "删除 IP 信誉记录")
    @DeleteMapping("/ip-reputation/{id}")
    public R<Void> deleteIpReputation(@PathVariable Long id) {
        requireAdmin();
        ipReputationService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }

    @Operation(summary = "刷新 IP 信誉本地缓存")
    @PostMapping("/ip-reputation/cache/refresh")
    public R<Void> refreshCache() {
        requireAdmin();
        ipReputationService.invalidateCache();
        return R.ok();
    }

    private void requireAdmin() {
        if (!SecurityUtils.isTenantAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "需要租户管理员权限");
        }
    }
}
