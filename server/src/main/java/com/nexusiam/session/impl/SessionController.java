package com.nexusiam.session.impl;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.session.impl.entity.SessionEntity;
import com.nexusiam.session.spi.SessionPort;
import com.nexusiam.session.spi.SessionPort.SessionInfo;
import com.nexusiam.session.spi.SessionPort.SessionListFilter;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 会话管理接口。管理侧列表需要租户管理员，普通用户只能操作自己的会话。
 */
@Tag(name = "会话管理", description = "在线会话查询、强制下线、单点登出与并发策略")
@RestController
@RequestMapping("/api/v1/sessions")
@RequiredArgsConstructor
public class SessionController {

    private final SessionService sessionService;
    private final SessionPolicyService sessionPolicyService;
    private final SingleLogoutService singleLogoutService;

    @Data
    public static class RevokeRequest {
        /**
         * 下线原因，取值见 {@link SessionPort#REASONS}（完整闭集，共 11 个）。
         * 留空按 {@code ADMIN} 处理；词表外的值被明确拒绝，不做静默改写。
         */
        private String reason;
        /** 是否同时向已登录应用发起单点登出 */
        private boolean singleLogout;
    }

    @Operation(summary = "会话分页列表（管理侧）")
    @GetMapping
    public R<PageResult<SessionEntity>> list(PageQuery query,
                                             @RequestParam(required = false) Long userId,
                                             @RequestParam(required = false) String principalType,
                                             @RequestParam(required = false) String status,
                                             @RequestParam(required = false) String ip,
                                             @RequestParam(required = false) String riskLevel,
                                             @RequestParam(required = false, defaultValue = "false") boolean onlyActive) {
        long tenantId = SecurityUtils.currentTenantId();
        boolean admin = SecurityUtils.isTenantAdmin();
        Long effectiveUserId = admin ? userId : SecurityUtils.currentUserId();
        if (!admin && userId != null && !userId.equals(effectiveUserId)) {
            throw new BizException(ErrorCode.FORBIDDEN, "无权查看其他用户的会话");
        }
        SessionListFilter filter = SessionListFilter.builder()
                .userId(effectiveUserId)
                .principalType(principalType)
                .status(status)
                .ip(ip)
                .riskLevel(riskLevel)
                .onlyActive(onlyActive)
                .pageNum(query.getPageNum())
                .pageSize(query.getPageSize())
                .build();
        return R.ok(sessionService.page(tenantId, filter));
    }

    @Operation(summary = "在线统计")
    @GetMapping("/online-stats")
    public R<Map<String, Object>> onlineStats(@RequestParam(required = false) Long tenantId) {
        long tenant = resolveTenant(tenantId);
        return R.ok(sessionService.onlineStats(tenant));
    }

    @Operation(summary = "我的会话列表与概览")
    @GetMapping("/mine")
    public R<Map<String, Object>> mine() {
        // 「我的」会话归属主体自身：若随切换租户变化，平台管理员在目标租户下将得到空列表
        long tenantId = SecurityUtils.homeTenantId();
        Long userId = SecurityUtils.currentUserId();
        if (userId == null) {
            throw new BizException(ErrorCode.UNAUTHENTICATED);
        }
        return R.ok(sessionService.mySessionSummary(tenantId, userId));
    }

    @Operation(summary = "终止我自己的某个会话")
    @DeleteMapping("/mine/{id}")
    public R<Void> revokeMine(@PathVariable String id) {
        SessionEntity entity = sessionService.findEntity(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "会话不存在或已失效");
        }
        SecurityUtils.requireSameTenant(entity.getTenantId());
        Long userId = SecurityUtils.currentUserId();
        if (userId == null || !userId.equals(entity.getUserId())) {
            throw new BizException(ErrorCode.FORBIDDEN, "只能终止自己的会话");
        }
        sessionService.revoke(id, SessionEntity.REASON_USER);
        return R.ok();
    }

    @Operation(summary = "会话详情")
    @GetMapping("/{id}")
    public R<SessionInfo> detail(@PathVariable String id) {
        SessionEntity entity = sessionService.findEntity(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "会话不存在或已失效");
        }
        SecurityUtils.requireSameTenant(entity.getTenantId());
        if (!SecurityUtils.isTenantAdmin() && !java.util.Objects.equals(entity.getUserId(), SecurityUtils.currentUserId())) {
            throw new BizException(ErrorCode.FORBIDDEN, "无权查看该会话");
        }
        return R.ok(sessionService.toInfo(entity));
    }

    @Operation(summary = "管理员强制下线")
    @DeleteMapping("/{id}")
    public R<Map<String, Object>> revoke(@PathVariable String id,
                                         @RequestBody(required = false) RevokeRequest request) {
        requireAdmin();
        SessionEntity entity = sessionService.findEntity(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "会话不存在或已失效");
        }
        SecurityUtils.requireSameTenant(entity.getTenantId());
        RevokeRequest body = request == null ? new RevokeRequest() : request;
        // 必须在此处收敛进词表：仅做 trim 与大写化时，SessionService 会把词表外的值
        // 静默回落成 USER，而下面 result.put("reason", reason) 将管理员填写的原文回显进响应体，
        // 导致响应值与落库值不一致。
        String reason = requireKnownReason(body.getReason(), SessionEntity.REASON_ADMIN);
        int notified = 0;
        if (body.isSingleLogout()) {
            notified = sessionService.singleLogout(id, SessionEntity.REASON_SLO);
        } else {
            sessionService.revoke(id, reason);
        }
        /**
         * 强制下线属于处置动作，仅终止会话不构成完整处置：应用侧持有的 refresh token 仍可无限续期，
         * 失陷账号的访问未被切断，而管理员看到的状态是「已强制下线」。
         *
         * 联动放在这一层而不是 SessionService#revoke：后者同时服务用户自助登出，
         * 而控制台自身是一个 OIDC 客户端，自助登出联动会吊销其全部应用的令牌，超出必要范围。
         * 管理端处置必须覆盖全部访问凭据，因此这条路径显式执行令牌联动。
         */
        int revokedTokens = sessionService.revokeTokensOfUser(entity.getTenantId(), entity.getUserId(), reason);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("sessionId", id);
        result.put("reason", reason);
        result.put("notifiedApps", notified);
        result.put("revokedTokens", revokedTokens);
        return R.ok(result);
    }

    @Operation(summary = "管理员终止某用户的全部会话")
    @DeleteMapping("/user/{userId}")
    public R<Void> revokeAll(@PathVariable Long userId,
                             @RequestParam(required = false, defaultValue = "ADMIN") String reason) {
        requireAdmin();
        // defaultValue 只保证参数缺省时合法；?reason=ANYTHING 会原样传入，
        // 被 SessionService 静默回落成 USER，与管理员指定的原因不一致
        sessionService.revokeAllOfUser(SecurityUtils.currentTenantId(), userId,
                requireKnownReason(reason, SessionEntity.REASON_ADMIN), null);
        return R.ok();
    }

    @Operation(summary = "对指定会话发起单点登出，返回已通知的应用数")
    @PostMapping("/{id}/slo")
    public R<SingleLogoutService.SloResult> slo(@PathVariable String id,
                                                @RequestParam(required = false, defaultValue = "SLO") String reason) {
        SessionEntity entity = sessionService.findEntity(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "会话不存在或已失效");
        }
        SecurityUtils.requireSameTenant(entity.getTenantId());
        if (!SecurityUtils.isTenantAdmin() && !java.util.Objects.equals(entity.getUserId(), SecurityUtils.currentUserId())) {
            throw new BizException(ErrorCode.FORBIDDEN, "无权操作该会话");
        }
        return R.ok(sessionService.singleLogoutDetail(id, requireKnownReason(reason, SessionEntity.REASON_SLO)));
    }

    @Operation(summary = "会话心跳续期（同时触发空闲超时与劫持检测）")
    @PostMapping("/{id}/touch")
    public R<SessionInfo> touch(@PathVariable String id, HttpServletRequest request) {
        SessionEntity entity = sessionService.findEntity(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "会话不存在或已失效");
        }
        SecurityUtils.requireSameTenant(entity.getTenantId());
        if (!SecurityUtils.isTenantAdmin() && !java.util.Objects.equals(entity.getUserId(), SecurityUtils.currentUserId())) {
            throw new BizException(ErrorCode.FORBIDDEN, "无权操作该会话");
        }
        String fingerprint = request.getHeader("X-Device-Fingerprint");
        return R.ok(sessionService.touch(id, IpUtils.clientIp(request), fingerprint));
    }

    @Operation(summary = "当前生效的会话策略")
    @GetMapping("/effective-policy")
    public R<SessionPolicyService.EffectivePolicy> effectivePolicy(@RequestParam(required = false) Long appId,
                                                                  @RequestParam(required = false) Long userId) {
        long tenantId = SecurityUtils.currentTenantId();
        Long targetUser = SecurityUtils.isTenantAdmin() ? userId : SecurityUtils.currentUserId();
        return R.ok(sessionPolicyService.resolveEffective(tenantId, appId, targetUser));
    }

    @Operation(summary = "校验 Back-Channel 登出令牌（应用侧回调使用）")
    @PostMapping("/logout-token/verify")
    public R<Map<String, Object>> verifyLogoutToken(@RequestParam String logoutToken) {
        Map<String, Object> payload = singleLogoutService.verifyLogoutToken(logoutToken);
        if (payload.isEmpty()) {
            throw new BizException(ErrorCode.TOKEN_INVALID, "登出令牌无效或已过期");
        }
        return R.ok(payload);
    }

    private long resolveTenant(Long tenantId) {
        if (tenantId != null && SecurityUtils.isPlatformAdmin()) {
            return tenantId;
        }
        return SecurityUtils.currentTenantId();
    }

    private void requireAdmin() {
        if (!SecurityUtils.isTenantAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "需要租户管理员权限");
        }
    }

    /**
     * 端点传入的下线原因必须落在 {@link SessionPort#REASONS} 内，否则明确拒绝。
     *
     * <p>拒绝而非代为回落：{@code SessionService.normalizeReason} 会执行回落，
     * 结果是响应返回管理员填写的原因、落库值为 USER，两者不一致且无日志记录。
     * 管理员显式指定原因即表明该终止原因具有审计意义，静默改写为 USER 会丢失该信息。</p>
     *
     * <p>报错文案包含完整词表，与 {@code OidcClientRegistrar.resolveGrantTypes} 一致，
     * 使调用方一次获得全部合法取值。</p>
     *
     * <p>包可见而非 private，与 {@code SessionService.normalizeReason} 一致：
     * 本方法是管理端点对词表外原因的唯一裁决点，必须可由同包测试穷举覆盖。</p>
     */
    static String requireKnownReason(String raw, String fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        String value = SessionPort.canonicalReason(raw);
        if (value == null) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "不支持的下线原因: " + raw.trim() + "，可选 " + SessionPort.REASONS);
        }
        return value;
    }
}
