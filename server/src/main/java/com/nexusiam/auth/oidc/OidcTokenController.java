package com.nexusiam.auth.oidc;

import com.nexusiam.auth.oidc.dto.OidcTokenQuery;
import com.nexusiam.auth.oidc.vo.OidcAuthorizedAppVO;
import com.nexusiam.auth.oidc.vo.OidcTokenRecordVO;
import com.nexusiam.auth.oidc.vo.OidcTokenRevealVO;
import com.nexusiam.auth.oidc.vo.OidcTokenStatsVO;
import com.nexusiam.auth.oidc.vo.OidcTokenTraceVO;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * OIDC 令牌授权记录与管控。
 *
 * <p>鉴权全部由 {@code ApiAccessRules} 集中处理（本项目没有任何 {@code @PreAuthorize}）：
 * {@code module("/api/v1/oidc-tokens", "oidc-token")} 让 GET/POST/DELETE 分别落到
 * {@code oidc-token:read/write/delete}，四个处置端点另有显式的 {@code require(..., "oidc-token:revoke")}，
 * 明文回显单列一个 {@code require(..., "oidc-token:reveal")}。
 * {@code /mine} 两条是自助端点，按 {@code any(...)} 登记，<b>由服务层强制「只能操作自己」</b>——
 * 用户 id 一律取自安全上下文，绝不取自请求体。</p>
 *
 * <p><b>明文回显为什么不复用 {@code read}</b>：拿到一个仍然有效的 Bearer 令牌就等于可以冒充该用户
 * 访问任意下游应用。挂在 {@code read} 上的话，审计员（全局只读）也会一并获得这个能力，
 * 而「只读」正是审计员这个角色存在的理由。因此它是一个独立权限点，
 * 默认只有安全管理员与平台管理员持有（见 {@code BuiltInCatalog.PREFIX_EXEMPT_CODES}）。</p>
 *
 * <p><b>「按令牌定位」用 POST 而不是 GET</b>：令牌值放在查询串里会进 Nginx 与容器的访问日志，
 * 那等于把一个仍然有效的 Bearer 令牌写进了日志文件。放在请求体里不会。</p>
 */
@Tag(name = "OIDC 令牌治理", description = "令牌授权记录、全链路追踪与吊销")
@RestController
@RequestMapping("/api/v1/oidc-tokens")
@RequiredArgsConstructor
public class OidcTokenController {

    private final OidcTokenGovernanceService governanceService;

    @Operation(summary = "令牌授权台账分页")
    @GetMapping
    public R<PageResult<OidcTokenRecordVO>> page(OidcTokenQuery query) {
        return R.ok(governanceService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "我授权过的应用（自助）")
    @GetMapping("/mine")
    public R<List<OidcAuthorizedAppVO>> mine() {
        // 自助读的是「我这个人授过哪些应用」，租户取自己的：跟随切换会在目标租户里
        // 用不属于该租户的用户 id 查询恒为空，呈现为「从未授权过任何应用」
        return R.ok(governanceService.myAuthorizedApps(SecurityUtils.homeTenantId(),
                SecurityUtils.currentUserId()));
    }

    @Operation(summary = "按令牌值定位记录")
    @PostMapping("/locate")
    public R<OidcTokenRecordVO> locate(@RequestBody LocateRequest request) {
        // 令牌值绝不进日志、绝不回显：服务层进来就地哈希，返回值里只有指纹。
        // 查不到时 data 为 null，前端如实显示「没有匹配的令牌记录」——
        // 编一条空记录出来会让管理员以为「这个令牌没有问题」。
        return R.ok(governanceService.locate(SecurityUtils.currentTenantId(),
                request == null ? null : request.getToken()));
    }

    @Operation(summary = "概览统计")
    @GetMapping("/stats")
    public R<OidcTokenStatsVO> stats(@RequestParam(required = false) LocalDateTime from,
                                     @RequestParam(required = false) LocalDateTime to) {
        return R.ok(governanceService.stats(SecurityUtils.currentTenantId(), from, to));
    }

    @Operation(summary = "筛选词表")
    @GetMapping("/filters")
    public R<Map<String, Object>> filters() {
        // 与 AuditController 同一个做法：取值清单由后端一处收口，前端不硬编码兜底
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("statuses", OidcTokenStatus.ALL);
        body.put("phases", OidcTokenPhases.ALL);
        body.put("failurePhases", OidcTokenPhases.FAILURES);
        body.put("revokeSources", OidcRevokeSource.ALL);
        body.put("enforcingRevokeSources", OidcRevokeSource.ENFORCING);
        return R.ok(body);
    }

    @Operation(summary = "授权详情与全链路")
    @GetMapping("/{id}")
    public R<OidcTokenTraceVO> detail(@PathVariable Long id) {
        return R.ok(governanceService.detail(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "吊销一条授权下的全部令牌")
    @PostMapping("/{id}/revoke")
    public R<OidcTokenGovernanceService.RevokeResult> revoke(@PathVariable Long id,
                                                             @RequestBody RevokeRequest request) {
        return R.ok(governanceService.revoke(SecurityUtils.currentTenantId(), id,
                request == null ? null : request.getReason(), SecurityUtils.currentUsername()));
    }

    @Operation(summary = "按需回显令牌明文（理由必填，全程审计）")
    @PostMapping("/{id}/reveal")
    public R<OidcTokenRevealVO> reveal(@PathVariable Long id, @RequestBody RevealRequest request) {
        // 用 POST 而不是 GET：必填的理由属于请求体，不该出现在查询串里；
        // 而且它与 revoke / withdraw-consent 同类——是一次要被审计的处置动作，不是一次读取，
        // 用 POST 才能让它在访问日志与 ApiAccessRules 里都表现为动作。
        // 返回值只在这一个响应里存在：不落库、不进缓存、不写日志、不进审计明细。
        return R.ok(governanceService.reveal(SecurityUtils.currentTenantId(), id,
                request == null ? null : request.getReason(), SecurityUtils.currentUsername()));
    }

    @Operation(summary = "撤回授权同意并吊销该应用下的活令牌")
    @PostMapping("/{id}/withdraw-consent")
    public R<OidcTokenGovernanceService.RevokeResult> withdrawConsent(@PathVariable Long id) {
        return R.ok(governanceService.withdrawConsent(SecurityUtils.currentTenantId(), id,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "按用户批量吊销")
    @PostMapping("/revoke-by-user")
    public R<OidcTokenGovernanceService.RevokeResult> revokeByUser(@RequestBody BulkRevokeRequest request) {
        return R.ok(governanceService.revokeByUser(SecurityUtils.currentTenantId(),
                request == null ? null : request.getUserId(),
                request == null ? null : request.getReason(), SecurityUtils.currentUsername()));
    }

    @Operation(summary = "按应用批量吊销")
    @PostMapping("/revoke-by-app")
    public R<OidcTokenGovernanceService.RevokeResult> revokeByApp(@RequestBody BulkRevokeRequest request) {
        return R.ok(governanceService.revokeByApp(SecurityUtils.currentTenantId(),
                request == null ? null : request.getAppId(),
                request == null ? null : request.getReason(), SecurityUtils.currentUsername()));
    }

    @Operation(summary = "撤回我对某个应用的授权（自助）")
    @PostMapping("/mine/{appId}/withdraw")
    public R<OidcTokenGovernanceService.RevokeResult> withdrawMine(@PathVariable Long appId) {
        // 用户 id 只从安全上下文取：请求体里带 userId 就等于允许替别人撤回授权。
        // 租户同样只能取主体自己的：用生效租户会去「目标租户 + 本人 id」这个不存在的组合上
        // 找一个不存在的授权，接口回一个「已撤回」的成功，而真正的那份授权还在
        return R.ok(governanceService.withdrawMyConsent(SecurityUtils.homeTenantId(),
                SecurityUtils.currentUserId(), appId));
    }

    @Data
    public static class LocateRequest {
        /** 要定位的令牌原值。只在服务端存在一瞬间，就地哈希后丢弃。 */
        private String token;
    }

    @Data
    public static class RevokeRequest {
        /** 必填。会写进台账与审计明细，是事后追责的唯一线索。 */
        private String reason;
    }

    @Data
    public static class RevealRequest {
        /**
         * 必填。回显令牌明文是全平台唯一向外输出有效凭据的操作，
         * 这个理由是事后追责的唯一线索，因此与吊销一样不允许留空。
         */
        private String reason;
    }

    @Data
    public static class BulkRevokeRequest {
        private Long userId;
        private Long appId;
        /** 必填，理由同 {@link RevokeRequest}。 */
        private String reason;
    }
}
