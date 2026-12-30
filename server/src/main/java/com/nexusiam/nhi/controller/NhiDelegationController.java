package com.nexusiam.nhi.controller;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.nhi.dto.DelegationGrantRequest;
import com.nexusiam.nhi.dto.DelegationQuery;
import com.nexusiam.nhi.dto.DelegationRevokeRequest;
import com.nexusiam.nhi.service.NhiDelegationService;
import com.nexusiam.nhi.vo.DelegationVO;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 权限委派（{@code nxi_delegation}）接口。
 *
 * <p>鉴权分两层，两层缺一不可：</p>
 * <ol>
 *   <li>URL 层（{@code ApiAccessRules}）：{@code /mine} 与授予 / 撤销自己的委派只要求已登录，
 *       管理视角的检索要求 {@code delegation:read}；</li>
 *   <li>服务层：请求涉及的授权方不是当前登录主体时，升级为
 *       {@code delegation:grant} / {@code delegation:revoke}。
 *       自助只适用于本人，代他人授权始终是管理动作。</li>
 * </ol>
 *
 * <p>委派记录里没有任何机密（既无密钥也无令牌），因此列表与详情可返回完整范围信息；
 * 需要防泄露的是「谁把什么权限借给了谁」本身，由上面的鉴权分层约束。</p>
 */
@Tag(name = "权限委派", description = "人或上游 Agent 把自身权限的一个子集，在限定时间与次数内委派给 Agent 行使")
@RestController
@RequestMapping("/api/v1/delegations")
@RequiredArgsConstructor
public class NhiDelegationController {

    private static final String PERM_READ = "delegation:read";
    private static final String PERM_REVOKE = "delegation:revoke";

    private final NhiDelegationService delegationService;

    @Operation(summary = "分页查询委派，支持按授权方/受托方/范围类型/状态/父委派/临期过滤",
            description = "管理视角。默认只返回生效中的委派，传 includeExpired=true 可一并看到已过期与已撤销的记录。")
    @GetMapping
    public R<PageResult<DelegationVO>> page(DelegationQuery query) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(delegationService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "我发出的委派（自助）",
            description = "只需登录：授权方由服务端强制固定为当前用户，请求里的 delegatorId 不生效，"
                    + "因此本接口永远不会泄露他人的委派。数据按归属租户取，不随平台管理员的租户切换而变。")
    @GetMapping("/mine")
    public R<PageResult<DelegationVO>> mine(DelegationQuery query) {
        UserPrincipal current = SecurityUtils.requirePrincipal();
        return R.ok(delegationService.mine(SecurityUtils.homeTenantId(), current.getId(), query));
    }

    @Operation(summary = "某个 Agent 当前生效的委派",
            description = "Agent 用自己的凭证查询时视为自助；人类调用者需要 delegation:read。")
    @GetMapping("/agent/{agentId}")
    public R<List<DelegationVO>> activeForAgent(@PathVariable Long agentId) {
        Long tenantId = SecurityUtils.currentTenantId();
        if (!isSelfAgent(agentId)) {
            SecurityUtils.requirePermission(PERM_READ);
        }
        return R.ok(delegationService.activeForAgent(tenantId, agentId));
    }

    @Operation(summary = "委派详情（按主键）")
    @GetMapping("/{id}")
    public R<DelegationVO> get(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(delegationService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "委派详情（按对外委派标识 delegation_id）",
            description = "标识全局唯一，调用方（通常为 Agent 运行时）仅持有该字符串而无主键。")
    @GetMapping("/ref/{delegationId}")
    public R<DelegationVO> getByRef(@PathVariable String delegationId) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(delegationService.getByDelegationId(SecurityUtils.currentTenantId(), delegationId));
    }

    @Operation(summary = "授予委派",
            description = "申请的每一项范围都必须被授权方自身范围覆盖，差一项整条请求被拒（不会静默裁掉超出部分）；"
                    + "受托 Agent 必须同租户、账号启用、生命周期 ACTIVE 且已开启 delegation_enabled；"
                    + "范围还必须落在受托 Agent 自身的工具白名单 / RBAC 授权 / 数据范围之内。"
                    + "为他人授权需要 delegation:grant，授权给自己只需登录。")
    @PostMapping
    public R<DelegationVO> grant(@Valid @RequestBody DelegationGrantRequest request) {
        return R.ok(delegationService.grant(request, SecurityUtils.currentUsername()));
    }

    @Operation(summary = "撤销 / 暂停 / 恢复委派",
            description = "撤销立即生效且不可逆，并级联撤销由它派生的全部再委派（否则撤销只砍断了链子的上半截）。"
                    + "暂停可恢复；已过期的委派不能恢复，必须重新授予。"
                    + "处置自己的委派只需登录，处置他人的需要 delegation:revoke。")
    @PostMapping("/{id}/revoke")
    public R<DelegationVO> revoke(@PathVariable Long id, @Valid @RequestBody DelegationRevokeRequest request) {
        return R.ok(delegationService.changeStatusBySubject(id, request, SecurityUtils.currentUsername()));
    }

    @Operation(summary = "批量撤销某授权方名下全部在途委派",
            description = "离职、账号停用、Agent 退役等场景一次收敛，避免逐条点撤销时漏掉在途授权。")
    @PostMapping("/revoke-all")
    public R<Integer> revokeAll(@RequestParam String delegatorType,
                                @RequestParam Long delegatorId,
                                @RequestParam(required = false) String reason) {
        SecurityUtils.requirePermission(PERM_REVOKE);
        return R.ok(delegationService.revokeAllOfDelegator(SecurityUtils.currentTenantId(), delegatorType,
                delegatorId, reason == null || reason.isBlank() ? "管理端批量撤销" : reason.trim(),
                SecurityUtils.currentUsername()));
    }

    /** Agent 用自己的机器凭证访问时，查自己名下的委派属于自助，不该要求人类的 delegation:read。 */
    private static boolean isSelfAgent(Long agentId) {
        UserPrincipal current = SecurityUtils.currentPrincipal().orElse(null);
        return current != null
                && UserPrincipal.TYPE_AGENT.equals(current.getPrincipalType())
                && agentId != null
                && agentId.equals(current.getId());
    }
}
