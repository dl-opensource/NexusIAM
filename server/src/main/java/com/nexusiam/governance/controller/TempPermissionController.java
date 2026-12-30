package com.nexusiam.governance.controller;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.governance.dto.ApprovalActionRequest;
import com.nexusiam.governance.dto.TempPermissionQuery;
import com.nexusiam.governance.dto.TempPermissionRenewRequest;
import com.nexusiam.governance.dto.TempPermissionRequest;
import com.nexusiam.governance.service.TempPermissionService;
import com.nexusiam.governance.vo.TempPermissionVO;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 临时权限（JIT 时限授权）工单对外接口。
 *
 * <p><b>两类端点的授权口径不同，与 {@code ApprovalTaskController} 保持一致。</b></p>
 *
 * <p>自助类（我的工单 / 申请 / 续期 / 撤回）<b>只要求登录</b>：JIT 的用途是让没有任何特权的
 * 普通员工自行申请时限权限，加上 {@code temp-perm:*} 会使申请人因不持有该权限点而无法申请。
 * 越权在服务层拦截：申请人与被授权主体一律取自登录态，请求体不接受 {@code applicantId}，
 * 「我的工单」强制以当前用户为申请人过滤。</p>
 *
 * <p>管理类（全租户分页 / 他人工单详情 / 撤销）服务层只按租户收口、不校验调用者与单据的关系，
 * 因此必须由权限点控制，否则同租户任意登录用户都能读到他人申请里的资源标识与事由。</p>
 *
 * <p><b>另有一道 URL 级闸门。</b>{@code SecurityConfig} 把 {@code /api/v1/**} 全量交给
 * {@code ApiAccessRules} 判定，未登记的路径直接拒绝；{@code /api/v1/temp-permissions} 的模块前缀
 * 会按 HTTP 方法映射成 {@code temp-perm:read|write}，因此自助端点必须在 {@code ApiAccessRules}
 * 的自助段显式登记为 {@code any(...)}（与 {@code /api/v1/approval-tasks/**} 同一处理方式），
 * 否则会在控制器放行之前被 403 拒绝。撤销回收的是一份在用授权，属处置动作而非删除记录，
 * 登记为 {@code require(POST, ".../cancel", "temp-perm:delete")}。</p>
 */
@Tag(name = "临时权限（JIT）", description = "时限授权的申请/续期/撤回、我的工单，以及管理侧的全租户查询与撤销")
@RestController
@RequestMapping("/api/v1/temp-permissions")
@RequiredArgsConstructor
public class TempPermissionController {

    private final TempPermissionService tempPermissionService;

    // ============================== 自助（仅需登录） ==============================

    @Operation(summary = "我的临时权限工单，申请人恒为当前登录人",
            description = "applicantId 不接受外部指定：否则改一个参数就能翻到别人申请里的资源标识与事由。"
                    + "按归属租户取，不随平台管理员的租户切换而变（工单的键是「租户 + 申请人」）。"
                    + "status=PENDING 为在途审批，ACTIVE 为已生效（remainingMinutes 给出剩余时长，"
                    + "前端据此决定是否展示续期按钮）。")
    @GetMapping("/my")
    public R<PageResult<TempPermissionVO>> myPage(TempPermissionQuery query) {
        return R.ok(tempPermissionService.myPage(SecurityUtils.homeTenantId(), requireCurrentUserId(), query));
    }

    @Operation(summary = "我的工单详情",
            description = "只有申请人本人、被授权主体本人或租户管理员可以查看；他人工单请走管理侧详情接口。")
    @GetMapping("/my/{id}")
    public R<TempPermissionVO> myDetail(@PathVariable Long id) {
        return R.ok(tempPermissionService.myDetail(SecurityUtils.homeTenantId(), requireCurrentUserId(), id));
    }

    @Operation(summary = "申请临时权限，受理后立即发起审批",
            description = "为自己申请时 subjectId 可省略；为他人 / 用户组 / 服务账号 / Agent 代申请时必须指定。"
                    + "为自己申请落在归属租户，代他人申请落在当前操作的租户——前者是自助，后者是管理动作。"
                    + "返回的工单可能已不是 PENDING：命中自动通过规则时会在本次调用内同步完成审批与授权落地。"
                    + "已永久持有目标角色、或触发职责分离冲突的申请会在受理阶段直接拒绝。")
    @PostMapping
    public R<TempPermissionVO> apply(@Valid @RequestBody TempPermissionRequest request) {
        return R.ok(tempPermissionService.applyForActor(request, SecurityUtils.currentUsername()));
    }

    @Operation(summary = "续期：另开一张工单重新走审批",
            description = "续期不修改原工单的到期时刻：每一次延长都是一条独立记录，"
                    + "谁批的、延长了多久、理由是什么在审计里都能查到。新工单的生效时刻接在原工单的到期时刻上，"
                    + "审批期间授权不中断；风险等级沿用原工单，不会因为在途续期被降级。")
    @PostMapping("/{id}/renew")
    public R<TempPermissionVO> renew(@PathVariable Long id,
                                     @Valid @RequestBody TempPermissionRenewRequest request) {
        return R.ok(tempPermissionService.renewAsSubject(id, request, SecurityUtils.currentUsername()));
    }

    @Operation(summary = "撤回在途工单",
            description = "仅申请人本人、被授权主体本人或租户管理员可撤回，且工单必须仍在审批中。"
                    + "撤回与驳回分开记：撤回是「这单我不要了」，不应记为一次被拒绝的授权申请，"
                    + "也不该影响申请人的风险画像。")
    @PostMapping("/{id}/withdraw")
    public R<Void> withdraw(@PathVariable Long id,
                            @Valid @RequestBody(required = false) ApprovalActionRequest request) {
        tempPermissionService.withdrawAsSubject(id,
                request == null ? null : request.getComment(), SecurityUtils.currentUsername());
        return R.ok();
    }

    // ============================== 管理侧 ==============================

    @Operation(summary = "分页查询本租户的临时权限工单",
            description = "管理视角：不按调用者与单据的关系过滤，因此需要 temp-perm:read。"
                    + "可按状态、授权类型、主体、角色、审批流、风险等级与到期时间区间检索。")
    @GetMapping
    public R<PageResult<TempPermissionVO>> page(TempPermissionQuery query) {
        SecurityUtils.requirePermission("temp-perm:read");
        return R.ok(tempPermissionService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "工单详情（管理视角，可查看他人工单）",
            description = "grantRef 给出这次授权真正落地的位置（角色编码 / JIT 载体角色编码 / 策略编码），"
                    + "便于运维与底层授权记录逐条核对。")
    @GetMapping("/{id}")
    public R<TempPermissionVO> detail(@PathVariable Long id) {
        SecurityUtils.requirePermission("temp-perm:read");
        return R.ok(tempPermissionService.detail(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "管理员撤销工单",
            description = "在途工单走审批引擎的撤回（待办与审批轨迹一起收尾），已生效工单则立即回收授权并置 REVOKED。"
                    + "撤销在途工单时，审批引擎要求操作者是申请人本人或租户管理员。")
    @PostMapping("/{id}/cancel")
    public R<Void> cancel(@PathVariable Long id,
                          @Valid @RequestBody(required = false) ApprovalActionRequest request) {
        SecurityUtils.requirePermission("temp-perm:delete");
        tempPermissionService.cancel(SecurityUtils.currentTenantId(), id,
                request == null ? null : request.getComment(), SecurityUtils.currentUsername());
        return R.ok();
    }

    /**
     * 自助端点的行为人：只能来自登录态。
     *
     * <p>用 {@code currentUserId()} 而非 {@code requirePrincipal()}，是为了兼容非 {@code UserPrincipal}
     * 的调用主体（服务账号 / API Key）——它们同样有 userId，但不该被判成未认证。</p>
     */
    private Long requireCurrentUserId() {
        Long userId = SecurityUtils.currentUserId();
        if (userId == null) {
            throw new BizException(ErrorCode.UNAUTHENTICATED);
        }
        return userId;
    }
}
