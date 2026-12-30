package com.nexusiam.governance.controller;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.governance.dto.ApprovalActionRequest;
import com.nexusiam.governance.dto.ApprovalDelegateRequest;
import com.nexusiam.governance.dto.ApprovalTaskQuery;
import com.nexusiam.governance.dto.ApprovalTodoQuery;
import com.nexusiam.governance.service.ApprovalTaskService;
import com.nexusiam.governance.vo.ApprovalRecordVO;
import com.nexusiam.governance.vo.ApprovalTaskVO;
import com.nexusiam.governance.vo.ApprovalTodoVO;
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

import java.util.List;

/**
 * 审批实例（{@code nxi_approval_task}）与审批待办（{@code nxi_approval_todo}）对外接口。
 *
 * <p><b>两类端点的授权口径不同。</b></p>
 *
 * <p>查询类（列表 / 详情 / 轨迹）是<b>管理视角</b>：服务层只按租户收口，不校验调用者是否为该单据的
 * 参与人，因此必须由 {@code approval:read} 控制，否则同租户任意登录用户都能读到其他主体临时权限申请里的
 * 事由与资源明细。持有该权限点的是平台管理员、租户管理员、合规官与审计员。</p>
 *
 * <p>决策类（通过 / 驳回 / 撤回 / 转办 / 加签）与「我的待办」是<b>自助视角</b>：服务层内部一律取
 * {@code SecurityUtils.currentUserId()} 作为行为人，并用 {@code requirePendingTodo} 校验当前节点确实
 * 存在分配给他的未处理待办（撤回则校验申请人本人或租户管理员）。越权在服务层已被拦截，
 * 这里<b>刻意不要求 {@code approval:approve}</b>：该权限点只有管理员与合规官持有，加上后
 * 作为审批主力的直属主管（普通用户）无法审批下属的 JIT 申请，功能直接不可用。
 * 请求体里也不接受 approverId / applicantId：行为人只能来自登录态。</p>
 *
 * <p>审批人门户不需要读详情即可渲染待办卡片：{@code ApprovalTodoVO} 已回填单号、申请人、标题与事由摘要。</p>
 */
@Tag(name = "审批实例与待办", description = "审批实例查询/详情/轨迹、通过/驳回/撤回/转办/加签，以及当前登录人的待办列表与待办数")
@RestController
@RequestMapping("/api/v1/approval-tasks")
@RequiredArgsConstructor
public class ApprovalTaskController {

    private final ApprovalTaskService approvalTaskService;

    // ============================== 我的待办（自助，仅需登录） ==============================

    @Operation(summary = "我的审批待办，审批人恒为当前登录人",
            description = "approverId 不接受外部指定：否则改一个参数就能翻看甚至代办他人的待办。"
                    + "status 缺省为 PENDING，配合 overdue=true 即为「已超时未处理」。")
    @GetMapping("/todos")
    public R<PageResult<ApprovalTodoVO>> myTodos(ApprovalTodoQuery query) {
        return R.ok(approvalTaskService.myTodos(SecurityUtils.currentTenantId(), requireCurrentUserId(), query));
    }

    @Operation(summary = "我的待审批数量，用于门户角标轮询")
    @GetMapping("/todos/count")
    public R<Long> myTodoCount() {
        return R.ok(approvalTaskService.myTodoCount(SecurityUtils.currentTenantId(), requireCurrentUserId()));
    }

    // ============================== 查询（管理视角） ==============================

    @Operation(summary = "分页查询审批实例，可按状态、业务类型、发起人、指定审批人过滤")
    @GetMapping
    public R<PageResult<ApprovalTaskVO>> page(ApprovalTaskQuery query) {
        SecurityUtils.requirePermission("approval:read");
        return R.ok(approvalTaskService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "审批实例详情，含节点快照、当前节点待办人与完整审批轨迹")
    @GetMapping("/{id}")
    public R<ApprovalTaskVO> get(@PathVariable Long id) {
        SecurityUtils.requirePermission("approval:read");
        return R.ok(approvalTaskService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "审批轨迹，按节点与时间升序；记录不可变更，是合规追责的依据")
    @GetMapping("/{id}/records")
    public R<List<ApprovalRecordVO>> records(@PathVariable Long id) {
        SecurityUtils.requirePermission("approval:read");
        return R.ok(approvalTaskService.records(SecurityUtils.currentTenantId(), id));
    }

    // ============================== 决策（自助，仅需登录） ==============================

    @Operation(summary = "通过当前节点",
            description = "审批人取自登录态而非请求体。会签（ALL）节点只记录本人决定，待同节点全部通过才流转；"
                    + "或签（ANY）节点任一通过即代表本节点通过，其余待办作废。申请人审批自己的单据会被拒绝。")
    @PostMapping("/{id}/approve")
    public R<Void> approve(@PathVariable Long id,
                           @Valid @RequestBody(required = false) ApprovalActionRequest request) {
        approvalTaskService.approve(SecurityUtils.currentTenantId(), id, request, SecurityUtils.currentUsername());
        return R.ok();
    }

    @Operation(summary = "驳回整单",
            description = "驳回是终结动作：任一审批人拒绝即整单拒绝，不再流转到后续节点。")
    @PostMapping("/{id}/reject")
    public R<Void> reject(@PathVariable Long id,
                          @Valid @RequestBody(required = false) ApprovalActionRequest request) {
        approvalTaskService.reject(SecurityUtils.currentTenantId(), id, request, SecurityUtils.currentUsername());
        return R.ok();
    }

    @Operation(summary = "申请人撤回在途单据",
            description = "仅申请人本人或租户管理员可撤回。撤回与驳回分开记：撤回是「这单我不要了」，"
                    + "不应记为一次被拒绝的授权申请，也不该影响申请人的风险画像。")
    @PostMapping("/{id}/withdraw")
    public R<Void> withdraw(@PathVariable Long id,
                            @Valid @RequestBody(required = false) ApprovalActionRequest request) {
        approvalTaskService.withdraw(SecurityUtils.currentTenantId(), id, request, SecurityUtils.currentUsername());
        return R.ok();
    }

    @Operation(summary = "转办：把待办交给别人，自己不再处理",
            description = "不能转办给自己，也不能转办给申请人（职责分离）。原待办置为 EXPIRED 而非 DONE，"
                    + "以便事后区分「本人处理」与「转手他人」。")
    @PostMapping("/{id}/delegate")
    public R<Void> delegate(@PathVariable Long id, @Valid @RequestBody ApprovalDelegateRequest request) {
        approvalTaskService.delegate(SecurityUtils.currentTenantId(), id, request, SecurityUtils.currentUsername());
        return R.ok();
    }

    @Operation(summary = "加签：在当前节点追加一个审批人，自己的待办保留")
    @PostMapping("/{id}/add-approver")
    public R<Void> addApprover(@PathVariable Long id, @Valid @RequestBody ApprovalDelegateRequest request) {
        approvalTaskService.addApprover(SecurityUtils.currentTenantId(), id, request,
                SecurityUtils.currentUsername());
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
