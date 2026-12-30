package com.nexusiam.governance.controller;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.governance.dto.ApprovalFlowQuery;
import com.nexusiam.governance.dto.ApprovalFlowSaveRequest;
import com.nexusiam.governance.dto.ApprovalStep;
import com.nexusiam.governance.service.ApprovalFlowService;
import com.nexusiam.governance.vo.ApprovalFlowVO;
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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 审批流定义（{@code nxi_approval_flow}）对外接口。
 *
 * <p>租户一律取自登录上下文，不接受请求参数，否则修改一个 query 即可读取或修改其他租户的审批链路，
 * 而审批链路直接决定谁可以为自己授予权限。</p>
 *
 * <p>平台级流程（{@code tenant_id = 0}）对租户可读不可写：查询走 {@code GovTenants.readScope}
 * 会带出平台下发的兜底流程，写入前的 {@code requireOwned} 会拒绝对它的修改。响应里的
 * {@code platform} 标志供前端禁用编辑按钮。</p>
 */
@Tag(name = "审批流定义", description = "审批流 CRUD、发布/停用与节点配置；命中条件与节点由服务层解析为结构化对象返回")
@RestController
@RequestMapping("/api/v1/approval-flows")
@RequiredArgsConstructor
public class ApprovalFlowController {

    private final ApprovalFlowService approvalFlowService;

    @Operation(summary = "分页查询审批流，按 priority 升序；默认包含平台级下发的流程")
    @GetMapping
    public R<PageResult<ApprovalFlowVO>> page(ApprovalFlowQuery query) {
        SecurityUtils.requirePermission("approval:read");
        return R.ok(approvalFlowService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "审批流详情，matchConditions / steps / autoApproveRules 已由服务层反序列化")
    @GetMapping("/{id}")
    public R<ApprovalFlowVO> get(@PathVariable Long id) {
        SecurityUtils.requirePermission("approval:read");
        return R.ok(approvalFlowService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "审批节点配置，step 已由服务层规范化为从 1 开始连续",
            description = "单独开一个节点视图是给流程编辑器用的：它只需要 steps，"
                    + "读取整个详情会一并触发在途实例计数等与编辑无关的查询。")
    @GetMapping("/{id}/steps")
    public R<List<ApprovalStep>> steps(@PathVariable Long id) {
        SecurityUtils.requirePermission("approval:read");
        Long tenantId = SecurityUtils.currentTenantId();
        return R.ok(approvalFlowService.stepsOf(approvalFlowService.requireFlow(tenantId, id)));
    }

    @Operation(summary = "创建审批流，节点与命中条件序列化为 JSON 落库",
            description = "编码在租户内唯一（平台级与租户级分别判重）；条件全空的流程会命中该业务类型的所有单据，"
                    + "天然充当兜底流程，建议配成最大的 priority。")
    @PostMapping
    public R<Long> create(@Valid @RequestBody ApprovalFlowSaveRequest request) {
        SecurityUtils.requirePermission("approval:write");
        return R.ok(approvalFlowService.create(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "更新审批流；改动只影响此后新发起的实例，在途实例仍按发起时的节点快照流转")
    @PutMapping("/{id}")
    public R<Void> update(@PathVariable Long id, @Valid @RequestBody ApprovalFlowSaveRequest request) {
        SecurityUtils.requirePermission("approval:write");
        approvalFlowService.update(SecurityUtils.currentTenantId(), id, request);
        return R.ok();
    }

    @Operation(summary = "发布/停用审批流，status 仅接受 ACTIVE / DISABLED",
            description = "下线一条流程请用停用而不是删除：停用不影响在途实例的节点定义，"
                    + "删除会让在途实例的 flow_id 变成悬挂引用，超时处理与轨迹展示都拿不到节点名。")
    @PatchMapping("/{id}/status")
    public R<Void> changeStatus(@PathVariable Long id, @RequestParam String status) {
        SecurityUtils.requirePermission("approval:write");
        approvalFlowService.changeStatus(SecurityUtils.currentTenantId(), id, status);
        return R.ok();
    }

    @Operation(summary = "删除审批流；仍有在途实例时拒绝，需先停用或等待实例结束")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        SecurityUtils.requirePermission("approval:delete");
        approvalFlowService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }
}
