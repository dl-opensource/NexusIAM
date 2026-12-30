package com.nexusiam.governance.service;

import com.nexusiam.governance.entity.GovApprovalTaskEntity;
import com.nexusiam.governance.support.GovConstants;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

/**
 * 临时权限（{@code TEMP_PERMISSION}）的审批结果回调。
 *
 * <p>审批引擎只负责审批人与审批进度，授权落地方式由本类决定：通过则调用
 * {@link GovActivationService} 写真实授权并把工单转 ACTIVE；驳回 / 超时 / 撤回则确保
 * 没有任何授权残留，并把工单收口到对应的终结态。</p>
 *
 * <p><b>本类不得向外抛异常</b>（见 {@link ApprovalBusinessHandler} 的契约）：回调发生在审批事务内部，
 * 异常会把「审批已通过」这个既成事实一起回滚。授权落地运行在
 * {@link TempPermissionService#activateApproved} 的独立事务里，失败时只回滚落地本身，
 * 工单停留在 APPROVED 这个可观测的中间态，由 {@link TempPermissionScheduler} 定时重试。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class JitApprovalHandler implements ApprovalBusinessHandler {

    private final TempPermissionService tempPermissionService;
    private final ApprovalTaskService approvalTaskService;

    @Override
    public String businessType() {
        return GovConstants.BIZ_TEMP_PERMISSION;
    }

    @Override
    public void onCompleted(Long tenantId, GovApprovalTaskEntity task, boolean approved, String comment,
                            String operator) {
        if (task == null || task.getBusinessId() == null) {
            log.error("审批实例缺少业务主键，无法回调临时权限工单 taskId={}", task == null ? null : task.getId());
            return;
        }
        Long ticketId = task.getBusinessId();
        try {
            if (!approved) {
                tempPermissionService.closeWithoutGrant(tenantId, ticketId, task.getFlowId(),
                        GovConstants.TEMP_REJECTED, comment, operator);
                return;
            }
            tempPermissionService.activateApproved(tenantId, ticketId, task.getFlowId(),
                    withoutHumanApproval(tenantId, task), operator);
        } catch (RuntimeException e) {
            log.error("临时权限审批回调处理失败 ticketId={} tenant={} approved={}: {}",
                    ticketId, tenantId, approved, e.getMessage(), e);
            markLandingFailed(tenantId, ticketId, approved, comment, operator, e);
        }
    }

    @Override
    public void onCancelled(Long tenantId, GovApprovalTaskEntity task, String comment, String operator) {
        if (task == null || task.getBusinessId() == null) {
            log.error("审批实例缺少业务主键，无法回调临时权限工单 taskId={}", task == null ? null : task.getId());
            return;
        }
        try {
            tempPermissionService.closeWithoutGrant(tenantId, task.getBusinessId(), task.getFlowId(),
                    GovConstants.TEMP_CANCELLED, comment, operator);
        } catch (RuntimeException e) {
            // 撤回没落库时工单仍是 PENDING，而审批实例已是 CANCELLED，对账任务会把状态补齐
            log.error("临时权限撤回回调处理失败 ticketId={} tenant={}: {}",
                    task.getBusinessId(), tenantId, e.getMessage(), e);
        }
    }

    /**
     * 是否全程没有人工通过。
     *
     * <p>{@code auto_approved} 的语义是"未经人工审批"，因此超时自动通过也算在内，只认 APPROVE 动作。
     * 轨迹必须在这里读：落地跑在独立事务中，读不到引擎事务里刚写入的记录。</p>
     */
    private boolean withoutHumanApproval(Long tenantId, GovApprovalTaskEntity task) {
        return approvalTaskService.records(tenantId, task.getId()).stream()
                .noneMatch(record -> GovConstants.ACTION_APPROVE.equals(record.getAction()));
    }

    private void markLandingFailed(Long tenantId, Long ticketId, boolean approved, String comment,
                                   String operator, RuntimeException cause) {
        try {
            tempPermissionService.markActivationFailed(tenantId, ticketId, approved, comment, operator, cause);
        } catch (RuntimeException inner) {
            log.error("临时权限工单落地失败且无法置为 APPROVED，等待对账任务兜底 ticketId={} tenant={}: {}",
                    ticketId, tenantId, inner.getMessage());
        }
    }
}
