package com.nexusiam.governance.service;

import com.nexusiam.governance.entity.GovApprovalTaskEntity;

/**
 * 审批业务回调。
 *
 * <p>审批引擎（{@code ApprovalTaskService}）不认识具体业务：临时权限通过后要落授权，
 * 角色变更通过后要改绑定，访问审查通过后要发通知。「审批结果如何影响业务」抽成这个接口，
 * 引擎只按 {@code business_type} 分派，新增业务类型无需改引擎。</p>
 *
 * <p>实现类通常反过来依赖 {@code ApprovalTaskService}（发起审批），因此引擎侧用
 * {@code ObjectProvider} 惰性获取处理器，避免构造器循环依赖。</p>
 *
 * <p><b>契约：实现方不得向外抛异常。</b>回调发生在审批事务内部，抛异常会把「审批已通过」
 * 这一既成事实一起回滚，造成审批记录消失而业务方以为已通过的不一致。
 * 业务落地失败应自行捕获并把单据置为可观测的中间态（例如临时权限的 APPROVED）。</p>
 */
public interface ApprovalBusinessHandler {

    /** 处理的业务类型，对应 {@code nxi_approval_task.business_type}。 */
    String businessType();

    /**
     * 审批终结回调（通过 / 驳回 / 超时）。
     *
     * @param tenantId 业务数据所属租户
     * @param task     已置为终结状态的审批实例
     * @param approved 是否通过；超时与驳回均为 false
     * @param comment  终结原因，超时场景由引擎生成
     * @param operator 触发终结的操作者，系统动作为 {@code system:scheduler}
     */
    void onCompleted(Long tenantId, GovApprovalTaskEntity task, boolean approved, String comment, String operator);

    /**
     * 申请人撤回回调。撤回与驳回分开，是因为业务侧的处理不同：
     * 撤回是"这单我不要了"，不应记为一次被拒绝的授权申请，也不该影响申请人的风险画像。
     */
    void onCancelled(Long tenantId, GovApprovalTaskEntity task, String comment, String operator);
}
