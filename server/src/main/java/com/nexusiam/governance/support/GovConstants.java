package com.nexusiam.governance.support;

import java.util.List;

/**
 * 治理模块的状态与类型常量。
 *
 * <p>取值全部来自 {@code 04_authz_policy.sql} 的列注释，不新增 DDL 未声明的枚举值：
 * 状态机一旦超出表注释的范围，DBA 与后续维护者就无法从 schema 反推业务语义。</p>
 */
public final class GovConstants {

    // ============================== 审批业务类型 ==============================
    public static final String BIZ_TEMP_PERMISSION = "TEMP_PERMISSION";
    public static final String BIZ_ACCESS_REVIEW = "ACCESS_REVIEW";
    public static final String BIZ_ROLE_CHANGE = "ROLE_CHANGE";

    // ============================== 临时权限工单状态 ==============================
    /** 审批中 */
    public static final String TEMP_PENDING = "PENDING";
    /** 审批已通过但授权尚未落地（落地失败等待重试），与 ACTIVE 区分开便于运维定位 */
    public static final String TEMP_APPROVED = "APPROVED";
    public static final String TEMP_REJECTED = "REJECTED";
    /** 授权已落到 nxi_subject_role / nxi_policy，等待到期或提前回收 */
    public static final String TEMP_ACTIVE = "ACTIVE";
    public static final String TEMP_EXPIRED = "EXPIRED";
    public static final String TEMP_REVOKED = "REVOKED";
    public static final String TEMP_CANCELLED = "CANCELLED";

    // ============================== 授权类型 ==============================
    public static final String GRANT_ROLE = "ROLE";
    public static final String GRANT_PERMISSION = "PERMISSION";
    public static final String GRANT_RESOURCE = "RESOURCE";
    public static final String GRANT_APP = "APP";

    // ============================== 审批实例状态 ==============================
    public static final String TASK_PENDING = "PENDING";
    public static final String TASK_APPROVED = "APPROVED";
    public static final String TASK_REJECTED = "REJECTED";
    public static final String TASK_TIMEOUT = "TIMEOUT";
    public static final String TASK_CANCELLED = "CANCELLED";

    /** 实例的终结状态集合，处于其中的实例不接受任何审批动作。 */
    public static final List<String> TASK_FINAL_STATES =
            List.of(TASK_APPROVED, TASK_REJECTED, TASK_TIMEOUT, TASK_CANCELLED);

    // ============================== 审批记录动作 ==============================
    public static final String ACTION_APPROVE = "APPROVE";
    public static final String ACTION_REJECT = "REJECT";
    /** 转办与加签共用：DDL 的 action 列只有六个取值，加签靠备注前缀区分 */
    public static final String ACTION_TRANSFER = "TRANSFER";
    /** 申请人撤回等非决策性留痕 */
    public static final String ACTION_COMMENT = "COMMENT";
    public static final String ACTION_TIMEOUT = "TIMEOUT";
    public static final String ACTION_AUTO = "AUTO";

    // ============================== 待办 ==============================
    public static final String TODO_PENDING = "PENDING";
    public static final String TODO_DONE = "DONE";
    public static final String TODO_EXPIRED = "EXPIRED";

    /** 或签：同节点任一人通过即过 */
    public static final String MODE_ANY = "ANY";
    /** 会签：同节点全部通过才过 */
    public static final String MODE_ALL = "ALL";

    // ============================== 超时动作 ==============================
    public static final String TIMEOUT_REJECT = "REJECT";
    public static final String TIMEOUT_ESCALATE = "ESCALATE";
    public static final String TIMEOUT_AUTO_APPROVE = "AUTO_APPROVE";

    // ============================== 审批节点审批人类型 ==============================
    public static final String APPROVER_USER = "USER";
    public static final String APPROVER_ROLE = "ROLE";
    public static final String APPROVER_ORG_LEADER = "ORG_LEADER";
    public static final String APPROVER_DELEGATE = "DELEGATE";

    // ============================== 审批流 / 审查状态 ==============================
    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_DISABLED = "DISABLED";

    public static final String REVIEW_DRAFT = "DRAFT";
    public static final String REVIEW_IN_PROGRESS = "IN_PROGRESS";
    public static final String REVIEW_COMPLETED = "COMPLETED";
    public static final String REVIEW_CANCELLED = "CANCELLED";

    // ============================== 审查明细处置 ==============================
    public static final String DECISION_PENDING = "PENDING";
    public static final String DECISION_KEEP = "KEEP";
    public static final String DECISION_REVOKE = "REVOKE";
    public static final String DECISION_MODIFY = "MODIFY";

    // ============================== 审查范围 / 审查人策略 ==============================
    public static final String SCOPE_ORG = "ORG";
    public static final String SCOPE_ROLE = "ROLE";
    public static final String SCOPE_APP = "APP";
    public static final String SCOPE_TENANT = "TENANT";

    public static final String REVIEWER_ORG_LEADER = "ORG_LEADER";
    public static final String REVIEWER_ROLE_OWNER = "ROLE_OWNER";
    public static final String REVIEWER_FIXED_USER = "FIXED_USER";
    public static final String REVIEWER_APP_OWNER = "APP_OWNER";

    // ============================== 风险等级 ==============================
    public static final String RISK_LOW = "LOW";
    public static final String RISK_MEDIUM = "MEDIUM";
    public static final String RISK_HIGH = "HIGH";
    public static final String RISK_CRITICAL = "CRITICAL";

    // ============================== 授权落地标识 ==============================
    /** nxi_subject_role.source 的取值之一，标记该绑定来自审批单 */
    public static final String SOURCE_APPROVAL = "APPROVAL";
    /** nxi_subject_role.source 的取值之一，标记该绑定由人工审查决策改写 */
    public static final String SOURCE_MANUAL = "MANUAL";

    /**
     * PERMISSION 型临时授权的载体角色编码前缀。
     *
     * <p>权限点本身不能直接挂到主体上——{@code AuthzQueryService#loadPermissionCodes} 只走
     * 主体 → 生效角色 → 角色权限这一条链。因此单个权限点的时限授权必须先落到一个只含该权限点的
     * 载体角色上，再给主体绑定这个角色并带上 expire_at。编码由权限点 ID 决定，天然幂等，
     * 也不需要额外的列来记录"这张单子用的是哪个载体角色"。</p>
     */
    public static final String JIT_ROLE_PREFIX = "JIT_PERM_";

    /** RESOURCE 型临时授权的策略编码前缀，后接工单号，同样是为了幂等与可反查。 */
    public static final String JIT_POLICY_PREFIX = "JIT-";

    // ============================== 系统操作者 ==============================
    /** 定时任务的操作者标识，写入审计与审批记录 */
    public static final String SYSTEM_OPERATOR = "system:scheduler";

    /** 通知渠道 */
    public static final String CHANNEL_INBOX = "INBOX";
    public static final String CHANNEL_EMAIL = "EMAIL";
    public static final String CHANNEL_SMS = "SMS";
    public static final String CHANNEL_WEBHOOK = "WEBHOOK";

    /** 站内信分类，取值必须在 InboxService.CATEGORIES 之内 */
    public static final String INBOX_CATEGORY = "APPROVAL";

    /**
     * 控制台前端路由。站内信直接用相对路径 —— SPA 按自己的源解析，与部署域名无关；
     * 邮件 / 短信 / Webhook 由 {@code TemplateService} 拼上 {@code nexusiam.frontend.console-url}
     * 变成绝对地址，因为收件人是在浏览器之外打开的。
     *
     * <p>不要加 {@code /console} 前缀：控制台是 {@code BrowserRouter} 且没有 basename，
     * 路由就是 {@code /governance/**}，多一段会跳到不存在的路由。</p>
     */
    public static final String LINK_APPROVAL_TASKS = "/governance/approval-tasks";
    public static final String LINK_TEMP_PERMISSIONS = "/governance/temp-permissions";
    public static final String LINK_ACCESS_REVIEWS = "/governance/access-reviews";

    private GovConstants() {
    }

    /** 是否已终结的审批实例状态。 */
    public static boolean isTaskFinal(String status) {
        return status != null && TASK_FINAL_STATES.contains(status);
    }
}
