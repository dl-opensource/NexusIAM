package com.nexusiam.governance.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 审查快照的原始授权行。角色绑定（nxi_subject_role）与应用授权（nxi_app_grant）
 * 共用这一个投影：治理模块只读它们拍快照，真正的回收仍然分别走
 * {@code SubjectRoleService#revoke} 与 {@code AppGrantService#revoke}。
 */
@Data
@Schema(description = "待审查的授权行")
public class GovGrantSnapshot implements Serializable {

    /** nxi_subject_role.id 或 nxi_app_grant.id */
    private Long id;

    private Long tenantId;

    private String subjectType;

    private Long subjectId;

    /** 角色绑定专有 */
    private Long roleId;

    /** 角色绑定的组织生效范围 */
    private Long orgId;

    /** 应用授权专有 */
    private Long appId;

    /** 应用授权映射的应用内角色 */
    private String appRole;

    /** nxi_subject_role.status（ACTIVE/REVOKED）；nxi_app_grant 为物理删除，查得到即 ACTIVE */
    private String status;

    private LocalDateTime expireAt;

    /** 角色绑定专有：落地这张绑定的临时权限工单 id，到期回收按它定位，改写授权时必须原样带上。 */
    private Long grantTicketId;
}
