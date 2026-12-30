package com.nexusiam.authz.vo;

import com.nexusiam.authz.entity.SubjectRoleEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Schema(description = "主体角色绑定")
public class SubjectRoleVO {

    private Long id;
    private Long tenantId;

    @Schema(description = "USER/GROUP/ORG/SERVICE_ACCOUNT/AGENT")
    private String subjectType;

    private Long subjectId;

    @Schema(description = "主体展示名（用户/组可解析时回填）")
    private String subjectName;

    private Long roleId;
    private String roleCode;
    private String roleName;

    @Schema(description = "角色生效的组织范围，为空表示全租户生效")
    private Long orgId;

    @Schema(description = "MANUAL/RULE/APPROVAL/SYNC")
    private String source;

    private Long grantTicketId;
    private LocalDateTime effectiveAt;
    private LocalDateTime expireAt;

    @Schema(description = "是否已过期")
    private boolean expired;

    @Schema(description = "距离到期的天数，永久授权为 null")
    private Long daysToExpire;

    @Schema(description = "ACTIVE/REVOKED")
    private String status;

    @Schema(description = "是否平台级（tenant_id = 0）下发")
    private boolean platform;

    private String createdBy;
    private LocalDateTime createdAt;
    private LocalDateTime revokedAt;
    private String revokedBy;
    private String revokeReason;

    public static SubjectRoleVO from(SubjectRoleEntity e) {
        return from(e, null, null);
    }

    public static SubjectRoleVO from(SubjectRoleEntity e, String roleCode, String roleName) {
        if (e == null) {
            return null;
        }
        LocalDateTime now = LocalDateTime.now();
        SubjectRoleVO vo = new SubjectRoleVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setSubjectType(e.getSubjectType());
        vo.setSubjectId(e.getSubjectId());
        vo.setRoleId(e.getRoleId());
        vo.setRoleCode(roleCode);
        vo.setRoleName(roleName);
        vo.setOrgId(e.getOrgId());
        vo.setSource(e.getSource());
        vo.setGrantTicketId(e.getGrantTicketId());
        vo.setEffectiveAt(e.getEffectiveAt());
        vo.setExpireAt(e.getExpireAt());
        vo.setExpired(e.getExpireAt() != null && !e.getExpireAt().isAfter(now));
        vo.setDaysToExpire(e.getExpireAt() == null ? null
                : Math.max(0, java.time.Duration.between(now, e.getExpireAt()).toDays()));
        vo.setStatus(e.getStatus());
        vo.setPlatform(e.getTenantId() != null && e.getTenantId() == 0L);
        vo.setCreatedBy(e.getCreatedBy());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setRevokedAt(e.getRevokedAt());
        vo.setRevokedBy(e.getRevokedBy());
        vo.setRevokeReason(e.getRevokeReason());
        return vo;
    }
}
