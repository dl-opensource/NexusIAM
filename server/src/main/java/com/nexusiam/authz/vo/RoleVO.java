package com.nexusiam.authz.vo;

import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.tenant.TenantStamped;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

@Data
@Schema(description = "角色")
public class RoleVO implements TenantStamped {

    private Long id;
    private Long tenantId;

    @Schema(description = "租户编码；开放 API 按 tenantId 回填，平台级角色为 platform")
    private String tenantCode;

    private String code;
    private String name;
    private String description;

    @Schema(description = "SYSTEM/CUSTOM/APP")
    private String type;

    @Schema(description = "TENANT/ORG/APP")
    private String scopeType;

    private Long scopeId;
    private Long appId;

    @Schema(description = "继承的角色 ID")
    private List<Long> inheritRoleIds = new ArrayList<>();

    @Schema(description = "互斥角色（职责分离），角色 ID 或编码")
    private List<String> mutuallyExclusive = new ArrayList<>();

    private Integer maxMembers;
    private String riskLevel;
    private Integer reviewIntervalDays;
    private String status;

    @Schema(description = "是否系统内置，内置角色不可删除")
    private boolean builtin;

    @Schema(description = "是否平台级（tenant_id = 0）下发")
    private boolean platform;

    @Schema(description = "当前生效的成员数")
    private Long memberCount;

    private String createdBy;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static RoleVO from(RoleEntity e) {
        if (e == null) {
            return null;
        }
        RoleVO vo = new RoleVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setCode(e.getCode());
        vo.setName(e.getName());
        vo.setDescription(e.getDescription());
        vo.setType(e.getType());
        vo.setScopeType(e.getScopeType());
        vo.setScopeId(e.getScopeId());
        vo.setAppId(e.getAppId());
        vo.setInheritRoleIds(new ArrayList<>(SubjectTypes.splitIds(e.getInheritRoleIds())));
        vo.setMutuallyExclusive(new ArrayList<>(SubjectTypes.splitTokens(e.getMutuallyExclusive())));
        vo.setMaxMembers(e.getMaxMembers());
        vo.setRiskLevel(e.getRiskLevel());
        vo.setReviewIntervalDays(e.getReviewIntervalDays());
        vo.setStatus(e.getStatus());
        vo.setBuiltin(e.getSystemBuiltin() != null && e.getSystemBuiltin() == 1);
        vo.setPlatform(e.getTenantId() != null && e.getTenantId() == 0L);
        vo.setCreatedBy(e.getCreatedBy());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        return vo;
    }
}
