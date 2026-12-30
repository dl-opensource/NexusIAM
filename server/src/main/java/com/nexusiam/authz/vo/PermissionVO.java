package com.nexusiam.authz.vo;

import com.nexusiam.authz.entity.PermissionEntity;
import com.nexusiam.common.tenant.TenantStamped;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Schema(description = "权限点")
public class PermissionVO implements TenantStamped {

    private Long id;
    private Long tenantId;

    @Schema(description = "租户编码；平台目录（tenant_id = 0）为 platform，租户副本为自身编码")
    private String tenantCode;

    @Schema(description = "所属应用 ID，0 表示 IAM 平台自身")
    private Long appId;

    private String code;
    private String name;
    private String description;
    private String resourceType;
    private String resourcePattern;
    private String action;

    @Schema(description = "所属模块")
    private String category;

    private String riskLevel;
    private String status;

    @Schema(description = "是否系统内置，内置项不可编辑与删除")
    private boolean builtin;

    @Schema(description = "是否平台级（tenant_id = 0）下发")
    private boolean platform;

    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static PermissionVO from(PermissionEntity e) {
        if (e == null) {
            return null;
        }
        PermissionVO vo = new PermissionVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setAppId(e.getAppId());
        vo.setCode(e.getCode());
        vo.setName(e.getName());
        vo.setDescription(e.getDescription());
        vo.setResourceType(e.getResourceType());
        vo.setResourcePattern(e.getResourcePattern());
        vo.setAction(e.getAction());
        vo.setCategory(e.getCategory());
        vo.setRiskLevel(e.getRiskLevel());
        vo.setStatus(e.getStatus());
        vo.setBuiltin(e.getSystemBuiltin() != null && e.getSystemBuiltin() == 1);
        vo.setPlatform(e.getTenantId() != null && e.getTenantId() == 0L);
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        return vo;
    }
}
