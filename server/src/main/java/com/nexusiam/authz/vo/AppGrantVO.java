package com.nexusiam.authz.vo;

import com.nexusiam.authz.entity.AppGrantEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Schema(description = "应用授权")
public class AppGrantVO {

    private Long id;
    private Long tenantId;
    private Long appId;

    @Schema(description = "USER/GROUP/ROLE/ORG")
    private String subjectType;

    private Long subjectId;

    @Schema(description = "映射到应用内的角色")
    private String appRole;

    private LocalDateTime expireAt;

    @Schema(description = "是否已过期")
    private boolean expired;

    @Schema(description = "是否平台级（tenant_id = 0）下发")
    private boolean platform;

    private String createdBy;
    private LocalDateTime createdAt;

    public static AppGrantVO from(AppGrantEntity e) {
        if (e == null) {
            return null;
        }
        LocalDateTime now = LocalDateTime.now();
        AppGrantVO vo = new AppGrantVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setAppId(e.getAppId());
        vo.setSubjectType(e.getSubjectType());
        vo.setSubjectId(e.getSubjectId());
        vo.setAppRole(e.getAppRole());
        vo.setExpireAt(e.getExpireAt());
        vo.setExpired(e.getExpireAt() != null && !e.getExpireAt().isAfter(now));
        vo.setPlatform(e.getTenantId() != null && e.getTenantId() == 0L);
        vo.setCreatedBy(e.getCreatedBy());
        vo.setCreatedAt(e.getCreatedAt());
        return vo;
    }
}
