package com.nexusiam.identity.dto;

import com.nexusiam.common.tenant.TenantStamped;
import com.nexusiam.identity.entity.UserGroupEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Schema(description = "用户组信息")
public class UserGroupVO implements TenantStamped {

    private Long id;
    private Long tenantId;

    @Schema(description = "租户编码；开放 API 按 tenantId 回填，控制台接口不返回")
    private String tenantCode;

    private String code;
    private String name;
    private String description;
    private String type;
    private String ruleExpression;
    private Object ruleJson;
    private Integer refreshIntervalMinutes;
    private LocalDateTime lastSyncAt;
    private Integer memberCount;
    private String status;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static UserGroupVO from(UserGroupEntity e) {
        UserGroupVO vo = new UserGroupVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setCode(e.getCode());
        vo.setName(e.getName());
        vo.setDescription(e.getDescription());
        vo.setType(e.getType());
        vo.setRuleExpression(e.getRuleExpression());
        vo.setRuleJson(e.getRuleJson() == null ? null : com.nexusiam.common.util.JsonUtils.toMap(e.getRuleJson()));
        vo.setRefreshIntervalMinutes(e.getRefreshIntervalMinutes());
        vo.setLastSyncAt(e.getLastSyncAt());
        vo.setMemberCount(e.getMemberCount());
        vo.setStatus(e.getStatus());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        return vo;
    }

    @Data
    @Schema(description = "用户组成员")
    public static class MemberVO implements TenantStamped {
        private Long userId;
        private Long tenantId;

        @Schema(description = "租户编码；开放 API 按 tenantId 回填，控制台接口不返回")
        private String tenantCode;

        private String username;
        private String displayName;
        private String email;
        private String status;

        @Schema(description = "MANUAL/RULE/SYNC")
        private String source;

        private LocalDateTime expireAt;
        private LocalDateTime joinedAt;
    }
}
