package com.nexusiam.mfa.impl.vo;

import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.mfa.impl.MfaPolicyService;
import com.nexusiam.mfa.impl.entity.MfaPolicyEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/**
 * MFA 策略视图。
 *
 * <p>{@code platform} 标记该策略是平台级（tenant_id = 0）：对所有租户可见，但只有平台管理员能修改，
 * 前端据此隐藏编辑与删除按钮，而不是等后端返回 403。</p>
 *
 * <p>「可见」不等于「生效」。一条平台级策略只在被标为平台默认（{@code isDefault}）、
 * 且该租户没有自己的默认策略时才对该租户生效，或者由某个应用显式绑定。</p>
 */
@Data
@Schema(description = "MFA 策略")
public class MfaPolicyVO {

    private Long id;
    private Long tenantId;
    private String name;
    private String description;

    @Schema(description = "ALWAYS/ADAPTIVE/NEVER/CONDITIONAL")
    private String mode;

    @Schema(description = "启用的因子，顺序即优先级")
    private List<String> factors;

    private String preferredFactor;
    private Integer riskThreshold;
    private Integer rememberDeviceDays;

    @Schema(description = "CONDITIONAL 模式的触发条件")
    private Map<String, Object> conditions;

    private Boolean allowRecoveryCode;
    private Boolean enforceEnrollment;
    private String status;

    @Schema(description = "是否为本租户的默认策略：生效解析只认这一条，同租户内至多一条为 true")
    private Boolean isDefault;

    @Schema(description = "平台级策略（tenant_id=0），对所有租户可见、租户管理员只读")
    private Boolean platform;

    @Schema(description = "内置兜底策略（库里并不存在这一行），只读且不可删除")
    private Boolean builtin;

    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static MfaPolicyVO from(MfaPolicyEntity entity) {
        if (entity == null) {
            return null;
        }
        MfaPolicyVO vo = new MfaPolicyVO();
        vo.setId(entity.getId());
        vo.setTenantId(entity.getTenantId());
        vo.setName(entity.getName());
        vo.setDescription(entity.getDescription());
        vo.setMode(entity.getMode());
        vo.setFactors(MfaPolicyService.factorList(entity.getEnabledFactors()));
        vo.setPreferredFactor(entity.getPreferredFactor());
        vo.setRiskThreshold(entity.getRiskThreshold());
        vo.setRememberDeviceDays(entity.getRememberDeviceDays());
        String conditions = entity.getConditions();
        vo.setConditions(conditions == null || conditions.isBlank() ? null : JsonUtils.toMap(conditions));
        vo.setAllowRecoveryCode(entity.getAllowRecoveryCode() != null && entity.getAllowRecoveryCode() == 1);
        vo.setEnforceEnrollment(entity.getEnforceEnrollment() != null && entity.getEnforceEnrollment() == 1);
        vo.setStatus(entity.getStatus());
        vo.setIsDefault(Integer.valueOf(1).equals(entity.getIsDefault()));
        vo.setPlatform(entity.getTenantId() != null && entity.getTenantId() == TenantContext.PLATFORM_TENANT_ID);
        vo.setBuiltin(entity.getId() != null && entity.getId() == 0L);
        vo.setCreatedAt(entity.getCreatedAt());
        vo.setUpdatedAt(entity.getUpdatedAt());
        return vo;
    }
}
