package com.nexusiam.mfa.impl.dto;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.mfa.impl.MfaFactors;
import com.nexusiam.mfa.impl.MfaPolicyService;
import com.nexusiam.mfa.impl.entity.MfaPolicyEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.List;
import java.util.Map;

/**
 * MFA 策略保存请求。
 *
 * <p>因子在库里是逗号串（顺序即优先级），对外暴露为数组，避免调用方自行拼串并处理空格与大小写；
 * 落库前统一 {@link MfaFactors#normalize} 成大写。</p>
 */
@Data
@Schema(description = "MFA 策略保存请求")
public class MfaPolicySaveRequest {

    @NotBlank(message = "策略名称不能为空")
    @Size(max = 64, message = "策略名称最长 64 字符")
    @Schema(description = "策略名称，同租户内唯一", requiredMode = Schema.RequiredMode.REQUIRED)
    private String name;

    @Size(max = 512, message = "描述最长 512 字符")
    private String description;

    @Schema(description = "触发模式", allowableValues = {"ALWAYS", "ADAPTIVE", "NEVER", "CONDITIONAL"},
            defaultValue = "ADAPTIVE")
    private String mode;

    @Schema(description = "启用的因子，数组顺序即优先级",
            allowableValues = {"PASSKEY", "WEBAUTHN", "TOTP", "PUSH", "EMAIL_OTP", "SMS_OTP", "MAGIC_LINK", "RECOVERY_CODE"})
    private List<String> factors;

    @Schema(description = "首选因子，留空则取 factors 的第一个")
    private String preferredFactor;

    @Min(value = 0, message = "风险阈值不能小于 0")
    @Max(value = 100, message = "风险阈值不能大于 100")
    @Schema(description = "ADAPTIVE 模式下风险分达到该值即触发 MFA", defaultValue = "60")
    private Integer riskThreshold;

    @Min(value = 0, message = "可信设备免验证天数不能为负")
    @Max(value = 365, message = "可信设备免验证天数不能超过 365")
    @Schema(description = "可信设备免 MFA 的天数，0 表示每次都验", defaultValue = "30")
    private Integer rememberDeviceDays;

    @Schema(description = "CONDITIONAL 模式的触发条件（IP 段 / 地理 / 时间窗 / 设备合规），必填")
    private Map<String, Object> conditions;

    @Schema(description = "是否允许使用恢复码", defaultValue = "true")
    private Boolean allowRecoveryCode;

    @Schema(description = "未注册任何因子时是否强制引导注册", defaultValue = "false")
    private Boolean enforceEnrollment;

    @Schema(description = "状态", allowableValues = {"ACTIVE", "DISABLED"}, defaultValue = "ACTIVE")
    private String status;

    /**
     * 转成实体。所有 NOT NULL 列都在这里落默认值，而不是交给数据库默认值 ——
     * 更新走的是全量替换，字段留 null 会把列写成 NULL 并直接违反非空约束。
     */
    public MfaPolicyEntity toEntity() {
        MfaPolicyEntity entity = new MfaPolicyEntity();
        entity.setName(name.trim());
        entity.setDescription(description == null ? null : description.trim());
        entity.setMode(mode == null || mode.isBlank()
                ? MfaPolicyService.MODE_ADAPTIVE
                : MfaFactors.normalize(mode));
        entity.setEnabledFactors(factors == null ? null : factors.stream()
                .map(MfaFactors::normalize)
                .filter(factor -> factor != null && !factor.isEmpty())
                .distinct()
                .reduce((left, right) -> left + "," + right)
                .orElse(null));
        entity.setPreferredFactor(MfaFactors.normalize(preferredFactor));
        entity.setRiskThreshold(riskThreshold == null ? 60 : riskThreshold);
        entity.setRememberDeviceDays(rememberDeviceDays == null ? 30 : rememberDeviceDays);
        entity.setConditions(conditions == null || conditions.isEmpty() ? null : JsonUtils.toJson(conditions));
        entity.setAllowRecoveryCode(Boolean.FALSE.equals(allowRecoveryCode) ? 0 : 1);
        entity.setEnforceEnrollment(Boolean.TRUE.equals(enforceEnrollment) ? 1 : 0);
        entity.setStatus(status == null || status.isBlank() ? "ACTIVE" : MfaFactors.normalize(status));
        return entity;
    }
}
