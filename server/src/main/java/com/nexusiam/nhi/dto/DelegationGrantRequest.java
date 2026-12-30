package com.nexusiam.nhi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * 委派授予请求。
 *
 * <p>{@link #scopeValues} 必须是授权方自身范围的子集，否则整条请求被拒，不做静默收窄：
 * 静默收窄会让申请人误以为拿到了全部权限，且故障难以定位。
 * 再委派（{@link #parentDelegationId} 非空）时以父委派的生效范围为基准，链路只会越收越窄。</p>
 */
@Data
@Schema(description = "权限委派授予请求")
public class DelegationGrantRequest {

    @Schema(description = "授权方类型：USER/SERVICE_ACCOUNT/AGENT", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String delegatorType;

    @Schema(description = "授权方主键", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotNull
    private Long delegatorId;

    @Schema(description = "受托方类型：AGENT/SERVICE_ACCOUNT/USER", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String delegateType;

    @Schema(description = "受托方主键", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotNull
    private Long delegateId;

    @Schema(description = "范围类型：PERMISSION/ROLE/RESOURCE/TOOL", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String scopeType;

    @Schema(description = "申请的范围取值；必须全部被授权方自身范围覆盖",
            requiredMode = Schema.RequiredMode.REQUIRED)
    @NotEmpty
    private List<@NotBlank @Size(max = 128) String> scopeValues = new ArrayList<>();

    @Schema(description = "父委派标识；非空表示再委派，范围以父委派的生效范围为上限")
    @Size(max = 64)
    private String parentDelegationId;

    @Schema(description = "行使时是否要求人工确认，默认 false")
    private Boolean requireConfirmation;

    @Schema(description = "最大可用次数，0 表示不限次，默认 0")
    @Min(0)
    @Max(100000000)
    private Integer maxUses;

    @Schema(description = "生效时间，默认立即生效")
    private LocalDateTime effectiveAt;

    @Schema(description = "过期时间；与 ttlSeconds 二选一，两者都给出时以 expireAt 为准")
    private LocalDateTime expireAt;

    @Schema(description = "有效时长（秒），上限受配置约束；未给出 expireAt 时必填其一")
    @Min(60)
    @Max(7776000)
    private Long ttlSeconds;

    @Schema(description = "授予原因，写入审计")
    @Size(max = 512)
    private String reason;
}
