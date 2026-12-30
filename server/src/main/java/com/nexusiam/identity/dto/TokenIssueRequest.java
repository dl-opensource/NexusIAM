package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Positive;
import lombok.Data;

import java.util.Map;

@Data
@Schema(description = "一次性令牌签发请求")
public class TokenIssueRequest {

    @Schema(description = "EMAIL_VERIFY/MOBILE_VERIFY/PASSWORD_RESET/MAGIC_LINK/ADMIN_INVITE/STEP_UP/DEVICE_APPROVAL")
    @NotBlank(message = "令牌类型不能为空")
    @Pattern(regexp = "EMAIL_VERIFY|MOBILE_VERIFY|PASSWORD_RESET|MAGIC_LINK|ADMIN_INVITE|STEP_UP|DEVICE_APPROVAL",
            message = "令牌类型非法")
    private String tokenType;

    @Schema(description = "令牌绑定的用户，必须属于当前租户；MAGIC_LINK/STEP_UP 只能是本人")
    @Positive(message = "用户 ID 非法")
    private Long userId;

    @Schema(description = "目标邮箱或手机号")
    private String target;

    @Schema(description = "EMAIL/SMS")
    private String channel;

    @Schema(description = "附加载荷")
    private Map<String, Object> payload;

    @Schema(description = "有效期秒数，为空使用类型默认值")
    private Integer ttlSeconds;

    @Schema(description = "最大可用次数，默认 1")
    private Integer maxUses;
}
