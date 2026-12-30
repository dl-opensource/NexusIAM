package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
@Schema(description = "一次性令牌核销请求")
public class TokenConsumeRequest {

    @NotBlank(message = "令牌不能为空")
    private String token;

    @Schema(description = "期望的令牌类型，传入则强校验")
    private String tokenType;

    @Schema(description = "期望绑定的用户 ID，传入则强校验")
    private Long userId;
}
