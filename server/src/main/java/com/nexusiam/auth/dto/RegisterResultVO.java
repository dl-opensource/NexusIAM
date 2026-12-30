package com.nexusiam.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Builder;
import lombok.Data;

@Data
@Builder
@Schema(description = "注册结果")
public class RegisterResultVO {

    @Schema(description = "新建用户 ID")
    private Long userId;

    @Schema(description = "用户名")
    private String username;

    @Schema(description = "PENDING_ACTIVATION（需验证）或 ACTIVE")
    private String status;

    @Schema(description = "是否仍需管理员激活")
    private boolean needVerify;

    @Schema(description = "给用户的中文提示")
    private String message;
}
