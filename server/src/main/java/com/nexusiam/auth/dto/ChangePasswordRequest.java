package com.nexusiam.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "自助修改口令请求")
public class ChangePasswordRequest {

    @Schema(description = "新口令", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    @Size(min = 8, max = 256)
    private String newPassword;

    @Schema(description = "口令过期/强制改密场景下由登录流程下发的票据")
    private String passwordChangeToken;

    @Schema(description = "改密后是否吊销该用户的其他会话（发起改密的当前会话保留），默认 true")
    private Boolean revokeOtherSessions;
}
