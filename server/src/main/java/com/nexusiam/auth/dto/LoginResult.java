package com.nexusiam.auth.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

@Data
@Builder
@JsonInclude(JsonInclude.Include.NON_NULL)
@Schema(description = "登录结果。status 决定前端下一步动作")
public class LoginResult {

    public static final String STATUS_SUCCESS = "SUCCESS";
    public static final String STATUS_MFA_REQUIRED = "MFA_REQUIRED";
    public static final String STATUS_PASSWORD_EXPIRED = "PASSWORD_EXPIRED";
    public static final String STATUS_MUST_CHANGE_PASSWORD = "MUST_CHANGE_PASSWORD";

    @Schema(description = "SUCCESS / MFA_REQUIRED / PASSWORD_EXPIRED / MUST_CHANGE_PASSWORD")
    private String status;

    @Schema(description = "二段认证票据，仅 MFA_REQUIRED 时返回")
    private String mfaToken;

    @Schema(description = "二段认证票据有效期（秒）")
    private Integer mfaTokenExpiresIn;

    @Schema(description = "可用因子列表")
    private List<String> availableFactors;

    @Schema(description = "推荐因子")
    private String preferredFactor;

    @Schema(description = "需要 MFA 的原因")
    private String mfaReason;

    @Schema(description = "登录成功后的用户信息")
    private CurrentUserVO user;

    @Schema(description = "会话 ID")
    private String sessionId;

    @Schema(description = "会话绝对到期时间")
    private LocalDateTime sessionExpireAt;

    @Schema(description = "本次登录的风险等级")
    private String riskLevel;

    @Schema(description = "风险解释，用于前端提示")
    private String riskExplain;

    @Schema(description = "改密票据，仅 PASSWORD_EXPIRED / MUST_CHANGE_PASSWORD 时返回")
    private String passwordChangeToken;
}
