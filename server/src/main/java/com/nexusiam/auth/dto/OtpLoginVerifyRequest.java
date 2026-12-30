package com.nexusiam.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

/**
 * 验证码首因子登录：核销并登录。
 *
 * <p>刻意不再要求 {@code loginId}：验证码本身已绑定 {@code userId} 与投递目标，
 * 身份只能来自令牌。再次要求账号名只会增加一个「申请时用用户名、核销时填邮箱」
 * 即被判不一致的失败点，对安全性没有任何增益。</p>
 */
@Data
@Schema(description = "验证码首因子登录：核销并登录")
public class OtpLoginVerifyRequest {

    @Schema(description = "邮件 / 短信里收到的验证码", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String code;

    @Schema(description = "浏览器端设备指纹")
    private String deviceFingerprint;
}
