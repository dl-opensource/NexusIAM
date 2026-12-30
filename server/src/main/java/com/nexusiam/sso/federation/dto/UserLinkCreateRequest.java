package com.nexusiam.sso.federation.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

/**
 * 管理员手工建立账号关联的请求。
 */
@Data
@Schema(description = "手工建立用户与上游身份的关联")
public class UserLinkCreateRequest {

    @Schema(description = "本平台用户 ID")
    @NotNull(message = "userId 不能为空")
    private Long userId;

    @Schema(description = "上游身份提供方 ID")
    @NotNull(message = "idpId 不能为空")
    private Long idpId;

    @Schema(description = "上游稳定标识；企业微信/微信等存在 unionId 时应填 unionId")
    @NotBlank(message = "externalId 不能为空")
    @Size(max = 255)
    private String externalId;

    @Size(max = 255)
    private String unionId;

    @Size(max = 128)
    private String displayName;

    @Size(max = 128)
    private String email;

    @Size(max = 512)
    private String avatar;

    @Schema(description = "绑定方式：MANUAL/ADMIN，缺省 ADMIN")
    @Pattern(regexp = "MANUAL|ADMIN", message = "bindMode 只能是 MANUAL 或 ADMIN")
    private String bindMode;
}
