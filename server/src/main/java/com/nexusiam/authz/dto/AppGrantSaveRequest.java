package com.nexusiam.authz.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Schema(description = "应用授权请求")
public class AppGrantSaveRequest {

    @NotNull(message = "应用 ID 不能为空")
    @Schema(description = "应用 ID", requiredMode = Schema.RequiredMode.REQUIRED)
    private Long appId;

    @NotNull(message = "主体类型不能为空")
    @Pattern(regexp = "USER|GROUP|ROLE|ORG", message = "授权主体类型非法")
    @Schema(description = "USER/GROUP/ROLE/ORG", requiredMode = Schema.RequiredMode.REQUIRED)
    private String subjectType;

    @NotNull(message = "主体 ID 不能为空")
    @Schema(description = "主体 ID：用户/组/角色/组织的主键", requiredMode = Schema.RequiredMode.REQUIRED)
    private Long subjectId;

    @Size(max = 64)
    @Schema(description = "映射到应用内的角色，用于 SAML/CAS 属性释放与 OIDC roles 声明")
    private String appRole;

    @Schema(description = "到期时间，到期后自动失效")
    private LocalDateTime expireAt;
}
