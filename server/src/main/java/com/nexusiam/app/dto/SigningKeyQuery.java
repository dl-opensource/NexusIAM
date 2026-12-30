package com.nexusiam.app.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "签名密钥分页检索条件")
public class SigningKeyQuery extends PageQuery {

    @Schema(description = "JWS 算法：RS256/ES256/SM2 ...")
    private String algorithm;

    @Schema(description = "SIGNING/ENCRYPTION")
    private String usage;

    @Schema(description = "RSA/EC/SM2")
    private String keyType;

    @Schema(description = "PENDING/ACTIVE/RETIRED/REVOKED")
    private String status;

    @Schema(description = "平台管理员可指定租户")
    private Long tenantId;
}
