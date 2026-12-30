package com.nexusiam.app.vo;

import com.nexusiam.app.entity.SigningKeyEntity;
import com.nexusiam.app.support.SecretMasking;
import com.nexusiam.common.tenant.TenantContext;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Schema(description = "签名密钥信息（只暴露公钥，私钥永不出库）")
public class SigningKeyVO {

    private Long id;

    private Long tenantId;

    @Schema(description = "是否平台级共享密钥（tenant_id = 0）")
    private Boolean platformLevel;

    private String kid;

    @Schema(description = "JWS 算法：RS256/ES256/ES384/SM2")
    private String algorithm;

    @Schema(description = "SIGNING/ENCRYPTION")
    private String usage;

    @Schema(description = "RSA/EC/SM2")
    private String keyType;

    @Schema(description = "PENDING/ACTIVE/RETIRED/REVOKED")
    private String status;

    @Schema(description = "公钥 PEM，可直接用于 SAML/JWT 验签")
    private String publicKeyPem;

    @Schema(description = "公钥 SHA-256 短指纹，便于人工比对")
    private String publicKeyFingerprint;

    private Boolean hasCertificate;

    private LocalDateTime notBefore;

    private LocalDateTime notAfter;

    @Schema(description = "ACTIVE 密钥为激活时刻，RETIRED 密钥为降级时刻")
    private LocalDateTime rotatedAt;

    @Schema(description = "退役密钥仍可验签的截止时间")
    private LocalDateTime verifiableUntil;

    private String successorKid;

    private LocalDateTime createdAt;

    private LocalDateTime updatedAt;

    public static SigningKeyVO from(SigningKeyEntity e, LocalDateTime verifiableUntil) {
        SigningKeyVO vo = new SigningKeyVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setPlatformLevel(e.getTenantId() != null && e.getTenantId() == TenantContext.PLATFORM_TENANT_ID);
        vo.setKid(e.getKid());
        vo.setAlgorithm(e.getAlgorithm());
        vo.setUsage(e.getKeyUsage());
        vo.setKeyType(e.getKeyType());
        vo.setStatus(e.getStatus());
        vo.setPublicKeyPem(e.getPublicKeyPem());
        vo.setPublicKeyFingerprint(SecretMasking.fingerprint(e.getPublicKeyPem()));
        vo.setHasCertificate(e.getCertificatePem() != null && !e.getCertificatePem().isBlank());
        vo.setNotBefore(e.getNotBefore());
        vo.setNotAfter(e.getNotAfter());
        vo.setRotatedAt(e.getRotatedAt());
        vo.setVerifiableUntil(verifiableUntil);
        vo.setSuccessorKid(e.getSuccessorKid());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        return vo;
    }
}
