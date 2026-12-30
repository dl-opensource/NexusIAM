package com.nexusiam.sso.saml;

import com.nexusiam.app.entity.SigningKeyEntity;
import com.nexusiam.app.service.SigningKeyService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * SAML 签名材料解析。
 *
 * <p>密钥一律来自 {@link SigningKeyService}（与 OIDC/JWT 同一套 nxi_signing_key），
 * 本类绝不自行生成密钥对。</p>
 *
 * <p>certificate_pem 允许为空，但 SAML 元数据的 KeyDescriptor 与 XML-DSig 的 X509Data
 * 都要求 DER 证书，因此缺失时用该密钥自身的公私钥派生一张自签证书并按 kid 缓存。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SamlSigningKeyResolver {

    private static final String DEFAULT_JWS_ALGORITHM = "RS256";

    /** 签名材料：包含私钥，仅用于签发，禁止写入任何 VO / 日志 / 审计。 */
    public record SamlSigningMaterial(SigningKeyEntity key,
                                      PrivateKey privateKey,
                                      PublicKey publicKey,
                                      String certificatePem,
                                      String xmlSignatureMethod,
                                      String kid) {
    }

    /** 公钥材料：用于 IdP 元数据，不含私钥。 */
    public record SamlPublicMaterial(SigningKeyEntity key,
                                     PublicKey publicKey,
                                     String certificatePem,
                                     String xmlSignatureMethod,
                                     String kid) {
    }

    private final SigningKeyService signingKeyService;

    /** kid -> 派生自签证书 PEM。密钥不可变，派生结果可安全缓存。 */
    private final Map<String, String> derivedCertificates = new ConcurrentHashMap<>();

    public SamlSigningMaterial resolveForSigning(SamlSpEntity sp) {
        return resolveForSigning(sp.getTenantId(), sp.getSigningKeyId());
    }

    /**
     * 按租户与显式指定的密钥取签名材料。上游联邦（本平台当 SP）走这一条：那边没有
     * {@link SamlSpEntity}，密钥由上游配置的 {@code signingKeyId} 指定，留空则回落到
     * 租户当前 ACTIVE 的 SIGNING 密钥。{@code tenantId} 传 null 表示用当前租户上下文。
     */
    public SamlSigningMaterial resolveForSigning(Long tenantId, Long signingKeyId) {
        SigningKeyEntity key = resolveKey(tenantId, signingKeyId);
        return new SamlSigningMaterial(key,
                signingKeyService.loadPrivateKey(key),
                signingKeyService.loadPublicKey(key),
                certificateOf(key),
                xmlSignatureMethod(key),
                key.getKid());
    }

    public SamlPublicMaterial resolveForMetadata(Long tenantId, Long signingKeyId) {
        SigningKeyEntity key = resolveKey(tenantId, signingKeyId);
        return new SamlPublicMaterial(key,
                signingKeyService.loadPublicKey(key),
                certificateOf(key),
                xmlSignatureMethod(key),
                key.getKid());
    }

    /**
     * 未指定 signing_key_id 时回落到租户 ACTIVE 的 RS256 SIGNING 密钥；
     * 指定了则必须属于该租户（或平台级共享密钥）、处于 ACTIVE、用途为 SIGNING。
     */
    private SigningKeyEntity resolveKey(Long tenantId, Long signingKeyId) {
        long tenant = tenantId == null ? TenantContext.tenantId() : tenantId;
        if (signingKeyId == null) {
            SigningKeyEntity key = signingKeyService.activeKey(tenant, DEFAULT_JWS_ALGORITHM,
                    SigningKeyService.USAGE_SIGNING);
            if (key == null) {
                key = signingKeyService.activeKey(tenant, "ES256", SigningKeyService.USAGE_SIGNING);
            }
            if (key == null) {
                throw new BizException(ErrorCode.CRYPTO_ERROR,
                        "SAML 签名密钥未就绪：请先在「签名密钥」中生成并激活一把 RS256 SIGNING 密钥");
            }
            return key;
        }
        SigningKeyEntity key = signingKeyService.require(signingKeyId);
        if (key.getTenantId() != null
                && key.getTenantId() != TenantContext.PLATFORM_TENANT_ID
                && key.getTenantId().longValue() != tenant) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN,
                    "指定的签名密钥不属于当前租户: " + key.getKid());
        }
        if (!SigningKeyService.STATUS_ACTIVE.equals(key.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "指定的签名密钥不是 ACTIVE 状态(" + key.getStatus() + "): " + key.getKid());
        }
        if (!SigningKeyService.USAGE_SIGNING.equalsIgnoreCase(key.getKeyUsage())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "指定的密钥用途不是 SIGNING: " + key.getKid());
        }
        return key;
    }

    /** XML-DSig 签名算法。SM2 没有对应的 XML-DSig 标识，明确拒绝而不是静默降级。 */
    public static String xmlSignatureMethod(SigningKeyEntity key) {
        String algorithm = key.getAlgorithm() == null ? DEFAULT_JWS_ALGORITHM : key.getAlgorithm();
        return switch (algorithm) {
            case "RS256" -> SamlConstants.SIG_RSA_SHA256;
            case "RS384" -> SamlConstants.SIG_RSA_SHA384;
            case "RS512" -> SamlConstants.SIG_RSA_SHA512;
            case "ES256" -> SamlConstants.SIG_ECDSA_SHA256;
            case "ES384" -> SamlConstants.SIG_ECDSA_SHA384;
            default -> throw new BizException(ErrorCode.CRYPTO_ERROR,
                    "签名密钥算法 " + algorithm + " 不支持 XML-DSig，SAML 请使用 RS256/RS384/RS512 或 ES256/ES384");
        };
    }

    private String certificateOf(SigningKeyEntity key) {
        if (SamlXmlSupport.hasText(key.getCertificatePem())) {
            return SamlCertificateSupport.normalizePem(key.getCertificatePem());
        }
        return derivedCertificates.computeIfAbsent(key.getKid(), kid -> {
            KeyPair keyPair = signingKeyService.loadKeyPair(key);
            String pem = SamlCertificateSupport.selfSignedPem(keyPair,
                    "CN=NexusIAM SAML IdP (" + kid + "), O=NexusIAM",
                    key.getNotBefore(), key.getNotAfter());
            log.info("签名密钥 {} 未附带证书，已按公钥派生自签证书用于 SAML 元数据与 XML-DSig", kid);
            return pem;
        });
    }
}
