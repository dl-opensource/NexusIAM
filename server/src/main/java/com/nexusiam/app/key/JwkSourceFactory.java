package com.nexusiam.app.key;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.nexusiam.app.entity.SigningKeyEntity;
import com.nexusiam.app.service.SigningKeyService;
import com.nexusiam.app.support.SigningAlgorithm;
import com.nexusiam.app.vo.JwkSetVO;
import com.nexusiam.auth.spi.JwkSourceProvider;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECPoint;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/**
 * JWKS 与 Nimbus {@link JWKSource} 工厂，OIDC / OAuth2 协议层直接依赖本类。
 *
 * <p>设计要点：</p>
 * <ul>
 *   <li>Nimbus 源只装载 RSA 与 EC 密钥（Nimbus 无 SM2 曲线支持），并按 kid/alg/use 由 JWKSelector 过滤；</li>
 *   <li>结果带缓存，密钥轮换/激活/吊销时由 {@link SigningKeyService} 调用 {@link #refresh()} 失效；</li>
 *   <li>全新部署尚无任何密钥时，惰性生成一把内存 RSA-2048 兜底密钥，保证服务始终可启动，
 *       同时打 WARN 提醒运维生成持久化密钥；</li>
 *   <li>{@link #jwkSetVo(Long)} 手工构造 JWKS 条目，因此国密 SM2 公钥也能以
 *       {"kty":"EC","crv":"SM2","x":...,"y":...,"alg":"SM2"} 的形式对外发布（信创要求）。</li>
 * </ul>
 *
 * <p>与 {@link SigningKeyService} 互相调用（服务侧 refresh，本侧读密钥），
 * 因此这里用 {@link ObjectProvider} 延迟取服务，避免构造期循环依赖。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class JwkSourceFactory implements JwkSourceProvider {

    private static final String FALLBACK_KID_PREFIX = "nxi-fallback-";
    private static final int FALLBACK_KEY_SIZE = 2048;
    private static final String SM2_CURVE_NAME = "SM2";

    private final ObjectProvider<SigningKeyService> signingKeyServiceProvider;

    private final AtomicReference<JWKSet> cache = new AtomicReference<>();
    private final AtomicReference<RSAKey> fallbackKey = new AtomicReference<>();

    /** SAS 需要的 JWKSource：签名时按 alg/kid 选中含私钥的 JWK，JWKS 端点由 SAS 只序列化公钥部分。 */
    private final JWKSource<SecurityContext> jwkSource = (selector, context) -> selector.select(currentJwkSet());

    @Override
    public JWKSource<SecurityContext> jwkSource() {
        return jwkSource;
    }

    /** 失效缓存，下一次访问时重新装载密钥。 */
    public void refresh() {
        cache.set(null);
        log.debug("JWK 缓存已失效，将在下次访问时重新装载");
    }

    /** 当前全量可验签密钥（跨租户）构成的 Nimbus JWKSet，含私钥以便签发。 */
    public JWKSet currentJwkSet() {
        JWKSet cached = cache.get();
        if (cached != null) {
            return cached;
        }
        JWKSet built = buildJwkSet();
        cache.set(built);
        return built;
    }

    /** 租户维度的公开 JWKS（租户专属优先，缺失时回落平台级），含 SM2 条目。 */
    public JwkSetVO jwkSetVo(Long tenantId) {
        long tenant = tenantId == null ? TenantContext.tenantId() : tenantId;
        List<Map<String, Object>> entries = new ArrayList<>();
        SigningKeyService service = serviceOrNull();
        if (service != null) {
            for (SigningKeyEntity entity : safeList(() -> service.verificationKeys(tenant))) {
                Map<String, Object> jwk = publicJwk(service, entity);
                if (jwk != null) {
                    entries.add(jwk);
                }
            }
        }
        if (entries.isEmpty()) {
            entries.add(fallbackJwk());
        }
        JwkSetVO vo = new JwkSetVO();
        vo.setTenantId(tenant);
        vo.setKeys(entries);
        vo.setCount(entries.size());
        vo.setGeneratedAt(LocalDateTime.now());
        return vo;
    }

    public Map<String, Object> jwkSet(Long tenantId) {
        return jwkSetVo(tenantId).toJsonObject();
    }

    /** RFC 7517 格式的 JWKS JSON 字符串，可直接作为响应体。 */
    public String jwkSetJson(Long tenantId) {
        return JsonUtils.toJson(jwkSet(tenantId));
    }

    // ============================== 内部实现 ==============================

    private JWKSet buildJwkSet() {
        List<JWK> keys = new ArrayList<>();
        SigningKeyService service = serviceOrNull();
        if (service != null) {
            for (SigningKeyEntity entity : safeList(service::verificationKeysGlobal)) {
                JWK jwk = toNimbusJwk(service, entity, true);
                if (jwk != null) {
                    keys.add(jwk);
                }
            }
        }
        if (keys.isEmpty()) {
            keys.add(fallbackRsaKey());
        }
        return new JWKSet(keys);
    }

    /** withPrivateKey=true 时解密私钥用于签发；失败则跳过该密钥，不影响其余密钥发布。 */
    private JWK toNimbusJwk(SigningKeyService service, SigningKeyEntity entity, boolean withPrivateKey) {
        try {
            String keyType = entity.getKeyType();
            if (SigningAlgorithm.KEY_TYPE_SM2.equalsIgnoreCase(keyType)) {
                // Nimbus 不支持 SM2 曲线，国密公钥只在手工构造的 JWKS 中发布
                return null;
            }
            KeyPair keyPair = withPrivateKey ? service.loadKeyPair(entity)
                    : new KeyPair(service.loadPublicKey(entity), null);
            JWSAlgorithm algorithm = new JWSAlgorithm(entity.getAlgorithm());
            KeyUse use = keyUse(entity.getKeyUsage());
            if (keyPair.getPublic() instanceof RSAPublicKey rsaPublic) {
                RSAKey.Builder builder = new RSAKey.Builder(rsaPublic)
                        .keyID(entity.getKid())
                        .keyUse(use)
                        .algorithm(algorithm);
                if (keyPair.getPrivate() instanceof RSAPrivateCrtKey rsaPrivate) {
                    builder.privateKey(rsaPrivate);
                }
                return builder.build();
            }
            if (keyPair.getPublic() instanceof ECPublicKey ecPublic) {
                Curve curve = curveFor(entity.getAlgorithm());
                if (curve == null) {
                    log.warn("未知的 EC 算法，跳过 JWK 构造: kid={}, alg={}", entity.getKid(), entity.getAlgorithm());
                    return null;
                }
                ECKey.Builder builder = new ECKey.Builder(curve, ecPublic)
                        .keyID(entity.getKid())
                        .keyUse(use)
                        .algorithm(algorithm);
                if (keyPair.getPrivate() instanceof java.security.interfaces.ECPrivateKey ecPrivate) {
                    builder.privateKey(ecPrivate);
                }
                return builder.build();
            }
            return null;
        } catch (Exception e) {
            log.warn("构造 JWK 失败，已跳过: kid={}, err={}", entity.getKid(), e.getMessage());
            return null;
        }
    }

    /** 公开 JWKS 条目：RSA/EC 复用 Nimbus 的序列化，SM2 手工构造。 */
    private Map<String, Object> publicJwk(SigningKeyService service, SigningKeyEntity entity) {
        try {
            if (SigningAlgorithm.KEY_TYPE_SM2.equalsIgnoreCase(entity.getKeyType())) {
                return sm2Jwk(service.loadPublicKey(entity), entity);
            }
            JWK jwk = toNimbusJwk(service, entity, false);
            return jwk == null ? null : jwk.toPublicJWK().toJSONObject();
        } catch (Exception e) {
            log.warn("构造公开 JWK 失败，已跳过: kid={}, err={}", entity.getKid(), e.getMessage());
            return null;
        }
    }

    private Map<String, Object> sm2Jwk(PublicKey publicKey, SigningKeyEntity entity) {
        if (!(publicKey instanceof ECPublicKey ecPublic)) {
            return null;
        }
        ECPoint point = ecPublic.getW();
        int coordinateLength = (ecPublic.getParams().getOrder().bitLength() + 7) / 8;
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "EC");
        jwk.put("crv", SM2_CURVE_NAME);
        jwk.put("x", CodecUtils.base64UrlEncode(toFixedLength(point.getAffineX(), coordinateLength)));
        jwk.put("y", CodecUtils.base64UrlEncode(toFixedLength(point.getAffineY(), coordinateLength)));
        jwk.put("kid", entity.getKid());
        jwk.put("use", keyUse(entity.getKeyUsage()) == KeyUse.ENCRYPTION ? "enc" : "sig");
        jwk.put("alg", entity.getAlgorithm());
        return jwk;
    }

    private Map<String, Object> fallbackJwk() {
        return fallbackRsaKey().toPublicJWK().toJSONObject();
    }

    /** 全新部署时的内存兜底密钥：不落库、重启即失效，只保证服务可用并提醒运维。 */
    private RSAKey fallbackRsaKey() {
        RSAKey existing = fallbackKey.get();
        if (existing != null) {
            return existing;
        }
        synchronized (fallbackKey) {
            existing = fallbackKey.get();
            if (existing != null) {
                return existing;
            }
            RSAKey generated = newFallbackRsaKey();
            fallbackKey.set(generated);
            log.warn("未发现任何可用的持久化签名密钥，已生成临时内存 RSA-{} 密钥(kid={})以保证服务可启动；"
                            + "该密钥不落库、重启后失效，请尽快调用 POST /api/v1/keys 生成并激活正式密钥",
                    FALLBACK_KEY_SIZE, generated.getKeyID());
            return generated;
        }
    }

    private RSAKey newFallbackRsaKey() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(FALLBACK_KEY_SIZE);
            KeyPair keyPair = generator.generateKeyPair();
            RSAKey.Builder builder = new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
                    .keyID(FALLBACK_KID_PREFIX + CodecUtils.uuid())
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.RS256);
            if (keyPair.getPrivate() instanceof RSAPrivateCrtKey rsaPrivate) {
                builder.privateKey(rsaPrivate);
            }
            return builder.build();
        } catch (Exception e) {
            // RSA 是 JDK 必备算法，走到这里说明运行环境已被破坏，直接暴露给调用方
            throw new IllegalStateException("生成兜底 RSA 密钥失败: " + e.getMessage(), e);
        }
    }

    private static byte[] toFixedLength(BigInteger value, int length) {
        byte[] raw = value.toByteArray();
        if (raw.length == length) {
            return raw;
        }
        byte[] result = new byte[length];
        if (raw.length > length) {
            System.arraycopy(raw, raw.length - length, result, 0, length);
        } else {
            System.arraycopy(raw, 0, result, length - raw.length, raw.length);
        }
        return result;
    }

    private static Curve curveFor(String algorithm) {
        if (algorithm == null) {
            return null;
        }
        return switch (algorithm.toUpperCase()) {
            case "ES256" -> Curve.P_256;
            case "ES384" -> Curve.P_384;
            case "ES512" -> Curve.P_521;
            default -> null;
        };
    }

    private static KeyUse keyUse(String usage) {
        return SigningKeyService.USAGE_ENCRYPTION.equalsIgnoreCase(usage) ? KeyUse.ENCRYPTION : KeyUse.SIGNATURE;
    }

    private SigningKeyService serviceOrNull() {
        try {
            return signingKeyServiceProvider.getObject();
        } catch (Exception e) {
            log.warn("签名密钥服务暂不可用({})，JWKS 使用内存兜底密钥", e.getClass().getSimpleName(), e);
            return null;
        }
    }

    private static List<SigningKeyEntity> safeList(java.util.function.Supplier<List<SigningKeyEntity>> supplier) {
        try {
            List<SigningKeyEntity> keys = supplier.get();
            return keys == null ? List.of() : keys;
        } catch (Exception e) {
            log.warn("加载签名密钥失败({})，本次 JWKS 为空", e.getClass().getSimpleName(), e);
            return List.of();
        }
    }
}
