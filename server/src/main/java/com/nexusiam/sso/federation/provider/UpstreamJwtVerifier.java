package com.nexusiam.sso.federation.provider;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;

/**
 * 上游 id_token 的验签与声明校验。
 *
 * <p>这一步不能省：只解码不验签等于把「谁都能签一个 admin 的 id_token」当成登录凭据。
 * 校验项覆盖 iss / aud / exp / nbf / nonce 与签名本身，签名密钥来自上游 JWKS 端点
 * （带 TTL 缓存，密钥轮换后自动重新拉取）。</p>
 *
 * <p>支持 RSA 系（RS256/384/512 与 PS256/384/512）、EC 系（ES256/384/512）
 * 与 HMAC 系（HS256/384/512，用 client_secret 做对称签名的少数 IdP）。
 * {@code alg=none} 与 EdDSA 一律拒绝——前者是经典绕过，后者在国内与主流云 IdP 中
 * 基本不出现，与其给一个没被验证过的实现，不如明确拒绝。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class UpstreamJwtVerifier {

    /** 允许的时钟偏移，跨机房 NTP 漂移下过严会导致间歇性登录失败。 */
    private static final long CLOCK_SKEW_SECONDS = 120;

    private static final Duration JWKS_TTL = Duration.ofMinutes(10);

    private final FederationHttpClient httpClient;
    private final FederationCache cache;

    /**
     * 验签并校验声明。
     *
     * @param idToken      上游返回的 id_token
     * @param jwksUri      上游 JWKS 端点
     * @param clientSecret 客户端密钥，仅 HS* 算法需要
     * @param expectedIssuer 期望的 iss；为 null 时跳过该校验
     * @param expectedAudience 期望的 aud（通常等于 client_id）
     * @param expectedNonce  期望的 nonce；为 null 时跳过
     */
    public JWTClaimsSet verify(String idToken, String jwksUri, String clientSecret,
                               String expectedIssuer, String expectedAudience, String expectedNonce) {
        if (idToken == null || idToken.isBlank()) {
            throw new ProviderException("上游未返回 id_token");
        }
        SignedJWT jwt = parse(idToken);
        JWSHeader header = jwt.getHeader();
        JWSAlgorithm algorithm = header.getAlgorithm();
        if (algorithm == null || JWSAlgorithm.NONE.equals(algorithm) || "none".equalsIgnoreCase(algorithm.getName())) {
            throw new ProviderException("拒绝未签名的 id_token（alg=none）");
        }
        JWK key = selectKey(jwksUri, clientSecret, header, algorithm);
        try {
            if (!jwt.verify(verifierFor(algorithm, key, clientSecret))) {
                throw new ProviderException("id_token 签名校验失败：签名值与上游公钥不匹配");
            }
        } catch (JOSEException e) {
            throw new ProviderException("id_token 签名校验异常（算法 " + algorithm.getName() + "）: "
                    + e.getMessage(), e);
        }
        JWTClaimsSet claims;
        try {
            claims = jwt.getJWTClaimsSet();
        } catch (ParseException e) {
            throw new ProviderException("id_token 声明解析失败: " + e.getMessage(), e);
        }
        assertClaims(claims, expectedIssuer, expectedAudience, expectedNonce);
        return claims;
    }

    private SignedJWT parse(String idToken) {
        try {
            return SignedJWT.parse(idToken.trim());
        } catch (ParseException e) {
            throw new ProviderException("id_token 不是合法的 JWS 紧凑序列化: " + e.getMessage(), e);
        }
    }

    private void assertClaims(JWTClaimsSet claims, String expectedIssuer,
                              String expectedAudience, String expectedNonce) {
        Instant now = Instant.now();
        Date expiration = claims.getExpirationTime();
        if (expiration == null) {
            throw new ProviderException("id_token 缺少 exp 声明，无法判断有效期");
        }
        if (expiration.toInstant().plusSeconds(CLOCK_SKEW_SECONDS).isBefore(now)) {
            throw new ProviderException("id_token 已过期（exp=" + expiration.toInstant() + "）");
        }
        Date notBefore = claims.getNotBeforeTime();
        if (notBefore != null && notBefore.toInstant().minusSeconds(CLOCK_SKEW_SECONDS).isAfter(now)) {
            throw new ProviderException("id_token 尚未生效（nbf=" + notBefore.toInstant() + "）");
        }
        if (claims.getIssueTime() != null
                && claims.getIssueTime().toInstant().minusSeconds(CLOCK_SKEW_SECONDS).isAfter(now)) {
            throw new ProviderException("id_token 的 iat 在未来（" + claims.getIssueTime().toInstant()
                    + "），上游与本服务时钟可能严重不同步");
        }
        String issuer = claims.getIssuer();
        if (expectedIssuer != null && !expectedIssuer.isBlank()) {
            if (issuer == null || !normalizeIssuer(issuer).equals(normalizeIssuer(expectedIssuer))) {
                throw new ProviderException("id_token 的 iss 不匹配：期望 " + expectedIssuer + "，实际 " + issuer);
            }
        }
        List<String> audience = claims.getAudience();
        if (expectedAudience != null && !expectedAudience.isBlank()) {
            if (audience == null || !audience.contains(expectedAudience)) {
                throw new ProviderException("id_token 的 aud 不包含本应用 client_id（" + expectedAudience
                        + "），实际 aud=" + audience);
            }
            // aud 有多个时必须校验 azp，否则为其它客户端签发的 token 也能通过
            if (audience.size() > 1) {
                Object azp = claims.getClaim("azp");
                if (azp == null || !expectedAudience.equals(String.valueOf(azp))) {
                    throw new ProviderException("id_token 的 aud 含多个值但 azp 不匹配本应用 client_id");
                }
            }
        }
        if (expectedNonce != null && !expectedNonce.isBlank()) {
            Object nonce = claims.getClaim("nonce");
            if (nonce == null || !expectedNonce.equals(String.valueOf(nonce))) {
                throw new ProviderException("id_token 的 nonce 不匹配，疑似重放");
            }
        }
        if (claims.getSubject() == null || claims.getSubject().isBlank()) {
            throw new ProviderException("id_token 缺少 sub 声明，无法确定上游主体");
        }
    }

    /** 去掉末尾斜杠后比较，兼容上游 discovery 里 issuer 带/不带斜杠的差异。 */
    public static String normalizeIssuer(String issuer) {
        String trimmed = issuer.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    private JWSVerifier verifierFor(JWSAlgorithm algorithm, JWK key, String clientSecret) throws JOSEException {
        String name = algorithm.getName();
        if (name.startsWith("RS") || name.startsWith("PS")) {
            if (!(key instanceof RSAKey rsaKey)) {
                throw new ProviderException("上游 JWKS 中没有可用于 " + name + " 的 RSA 公钥");
            }
            return new RSASSAVerifier(rsaKey.toRSAPublicKey());
        }
        if (name.startsWith("ES")) {
            if (!(key instanceof ECKey ecKey)) {
                throw new ProviderException("上游 JWKS 中没有可用于 " + name + " 的 EC 公钥");
            }
            return new ECDSAVerifier(ecKey.toECPublicKey());
        }
        if (name.startsWith("HS")) {
            if (clientSecret == null || clientSecret.isBlank()) {
                throw new ProviderException("上游 id_token 使用对称算法 " + name
                        + " 签名，需要配置 clientSecret 才能验签");
            }
            byte[] secret = clientSecret.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            // RFC 7518 3.2：HMAC 密钥长度不得小于对应摘要算法的输出长度
            int minBits = switch (name) {
                case "HS384" -> 384;
                case "HS512" -> 512;
                default -> 256;
            };
            if (secret.length * 8 < minBits) {
                throw new ProviderException("clientSecret 太短，无法满足 " + name
                        + " 的最小密钥长度要求（至少 " + minBits + " 位）");
            }
            return new MACVerifier(secret);
        }
        throw new ProviderException("不支持的 id_token 签名算法: " + name
                + "（仅支持 RS*/PS*/ES*/HS*，alg=none 与 EdDSA 一律拒绝）");
    }

    private JWK selectKey(String jwksUri, String clientSecret, JWSHeader header, JWSAlgorithm algorithm) {
        String name = algorithm.getName();
        if (name.startsWith("HS")) {
            // 对称算法用 client_secret 验签，JWKS 里没有对应密钥，密钥校验交给 verifierFor
            return null;
        }
        JWKSet jwkSet = loadJwks(jwksUri);
        String kid = header.getKeyID();
        List<JWK> candidates = jwkSet.getKeys();
        if (kid != null && !kid.isBlank()) {
            JWK match = jwkSet.getKeyByKeyId(kid);
            if (match == null) {
                // 上游刚轮换过密钥而缓存未失效时强制刷新一次
                cache.evict(jwksCacheKey(jwksUri));
                match = loadJwks(jwksUri).getKeyByKeyId(kid);
            }
            if (match == null) {
                throw new ProviderException("上游 JWKS 中找不到 kid=" + kid + " 对应的公钥，"
                        + "可能上游刚完成密钥轮换或 JWKS 地址配置有误");
            }
            return match.toPublicJWK();
        }
        String expectedKty = name.startsWith("ES") ? "EC" : "RSA";
        for (JWK candidate : candidates) {
            boolean sigUse = candidate.getKeyUse() == null || KeyUse.SIGNATURE.equals(candidate.getKeyUse());
            if (sigUse && expectedKty.equals(candidate.getKeyType().getValue())) {
                return candidate.toPublicJWK();
            }
        }
        throw new ProviderException("上游 JWKS 中没有 " + expectedKty + " 签名公钥，无法校验 id_token");
    }

    private JWKSet loadJwks(String jwksUri) {
        if (jwksUri == null || jwksUri.isBlank()) {
            throw new ProviderException("上游未提供 jwks_uri，无法校验 id_token 签名");
        }
        return cache.get(jwksCacheKey(jwksUri), JWKS_TTL, () -> {
            FederationHttpResponse response = httpClient.get(jwksUri.trim(),
                    FederationHttpClient.userAgentHeader(null), false);
            if (!response.is2xx()) {
                throw new ProviderException("拉取上游 JWKS 失败", response.status(), response.snippet(),
                        response.endpoint());
            }
            try {
                JWKSet parsed = JWKSet.parse(response.body());
                if (parsed.getKeys().isEmpty()) {
                    throw new ProviderException("上游 JWKS 为空，无法校验 id_token 签名");
                }
                return parsed;
            } catch (ParseException e) {
                throw new ProviderException("上游 JWKS 解析失败: " + e.getMessage(), e);
            }
        });
    }

    private String jwksCacheKey(String jwksUri) {
        return "jwks:" + com.nexusiam.common.util.CodecUtils.sha256Hex(jwksUri.trim());
    }

    /** 把 JWTClaimsSet 转成普通 Map，供 attribute_mapping 取值。 */
    public static Map<String, Object> toMap(JWTClaimsSet claims) {
        return claims == null ? Map.of() : claims.getClaims();
    }
}
