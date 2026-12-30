package com.nexusiam.nhi.support;

import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.crypto.SmCryptoService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * 机器凭证用的 JWS 解析与验签。
 *
 * <p>不复用 Spring Authorization Server 的 {@code NimbusJwtDecoder}：那套解码器绑定
 * 平台自己的 JWKS，而这里要验的是"客户端用自己的私钥签的断言"（RFC 7523 jwt-bearer），
 * 密钥来自 nxi_service_account / nxi_agent 的 public_key_pem 或客户端密钥，
 * 每个主体的验签材料都不同，必须逐主体解析。</p>
 *
 * <p>安全红线：{@code alg=none} 与缺失 alg 一律拒收；验签算法必须与调用方提供的
 * 密钥材料匹配（HMAC 断言不接受公钥、非对称断言不接受共享密钥），
 * 否则经典的"把 RS256 换成 HS256 再用公钥当密钥"降级攻击就能伪造任意主体。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class NhiJwtVerifier {

    private static final String ALG_NONE = "NONE";

    private final SmCryptoService smCryptoService;

    /**
     * 解析结果。{@code signingInput} 是 {@code base64url(header).base64url(payload)} 原文，
     * 验签必须用它而不是重新序列化后的 JSON —— 键序与空白差异会让摘要对不上。
     */
    public record ParsedJwt(Map<String, Object> header,
                            Map<String, Object> claims,
                            String signingInput,
                            byte[] signature,
                            String algorithm,
                            String keyId) {

        public String stringClaim(String name) {
            Object value = claims.get(name);
            return value == null ? null : String.valueOf(value);
        }

        public Long longClaim(String name) {
            return switch (claims.get(name)) {
                case Number number -> number.longValue();
                case String text -> parseLong(text);
                default -> null;
            };
        }

        /** JWT 的 NumericDate 是秒级时间戳。 */
        public Instant instantClaim(String name) {
            Long seconds = longClaim(name);
            return seconds == null ? null : Instant.ofEpochSecond(seconds);
        }

        public List<String> stringListClaim(String name) {
            List<String> result = new ArrayList<>();
            switch (claims.get(name)) {
                case List<?> list -> list.forEach(item -> {
                    if (item != null) {
                        result.add(String.valueOf(item));
                    }
                });
                case String text -> {
                    if (!text.isBlank()) {
                        result.add(text.trim());
                    }
                }
                default -> {
                }
            }
            return result;
        }

        private static Long parseLong(String text) {
            try {
                return text == null || text.isBlank() ? null : Long.parseLong(text.trim());
            } catch (NumberFormatException e) {
                return null;
            }
        }
    }

    /**
     * 验签材料。四种形态互斥，构造方法保证不会同时带上 HMAC 密钥与公钥，
     * 从类型上阻止算法降级攻击。
     */
    public record VerificationKey(byte[] hmacSecret, PublicKey publicKey, String keyType) {

        public static final String TYPE_HMAC = "HMAC";
        public static final String TYPE_RSA = "RSA";
        public static final String TYPE_EC = "EC";
        public static final String TYPE_SM2 = "SM2";

        public static VerificationKey hmac(byte[] secret) {
            return new VerificationKey(secret == null ? null : secret.clone(), null, TYPE_HMAC);
        }

        public static VerificationKey publicKey(PublicKey key, String keyType) {
            return new VerificationKey(null, key, keyType);
        }
    }

    /**
     * 只做结构解析与 alg 白名单检查，不验签。
     * 调用方需要先读 claims 找到主体，才能取到对应的验签材料。
     *
     * @return 结构非法（不是三段式、alg 缺失或为 none、JSON 解析失败）时返回 empty
     */
    public Optional<ParsedJwt> parse(String compact) {
        if (compact == null || compact.isBlank()) {
            return Optional.empty();
        }
        String token = compact.trim();
        int first = token.indexOf('.');
        int last = token.lastIndexOf('.');
        if (first <= 0 || last <= first || last == token.length() - 1) {
            return Optional.empty();
        }
        try {
            Map<String, Object> header = JsonUtils.toMap(new String(
                    CodecUtils.base64UrlDecode(token.substring(0, first)), StandardCharsets.UTF_8));
            Map<String, Object> claims = JsonUtils.toMap(new String(
                    CodecUtils.base64UrlDecode(token.substring(first + 1, last)), StandardCharsets.UTF_8));
            if (header.isEmpty() || claims.isEmpty()) {
                return Optional.empty();
            }
            Object rawAlgorithm = header.get("alg");
            if (!(rawAlgorithm instanceof String algorithm) || algorithm.isBlank()) {
                log.debug("拒绝缺少 alg 的 JWT 断言");
                return Optional.empty();
            }
            String normalized = algorithm.trim().toUpperCase();
            if (ALG_NONE.equals(normalized)) {
                // 未签名断言等于任何人都能自称任意主体，无条件拒收
                log.warn("拒绝 alg=none 的 JWT 断言");
                return Optional.empty();
            }
            byte[] signature = CodecUtils.base64UrlDecode(token.substring(last + 1));
            if (signature.length == 0) {
                return Optional.empty();
            }
            Object rawKeyId = header.get("kid");
            return Optional.of(new ParsedJwt(header, claims, token.substring(0, last), signature,
                    normalized, rawKeyId == null ? null : String.valueOf(rawKeyId)));
        } catch (Exception e) {
            log.debug("JWT 断言结构解析失败: {}", e.getMessage());
            return Optional.empty();
        }
    }

    /** 校验签名。任何异常都按验签失败处理，绝不把密码学细节抛给调用方。 */
    public boolean verifySignature(ParsedJwt jwt, VerificationKey key) {
        if (jwt == null || key == null) {
            return false;
        }
        try {
            if (jwt.algorithm().startsWith("HS")) {
                return verifyHmac(jwt, key);
            }
            if (key.publicKey() == null) {
                log.debug("非对称断言缺少公钥材料: alg={}", jwt.algorithm());
                return false;
            }
            if (jwt.algorithm().startsWith("RS")) {
                return verifyJca(jwt, key, rsaAlgorithm(jwt.algorithm()), null);
            }
            if (jwt.algorithm().startsWith("PS")) {
                return verifyJca(jwt, key, "RSASSA-PSS", pssSpec(jwt.algorithm()));
            }
            if (jwt.algorithm().startsWith("ES")) {
                return verifyJca(jwt, key, ecAlgorithm(jwt.algorithm()), null, true);
            }
            if ("SM2".equals(jwt.algorithm()) || "SM3WITHSM2".equals(jwt.algorithm())) {
                // SmCryptoService 收 Base64 的 DER 签名，JWS 里是 base64url，转一次编码即可
                return smCryptoService.verify(key.publicKey(), jwt.signingInput(),
                        CodecUtils.base64Encode(jwt.signature()));
            }
            log.debug("不支持的断言签名算法: {}", jwt.algorithm());
            return false;
        } catch (Exception e) {
            log.debug("JWT 验签异常: alg={}, err={}", jwt.algorithm(), e.getMessage());
            return false;
        }
    }

    /** 时间声明校验：exp 必须存在且未过，nbf 若存在必须已到。允许的时钟偏移由调用方给定。 */
    public boolean isTimeValid(ParsedJwt jwt, long skewSeconds) {
        if (jwt == null) {
            return false;
        }
        Instant now = Instant.now();
        Instant expiresAt = jwt.instantClaim("exp");
        if (expiresAt == null) {
            // 没有过期时间的断言一旦泄露就永久有效，直接拒收
            return false;
        }
        if (now.isAfter(expiresAt.plusSeconds(skewSeconds))) {
            return false;
        }
        Instant notBefore = jwt.instantClaim("nbf");
        return notBefore == null || !now.isBefore(notBefore.minusSeconds(skewSeconds));
    }

    private boolean verifyHmac(ParsedJwt jwt, VerificationKey key) throws Exception {
        if (key.hmacSecret() == null) {
            log.debug("HMAC 断言缺少共享密钥: alg={}", jwt.algorithm());
            return false;
        }
        String jca = switch (jwt.algorithm()) {
            case "HS256" -> "HmacSHA256";
            case "HS384" -> "HmacSHA384";
            case "HS512" -> "HmacSHA512";
            default -> null;
        };
        if (jca == null) {
            log.debug("不支持的 HMAC 算法: {}", jwt.algorithm());
            return false;
        }
        Mac mac = Mac.getInstance(jca);
        mac.init(new SecretKeySpec(key.hmacSecret(), jca));
        return MessageDigest.isEqual(mac.doFinal(jwt.signingInput().getBytes(StandardCharsets.UTF_8)),
                jwt.signature());
    }

    private boolean verifyJca(ParsedJwt jwt, VerificationKey key, String jcaAlgorithm,
                              PSSParameterSpec pssSpec) throws Exception {
        return verifyJca(jwt, key, jcaAlgorithm, pssSpec, false);
    }

    private boolean verifyJca(ParsedJwt jwt, VerificationKey key, String jcaAlgorithm,
                              PSSParameterSpec pssSpec, boolean ecdsa) throws Exception {
        if (jcaAlgorithm == null) {
            log.debug("不支持的断言签名算法: {}", jwt.algorithm());
            return false;
        }
        Signature signature = Signature.getInstance(jcaAlgorithm);
        if (pssSpec != null) {
            signature.setParameter(pssSpec);
        }
        signature.initVerify(key.publicKey());
        signature.update(jwt.signingInput().getBytes(StandardCharsets.UTF_8));
        // JWS 的 ECDSA 签名是 R||S 裸拼接，JCA 要的是 DER SEQUENCE，必须转换
        return signature.verify(ecdsa ? ecdsaJoseToDer(jwt.signature()) : jwt.signature());
    }

    private static String rsaAlgorithm(String alg) {
        return switch (alg) {
            case "RS256" -> "SHA256withRSA";
            case "RS384" -> "SHA384withRSA";
            case "RS512" -> "SHA512withRSA";
            default -> null;
        };
    }

    private static String ecAlgorithm(String alg) {
        return switch (alg) {
            case "ES256" -> "SHA256withECDSA";
            case "ES384" -> "SHA384withECDSA";
            case "ES512" -> "SHA512withECDSA";
            default -> null;
        };
    }

    private static PSSParameterSpec pssSpec(String alg) {
        return switch (alg) {
            case "PS256" -> new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);
            case "PS384" -> new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1);
            case "PS512" -> new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1);
            default -> null;
        };
    }

    /** 把 JWS 的 R||S 裸签名编码为 JCA 需要的 DER {@code SEQUENCE{INTEGER r, INTEGER s}}。 */
    static byte[] ecdsaJoseToDer(byte[] joseSignature) {
        if (joseSignature == null || joseSignature.length % 2 != 0 || joseSignature.length == 0) {
            throw new IllegalArgumentException("非法的 ECDSA 签名长度");
        }
        int half = joseSignature.length / 2;
        byte[] r = derInteger(Arrays.copyOfRange(joseSignature, 0, half));
        byte[] s = derInteger(Arrays.copyOfRange(joseSignature, half, joseSignature.length));
        int contentLength = 2 + r.length + 2 + s.length;
        boolean longForm = contentLength >= 0x80;
        byte[] der = new byte[contentLength + (longForm ? 3 : 2)];
        int index = 0;
        der[index++] = 0x30;
        if (longForm) {
            der[index++] = (byte) 0x81;
        }
        der[index++] = (byte) contentLength;
        der[index++] = 0x02;
        der[index++] = (byte) r.length;
        System.arraycopy(r, 0, der, index, r.length);
        index += r.length;
        der[index++] = 0x02;
        der[index++] = (byte) s.length;
        System.arraycopy(s, 0, der, index, s.length);
        return der;
    }

    /** 去掉冗余前导零；最高位为 1 时补 0x00，否则 DER INTEGER 会被解析为负数。 */
    private static byte[] derInteger(byte[] value) {
        int start = 0;
        while (start < value.length - 1 && value[start] == 0) {
            start++;
        }
        int length = value.length - start;
        boolean needPadding = (value[start] & 0x80) != 0;
        byte[] result = new byte[length + (needPadding ? 1 : 0)];
        if (needPadding) {
            result[0] = 0x00;
        }
        System.arraycopy(value, start, result, needPadding ? 1 : 0, length);
        return result;
    }
}
