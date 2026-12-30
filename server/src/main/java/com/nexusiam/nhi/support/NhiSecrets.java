package com.nexusiam.nhi.support;

import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.crypto.SmCryptoService;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * NHI 凭证的生成与摘要工具。
 *
 * <p>API Key 采用"公开标识 + 机密尾段"的两段式：{@code nxi_ak_<12hex>.<40位随机>}。
 * 这样设计的收益是认证时可以先用公开标识命中唯一索引再比摘要，
 * 不必为了找到候选行而扫全表哈希；同时泄露日志里的公开标识也不足以伪造凭证。</p>
 *
 * <p>摘要算法可选 SHA-256（默认）/ SHA-512 / SM3。API Key 本身是高熵随机串，
 * 不需要 bcrypt 这类慢哈希 —— 慢哈希在这里只会把每次机器认证的开销放大到不可接受。</p>
 */
public final class NhiSecrets {

    /** 结构化 API Key 的公开标识前缀，同时兼容 {@code nxi_} 家族的其它凭证 */
    public static final String API_KEY_ID_PREFIX = "nxi_ak_";
    public static final String SERVICE_ACCOUNT_PREFIX = "nxi_sa_";
    public static final String AGENT_ID_PREFIX = "nxi_ag_";
    public static final String DELEGATION_ID_PREFIX = "nxi_dlg_";

    /** 明文 Key 中公开标识与机密尾段的分隔符 */
    public static final char KEY_SEPARATOR = '.';

    /** nxi_api_key.secret_prefix 列宽 16 */
    public static final int SECRET_PREFIX_LENGTH = 16;

    private static final int API_KEY_ID_RANDOM_LENGTH = 12;
    private static final int API_KEY_SECRET_LENGTH = 40;
    private static final int CLIENT_ID_RANDOM_LENGTH = 20;
    private static final int CLIENT_SECRET_LENGTH = 48;
    private static final int AGENT_ID_RANDOM_LENGTH = 12;

    private static final String HEX_LOWER = "0123456789abcdef";

    private NhiSecrets() {
    }

    // ============================== 生成 ==============================

    public static String newApiKeyId() {
        return API_KEY_ID_PREFIX + randomHex(API_KEY_ID_RANDOM_LENGTH);
    }

    public static String newApiKeySecret() {
        return CodecUtils.randomToken(API_KEY_SECRET_LENGTH);
    }

    /** 拼装下发给调用方的完整明文 Key。这是明文唯一一次出现在内存里的时刻。 */
    public static String composeApiKey(String keyId, String secret) {
        return keyId + KEY_SEPARATOR + secret;
    }

    public static String newServiceAccountClientId() {
        return SERVICE_ACCOUNT_PREFIX + randomHex(CLIENT_ID_RANDOM_LENGTH);
    }

    public static String newAgentId() {
        return AGENT_ID_PREFIX + randomHex(AGENT_ID_RANDOM_LENGTH);
    }

    public static String newDelegationId() {
        return DELEGATION_ID_PREFIX + CodecUtils.uuid();
    }

    public static String newClientSecret() {
        return CodecUtils.randomToken(CLIENT_SECRET_LENGTH);
    }

    // ============================== 解析 ==============================

    /** 从完整明文 Key 中取出公开标识；不含分隔符时返回 null（按遗留静态 Key 处理）。 */
    public static String extractKeyId(String rawKey) {
        if (rawKey == null) {
            return null;
        }
        int idx = rawKey.indexOf(KEY_SEPARATOR);
        return idx <= 0 ? null : rawKey.substring(0, idx);
    }

    /** 从完整明文 Key 中取出机密尾段；不含分隔符时返回原值（遗留静态 Key 整串即机密）。 */
    public static String extractSecret(String rawKey) {
        if (rawKey == null) {
            return null;
        }
        int idx = rawKey.indexOf(KEY_SEPARATOR);
        return idx < 0 || idx == rawKey.length() - 1 ? rawKey : rawKey.substring(idx + 1);
    }

    /** 界面识别用的非机密前缀，截断到列宽以内。 */
    public static String secretPrefix(String rawKey) {
        if (rawKey == null || rawKey.isEmpty()) {
            return null;
        }
        return rawKey.length() <= SECRET_PREFIX_LENGTH
                ? rawKey
                : rawKey.substring(0, SECRET_PREFIX_LENGTH);
    }

    /** 结构化 Key 的公开标识是否形如 {@code nxi_ak_...}。 */
    public static boolean isStructuredApiKey(String rawKey) {
        return rawKey != null && rawKey.startsWith(API_KEY_ID_PREFIX) && rawKey.indexOf(KEY_SEPARATOR) > 0;
    }

    // ============================== 摘要 ==============================

    public static String digest(String value, String algorithm) {
        if (value == null) {
            return null;
        }
        String alg = algorithm == null ? NhiConstants.ALG_SHA256 : algorithm.trim().toUpperCase();
        return switch (alg) {
            case NhiConstants.ALG_SM3 -> SM3_HOLDER.INSTANCE.sm3Hex(value);
            case NhiConstants.ALG_SHA512 -> sha512Hex(value);
            default -> CodecUtils.sha256Hex(value);
        };
    }

    /** 归一化算法名，未知取值一律回落 SHA-256，避免脏数据让认证路径抛异常。 */
    public static String normalizeAlgorithm(String algorithm) {
        if (algorithm == null || algorithm.isBlank()) {
            return NhiConstants.ALG_SHA256;
        }
        String upper = algorithm.trim().toUpperCase();
        return switch (upper) {
            case NhiConstants.ALG_SHA512, NhiConstants.ALG_SM3 -> upper;
            default -> NhiConstants.ALG_SHA256;
        };
    }

    public static String sha256Hex(String value) {
        return CodecUtils.sha256Hex(value);
    }

    public static String sha512Hex(String value) {
        try {
            return CodecUtils.hex(MessageDigest.getInstance("SHA-512")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            // SHA-512 是 JDK 必备算法，走到这里说明运行环境已被破坏
            throw new IllegalStateException("SHA-512 unavailable", e);
        }
    }

    /** 参数摘要：审计只存哈希，绝不落原始入参。 */
    public static String argumentDigest(String rawArguments) {
        if (rawArguments == null || rawArguments.isEmpty()) {
            return null;
        }
        return CodecUtils.sha256Hex(rawArguments);
    }

    // ============================== 内部 ==============================

    private static String randomHex(int length) {
        byte[] bytes = CodecUtils.randomBytes((length + 1) / 2);
        StringBuilder sb = new StringBuilder(length);
        for (byte b : bytes) {
            sb.append(HEX_LOWER.charAt((b >> 4) & 0x0F)).append(HEX_LOWER.charAt(b & 0x0F));
        }
        return sb.substring(0, length);
    }

    /**
     * SM3 需要 BouncyCastle，而 {@link SmCryptoService} 是 Spring Bean。
     * 本类是静态工具，用延迟初始化的独立实例承载国密分支：BouncyCastle 的
     * SM3 MessageDigest 是无状态的算法实现，自建实例与注入 Bean 行为一致。
     */
    private static final class SM3_HOLDER {
        private static final SmCryptoService INSTANCE = new SmCryptoService();
    }
}
