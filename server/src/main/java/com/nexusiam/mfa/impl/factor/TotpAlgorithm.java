package com.nexusiam.mfa.impl.factor;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.Provider;
import java.security.Security;

/**
 * RFC 6238 TOTP 实现。不依赖任何第三方 OTP 库，
 * 因此可以把国密 SM3 作为 HMAC 摘要算法（HmacSM3）。
 */
public final class TotpAlgorithm {

    public static final String ALG_SHA1 = "HmacSHA1";
    public static final String ALG_SHA256 = "HmacSHA256";
    public static final String ALG_SHA512 = "HmacSHA512";
    public static final String ALG_SM3 = "HmacSM3";

    private TotpAlgorithm() {
    }

    /** 生成随机 Base32 密钥。 */
    public static String generateSecret(int bytes) {
        int len = bytes <= 0 ? 20 : bytes;
        return CodecUtils.base32Encode(CodecUtils.randomBytes(len));
    }

    public static String generate(String base32Secret, String algorithm, int digits, int period, long timeMillis) {
        long counter = counter(timeMillis, period);
        return generateForCounter(base32Secret, algorithm, digits, counter);
    }

    public static String generateForCounter(String base32Secret, String algorithm, int digits, long counter) {
        byte[] key = decodeSecret(base32Secret);
        byte[] hash = hmac(algorithm, key, ByteBuffer.allocate(8).putLong(counter).array());
        int offset = hash[hash.length - 1] & 0x0F;
        int binary = ((hash[offset] & 0x7F) << 24)
                | ((hash[offset + 1] & 0xFF) << 16)
                | ((hash[offset + 2] & 0xFF) << 8)
                | (hash[offset + 3] & 0xFF);
        int mod = (int) Math.pow(10, normalizeDigits(digits));
        return pad(binary % mod, normalizeDigits(digits));
    }

    /**
     * 在 ±window 个时间步长内校验验证码。
     *
     * @return 命中的 counter，未命中返回 -1
     */
    public static long verify(String base32Secret, String algorithm, int digits, int period,
                              int window, String code, long timeMillis) {
        if (code == null || code.isBlank()) {
            return -1L;
        }
        String candidate = code.trim();
        if (!candidate.chars().allMatch(Character::isDigit)) {
            return -1L;
        }
        int tolerance = Math.max(window, 0);
        long base = counter(timeMillis, period);
        for (int i = -tolerance; i <= tolerance; i++) {
            long counter = base + i;
            if (counter < 0) {
                continue;
            }
            String expected = generateForCounter(base32Secret, algorithm, digits, counter);
            if (CodecUtils.constantTimeEquals(expected, candidate)) {
                return counter;
            }
        }
        return -1L;
    }

    public static long counter(long timeMillis, int period) {
        int step = period <= 0 ? 30 : period;
        return Math.floorDiv(timeMillis, 1000L * step);
    }

    /** otpauth:// URI，供二维码与手动录入使用。 */
    public static String otpAuthUri(String issuer, String accountName, String base32Secret,
                                    String algorithm, int digits, int period) {
        StringBuilder sb = new StringBuilder("otpauth://totp/");
        sb.append(urlEncode(issuer == null ? "NexusIAM" : issuer)).append(':')
                .append(urlEncode(accountName == null ? "user" : accountName));
        sb.append("?secret=").append(base32Secret);
        sb.append("&issuer=").append(urlEncode(issuer == null ? "NexusIAM" : issuer));
        sb.append("&algorithm=").append(algorithm.replace("Hmac", "").toUpperCase());
        sb.append("&digits=").append(normalizeDigits(digits));
        sb.append("&period=").append(period <= 0 ? 30 : period);
        return sb.toString();
    }

    private static int normalizeDigits(int digits) {
        return digits == 8 ? 8 : 6;
    }

    private static String pad(int value, int digits) {
        String raw = Integer.toString(value);
        return raw.length() >= digits ? raw : "0".repeat(digits - raw.length()) + raw;
    }

    private static byte[] decodeSecret(String base32Secret) {
        if (base32Secret == null || base32Secret.isBlank()) {
            throw new BizException(ErrorCode.MFA_FAILED, "TOTP 密钥为空");
        }
        try {
            return CodecUtils.base32Decode(base32Secret);
        } catch (Exception e) {
            throw new BizException(ErrorCode.MFA_FAILED, "TOTP 密钥格式非法");
        }
    }

    private static byte[] hmac(String algorithm, byte[] key, byte[] data) {
        String alg = normalizeAlgorithm(algorithm);
        try {
            ensureProvider(alg);
            Mac mac = Mac.getInstance(alg);
            mac.init(new SecretKeySpec(key, alg));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new BizException(ErrorCode.MFA_FAILED, "TOTP 计算失败: " + e.getMessage(), e);
        }
    }

    public static String normalizeAlgorithm(String algorithm) {
        if (algorithm == null || algorithm.isBlank()) {
            return ALG_SHA1;
        }
        String upper = algorithm.trim().toUpperCase();
        return switch (upper) {
            case "SHA1", "HMACSHA1", "HMAC-SHA1" -> ALG_SHA1;
            case "SHA256", "HMACSHA256", "HMAC-SHA256" -> ALG_SHA256;
            case "SHA512", "HMACSHA512", "HMAC-SHA512" -> ALG_SHA512;
            case "SM3", "HMACSM3", "HMAC-SM3" -> ALG_SM3;
            default -> upper.startsWith("HMAC") ? upper : "Hmac" + upper;
        };
    }

    private static void ensureProvider(String algorithm) {
        if (!ALG_SM3.equals(algorithm)) {
            return;
        }
        Provider provider = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME);
        if (provider == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private static String urlEncode(String value) {
        return java.net.URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
