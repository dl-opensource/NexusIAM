package com.nexusiam.crypto;

import com.nexusiam.common.util.CodecUtils;
import lombok.RequiredArgsConstructor;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Security;
import java.util.Arrays;
import java.util.Locale;
import java.util.Set;

/**
 * 口令哈希。新口令只产出 bcrypt（默认）、argon2 与国密 SM3-PBKDF2，
 * 存储格式统一为 {算法}${参数}${盐}${哈希}，便于历史数据平滑升级。
 *
 * <p>另支持六种<b>只校验、不签发</b>的存量算法（{@link #LEGACY_ALGORITHMS}），用于迁入外部
 * 身份平台的口令库：哈希与外部盐一并落库，算法与盐写在 nxi_credential 的 algorithm / salt 两列，
 * 首次登录校验通过后由登录流程重算为当前首选算法。这些算法强度远低于 bcrypt/argon2，
 * 因此 {@link #hash(String, String)} 一律拒绝签发，避免 password-algorithm 配为 plain
 * 时全库口令明文落盘。</p>
 */
@Component
@RequiredArgsConstructor
public class PasswordHasher {

    public static final String ALG_BCRYPT = "bcrypt";
    public static final String ALG_ARGON2 = "argon2";
    public static final String ALG_SM3 = "sm3-pbkdf2";

    public static final String ALG_MD5_USER_SALT = "md5-user-salt";
    public static final String ALG_SHA256_SALT = "sha256-salt";
    public static final String ALG_SHA512_SALT = "sha512-salt";
    public static final String ALG_PBKDF2_SALT = "pbkdf2-salt";
    public static final String ALG_PBKDF2_DJANGO = "pbkdf2-django";
    public static final String ALG_PLAIN = "plain";

    /** 存量算法：只能校验迁入的旧哈希，不能用于签发新口令。 */
    public static final Set<String> LEGACY_ALGORITHMS = Set.of(
            ALG_MD5_USER_SALT, ALG_SHA256_SALT, ALG_SHA512_SALT,
            ALG_PBKDF2_SALT, ALG_PBKDF2_DJANGO, ALG_PLAIN);

    private static final int SM3_ITERATIONS = 20000;
    private static final int SM3_SALT_LENGTH = 16;
    private static final int SM3_KEY_LENGTH = 32;

    /** 外部 IdP 的 PBKDF2 参数：27500 轮 / 64 字节。迁移必须逐位一致，不得按本地策略修改。 */
    private static final int LEGACY_PBKDF2_ITERATIONS = 27500;
    private static final int LEGACY_PBKDF2_KEY_LENGTH = 64;
    private static final int SHA256_LENGTH = 32;

    private final BCryptPasswordEncoder bcrypt = new BCryptPasswordEncoder(10);
    private final Argon2PasswordEncoder argon2 = Argon2PasswordEncoder
            .defaultsForSpringSecurity_v5_8();

    // HmacSM3 只有 BouncyCastle 提供，此处自行注册，不依赖其它 Bean 的初始化顺序。
    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public String hash(String rawPassword) {
        return hash(rawPassword, ALG_BCRYPT);
    }

    public String hash(String rawPassword, String algorithm) {
        String normalized = algorithm == null ? ALG_BCRYPT : algorithm.toLowerCase(Locale.ROOT);
        if (LEGACY_ALGORITHMS.contains(normalized)) {
            throw new IllegalArgumentException("存量算法只能校验迁入口令，不能用于签发新口令: " + normalized);
        }
        return switch (normalized) {
            case ALG_ARGON2 -> argon2.encode(rawPassword);
            case ALG_SM3 -> sm3Pbkdf2(rawPassword);
            default -> bcrypt.encode(rawPassword);
        };
    }

    public boolean matches(String rawPassword, String storedHash) {
        return matches(rawPassword, storedHash, null, null);
    }

    /**
     * 校验口令。{@code algorithm} / {@code salt} 取自 nxi_credential 的同名两列：
     * 存量算法的哈希本身不带算法前缀（仅为 hex 或 base64 串），缺少这两列无法确定计算方式。
     * 自有三种算法与 {@code pbkdf2_sha256} 格式自带前缀，两列为空也能校验。
     */
    public boolean matches(String rawPassword, String storedHash, String algorithm, String salt) {
        if (rawPassword == null || storedHash == null || storedHash.isBlank()) {
            return false;
        }
        String declared = algorithm == null ? "" : algorithm.trim().toLowerCase(Locale.ROOT);
        if (LEGACY_ALGORITHMS.contains(declared)) {
            return legacyMatches(rawPassword, storedHash, declared, salt);
        }
        if (storedHash.startsWith("$2a$") || storedHash.startsWith("$2b$") || storedHash.startsWith("$2y$")) {
            return bcrypt.matches(rawPassword, storedHash);
        }
        if (storedHash.startsWith("$argon2")) {
            return argon2.matches(rawPassword, storedHash);
        }
        if (storedHash.startsWith(ALG_SM3 + "$")) {
            return sm3Matches(rawPassword, storedHash);
        }
        if (storedHash.startsWith("pbkdf2_sha256$")) {
            return djangoMatches(rawPassword, storedHash);
        }
        return false;
    }

    public String algorithmOf(String storedHash) {
        if (storedHash == null) {
            return ALG_BCRYPT;
        }
        if (storedHash.startsWith("$argon2")) {
            return ALG_ARGON2;
        }
        if (storedHash.startsWith(ALG_SM3 + "$")) {
            return ALG_SM3;
        }
        return ALG_BCRYPT;
    }

    public boolean isLegacy(String algorithm) {
        return algorithm != null && LEGACY_ALGORITHMS.contains(algorithm.trim().toLowerCase(Locale.ROOT));
    }

    public boolean needsUpgrade(String storedHash, String preferredAlgorithm) {
        return needsUpgrade(storedHash, null, preferredAlgorithm);
    }

    /**
     * 存量算法一律需要升级：其哈希不带前缀，{@link #algorithmOf} 会将其判定为 bcrypt，
     * 因此此处必须先读声明的算法列，否则迁入的弱哈希不会被重算。
     */
    public boolean needsUpgrade(String storedHash, String declaredAlgorithm, String preferredAlgorithm) {
        String current = isLegacy(declaredAlgorithm)
                ? declaredAlgorithm.trim().toLowerCase(Locale.ROOT)
                : algorithmOf(storedHash);
        return !current.equalsIgnoreCase(preferredAlgorithm);
    }

    public PasswordEncoder springEncoder() {
        return new PasswordEncoder() {
            @Override
            public String encode(CharSequence rawPassword) {
                return hash(rawPassword.toString());
            }

            @Override
            public boolean matches(CharSequence rawPassword, String encodedPassword) {
                return PasswordHasher.this.matches(rawPassword.toString(), encodedPassword);
            }
        };
    }

    private boolean legacyMatches(String rawPassword, String storedHash, String algorithm, String salt) {
        return switch (algorithm) {
            case ALG_PLAIN -> CodecUtils.constantTimeEquals(rawPassword, storedHash);
            case ALG_MD5_USER_SALT -> digestSaltMatches("MD5", rawPassword, storedHash, salt);
            case ALG_SHA256_SALT -> digestSaltMatches("SHA-256", rawPassword, storedHash, salt);
            case ALG_SHA512_SALT -> digestSaltMatches("SHA-512", rawPassword, storedHash, salt);
            case ALG_PBKDF2_SALT -> legacyPbkdf2Matches(rawPassword, storedHash, salt);
            case ALG_PBKDF2_DJANGO -> djangoMatches(rawPassword, storedHash);
            default -> false;
        };
    }

    /** 存量系统常见形态 {@code H(H(口令) + 盐)}；无盐时为 {@code H(口令)}。 */
    private boolean digestSaltMatches(String jcaAlgorithm, String rawPassword, String storedHash, String salt) {
        String inner = hexDigest(jcaAlgorithm, rawPassword);
        boolean unsalted = salt == null || salt.isEmpty();
        String expected = unsalted ? inner : hexDigest(jcaAlgorithm, inner + salt);
        if (hexEquals(storedHash, expected)) {
            return true;
        }
        // 兼容另一种常见形态：无盐时对已哈希过一次的口令再哈希
        return unsalted && hexEquals(storedHash, hexDigest(jcaAlgorithm, inner));
    }

    private boolean legacyPbkdf2Matches(String rawPassword, String storedHash, String salt) {
        if (salt == null || salt.isEmpty()) {
            return false;
        }
        byte[] saltBytes;
        try {
            saltBytes = CodecUtils.base64Decode(salt);
        } catch (RuntimeException e) {
            return false;
        }
        byte[] derived = pbkdf2(utf8(rawPassword), saltBytes, LEGACY_PBKDF2_ITERATIONS, LEGACY_PBKDF2_KEY_LENGTH,
                "HmacSHA256", SHA256_LENGTH, null);
        return CodecUtils.constantTimeEquals(storedHash.trim(), CodecUtils.base64Encode(derived));
    }

    /** 自带算法前缀的存量形态：{@code pbkdf2_sha256$迭代数$盐$base64哈希}，盐为原文而非 base64。 */
    private boolean djangoMatches(String rawPassword, String storedHash) {
        String[] parts = storedHash.split("\\$");
        if (parts.length != 4 || !"pbkdf2_sha256".equals(parts[0])) {
            return false;
        }
        int iterations;
        try {
            iterations = Integer.parseInt(parts[1]);
        } catch (NumberFormatException e) {
            return false;
        }
        if (iterations <= 0) {
            return false;
        }
        byte[] derived = pbkdf2(utf8(rawPassword), utf8(parts[2]), iterations, SHA256_LENGTH,
                "HmacSHA256", SHA256_LENGTH, null);
        return CodecUtils.constantTimeEquals(parts[3], CodecUtils.base64Encode(derived));
    }

    private String sm3Pbkdf2(String password) {
        byte[] salt = CodecUtils.randomBytes(SM3_SALT_LENGTH);
        byte[] derived = pbkdf2Sm3(password.toCharArray(), salt, SM3_ITERATIONS, SM3_KEY_LENGTH);
        return ALG_SM3 + "$" + SM3_ITERATIONS + "$"
                + CodecUtils.base64Encode(salt) + "$" + CodecUtils.base64Encode(derived);
    }

    private boolean sm3Matches(String password, String stored) {
        String[] parts = stored.split("\\$");
        if (parts.length != 4) {
            return false;
        }
        int iterations = Integer.parseInt(parts[1]);
        byte[] salt = CodecUtils.base64Decode(parts[2]);
        byte[] expected = CodecUtils.base64Decode(parts[3]);
        byte[] actual = pbkdf2Sm3(password.toCharArray(), salt, iterations, expected.length);
        return MessageDigest.isEqual(expected, actual);
    }

    /** 以 SM3 作为 PRF 的 PBKDF2 实现（国密合规口令派生）。 */
    private byte[] pbkdf2Sm3(char[] password, byte[] salt, int iterations, int keyLength) {
        return pbkdf2(utf8(new String(password)), salt, iterations, keyLength,
                "HmacSM3", 32, BouncyCastleProvider.PROVIDER_NAME);
    }

    /**
     * 手写 PBKDF2 而不用 JCE 的 {@code PBKDF2WithHmacSHA256}：SunJCE 的 PBEKeySpec 只取每个
     * char 的低 8 位，非 ASCII 口令的结果与按 UTF-8 取字节的外部实现不一致，迁移时中文口令
     * 会全部校验失败。这里统一按 UTF-8 取字节。
     */
    private byte[] pbkdf2(byte[] passwordBytes, byte[] salt, int iterations, int keyLength,
                          String macAlgorithm, int digestLength, String provider) {
        try {
            Mac mac = provider == null
                    ? Mac.getInstance(macAlgorithm)
                    : Mac.getInstance(macAlgorithm, provider);
            mac.init(new SecretKeySpec(passwordBytes, macAlgorithm));
            int blocks = (int) Math.ceil(keyLength / (double) digestLength);
            byte[] result = new byte[blocks * digestLength];
            for (int block = 1; block <= blocks; block++) {
                byte[] input = new byte[salt.length + 4];
                System.arraycopy(salt, 0, input, 0, salt.length);
                input[salt.length] = (byte) (block >> 24);
                input[salt.length + 1] = (byte) (block >> 16);
                input[salt.length + 2] = (byte) (block >> 8);
                input[salt.length + 3] = (byte) block;
                byte[] u = mac.doFinal(input);
                byte[] t = u.clone();
                for (int i = 1; i < iterations; i++) {
                    u = mac.doFinal(u);
                    for (int j = 0; j < t.length; j++) {
                        t[j] ^= u[j];
                    }
                }
                System.arraycopy(t, 0, result, (block - 1) * digestLength, digestLength);
            }
            Arrays.fill(passwordBytes, (byte) 0);
            return keyLength == result.length ? result : Arrays.copyOf(result, keyLength);
        } catch (Exception e) {
            throw new IllegalStateException(macAlgorithm + "-PBKDF2 derivation failed", e);
        }
    }

    private static byte[] utf8(String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    private static String hexDigest(String jcaAlgorithm, String value) {
        try {
            return CodecUtils.hex(MessageDigest.getInstance(jcaAlgorithm).digest(utf8(value)));
        } catch (Exception e) {
            throw new IllegalStateException(jcaAlgorithm + " unavailable", e);
        }
    }

    /** 迁移过来的 hex 大小写不一，归一后按常量时间比对。 */
    private static boolean hexEquals(String stored, String computed) {
        return CodecUtils.constantTimeEquals(stored.trim().toLowerCase(Locale.ROOT), computed);
    }
}