package com.nexusiam.app.support;

import com.nexusiam.common.util.CodecUtils;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.LocalDateTime;
import java.time.ZoneId;

/**
 * 客户端密钥的存储与校验，让「轮换宽限期」在 OAuth2 令牌端点上真正生效。
 *
 * <p>{@code ClientSecretAuthenticationProvider} 只拿得到 {@code RegisteredClient.getClientSecret()}
 * 这一个字符串，既没有应用上下文也没有数据库访问，所以宽限期材料必须随密文一起存进那一列：
 * {@code nxi-rot$<当前密钥 sha256>$<上一版 sha256 或 ->$<上一版过期 epochSecond 或 ->}。
 * sha256 十六进制串里不含 {@code $}，用不着转义。</p>
 *
 * <p>不带前缀的存量值（早期 {@code DataBootstrap} 种下的内置客户端用的是标准口令哈希）
 * 原样交给 {@code delegate}，因此换上本编码器不会让任何既有客户端失效。</p>
 *
 * <p>比较一律走 {@link CodecUtils#constantTimeEquals}，避免用密钥长度和命中位置做时序侧信道。</p>
 */
public class AppClientSecretEncoder implements PasswordEncoder {

    private static final String PREFIX = "nxi-rot$";
    private static final String ABSENT = "-";
    private static final int PARTS = 3;

    private final PasswordEncoder delegate;

    public AppClientSecretEncoder(PasswordEncoder delegate) {
        this.delegate = delegate;
    }

    /**
     * 生成写入 {@code oauth2_registered_client.client_secret} 的值。
     *
     * @param plainSecret         当前密钥明文
     * @param previousSha256Hex   上一版密钥的 sha256，无宽限期时传 null
     * @param previousExpireAt    上一版密钥的失效时间，无宽限期时传 null
     */
    public String encodeRotating(String plainSecret, String previousSha256Hex, LocalDateTime previousExpireAt) {
        StringBuilder value = new StringBuilder(PREFIX).append(CodecUtils.sha256Hex(plainSecret)).append('$');
        boolean grace = previousSha256Hex != null && !previousSha256Hex.isBlank() && previousExpireAt != null;
        value.append(grace ? previousSha256Hex : ABSENT).append('$');
        value.append(grace ? previousExpireAt.atZone(ZoneId.systemDefault()).toEpochSecond() : ABSENT);
        return value.toString();
    }

    @Override
    public String encode(CharSequence rawPassword) {
        return delegate.encode(rawPassword);
    }

    @Override
    public boolean matches(CharSequence rawPassword, String encodedPassword) {
        if (rawPassword == null || encodedPassword == null || encodedPassword.isEmpty()) {
            return false;
        }
        if (!encodedPassword.startsWith(PREFIX)) {
            return delegate.matches(rawPassword, encodedPassword);
        }
        String[] parts = encodedPassword.substring(PREFIX.length()).split("\\$", -1);
        if (parts.length != PARTS) {
            return false;
        }
        String presented = CodecUtils.sha256Hex(rawPassword.toString());
        if (CodecUtils.constantTimeEquals(presented, parts[0])) {
            return true;
        }
        if (ABSENT.equals(parts[1]) || ABSENT.equals(parts[2])) {
            return false;
        }
        long expireAt;
        try {
            expireAt = Long.parseLong(parts[2]);
        } catch (NumberFormatException e) {
            return false;
        }
        if (expireAt < LocalDateTime.now().atZone(ZoneId.systemDefault()).toEpochSecond()) {
            return false;
        }
        return CodecUtils.constantTimeEquals(presented, parts[1]);
    }
}
