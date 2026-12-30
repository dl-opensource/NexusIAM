package com.nexusiam.app;

import com.nexusiam.app.support.AppClientSecretEncoder;
import com.nexusiam.common.util.CodecUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 客户端密钥宽限期的纯单元测试：不加载 Spring 上下文、不连数据库。
 */
class AppClientSecretEncoderTest {

    private static final String CURRENT = "current-secret-value";
    private static final String PREVIOUS = "previous-secret-value";

    /** 存量客户端（DataBootstrap 种下的那两个）用的是标准口令哈希，本编码器必须原样放行。 */
    private final PasswordEncoder delegate = new PasswordEncoder() {
        @Override
        public String encode(CharSequence rawPassword) {
            return "legacy$" + rawPassword;
        }

        @Override
        public boolean matches(CharSequence rawPassword, String encodedPassword) {
            return encodedPassword != null && encodedPassword.equals("legacy$" + rawPassword);
        }
    };

    private final AppClientSecretEncoder encoder = new AppClientSecretEncoder(delegate);

    private String withGrace(LocalDateTime expireAt) {
        return encoder.encodeRotating(CURRENT, CodecUtils.sha256Hex(PREVIOUS), expireAt);
    }

    @Test
    @DisplayName("宽限期内新旧两版密钥都能通过")
    void bothSecretsMatchWithinGrace() {
        String stored = withGrace(LocalDateTime.now().plusDays(7));

        assertTrue(encoder.matches(CURRENT, stored));
        assertTrue(encoder.matches(PREVIOUS, stored));
    }

    @Test
    @DisplayName("宽限期结束后，上一版密钥立即失效")
    void previousSecretRejectedAfterExpiry() {
        String stored = withGrace(LocalDateTime.now().minusSeconds(1));

        assertTrue(encoder.matches(CURRENT, stored));
        assertFalse(encoder.matches(PREVIOUS, stored));
    }

    @Test
    @DisplayName("没有宽限期材料时，只有当前密钥能通过")
    void noGraceMaterial() {
        String stored = encoder.encodeRotating(CURRENT, null, null);

        assertTrue(encoder.matches(CURRENT, stored));
        assertFalse(encoder.matches(PREVIOUS, stored));
    }

    @Test
    @DisplayName("只提供上一版哈希、未提供过期时间，等同于没有宽限期")
    void graceRequiresBothHashAndExpiry() {
        String stored = encoder.encodeRotating(CURRENT, CodecUtils.sha256Hex(PREVIOUS), null);

        assertTrue(encoder.matches(CURRENT, stored));
        assertFalse(encoder.matches(PREVIOUS, stored));
    }

    @Test
    @DisplayName("不带前缀的存量值原样交给 delegate，不会被误判为非法")
    void legacyValuesFallThroughToDelegate() {
        String stored = delegate.encode("bootstrap-secret");

        assertTrue(encoder.matches("bootstrap-secret", stored));
        assertFalse(encoder.matches(CURRENT, stored));
    }

    @Test
    @DisplayName("畸形密文与空值一律 false，不抛异常")
    void malformedAndEmptyInputs() {
        assertFalse(encoder.matches(CURRENT, "nxi-rot$only-one-part"));
        assertFalse(encoder.matches(CURRENT, "nxi-rot$abc$def$ghi$extra"));
        assertFalse(encoder.matches(CURRENT, "nxi-rot$" + CodecUtils.sha256Hex(PREVIOUS) + "$x$not-a-number"));
        assertFalse(encoder.matches(CURRENT, ""));
        assertFalse(encoder.matches(CURRENT, null));
        assertFalse(encoder.matches(null, withGrace(LocalDateTime.now().plusDays(1))));
    }
}
