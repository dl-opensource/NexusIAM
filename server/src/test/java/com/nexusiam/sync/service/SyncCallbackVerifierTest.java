package com.nexusiam.sync.service;

import com.nexusiam.sync.service.SyncCallbackVerifier.Verdict;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Locale;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 入站回调验签器：签名约定、时间戳窗口、nonce 去重与 fail-closed（纯 Mockito，无 Spring/DB/真 Redis）。
 *
 * <p>期望签名由本测试<b>自己</b>按文档里的约定算一遍（{@code delivery + "." + timestamp + "." + body}
 * 拼成字符串再取字节），而不是调生产代码的 HMAC 方法：后者恒等于自身，
 * 把基串顺序写反、把分隔符写成换行、或者先解码成 String 再编码回字节，都不会被发现。
 * 接入方正是照这段约定实现发送端的，所以测试与文档必须是同一份口径。</p>
 *
 * <p>拒绝路径一律额外断言「没有认领 nonce」：先占标记再验签的话，攻击者能用猜测的 delivery ID
 * 把源系统随后那次合法投递判成重放，那是一条拒绝服务路径。</p>
 */
class SyncCallbackVerifierTest {

    private static final Long SOURCE_ID = 42L;
    private static final Long OTHER_SOURCE_ID = 43L;
    private static final String SECRET = "shared-webhook-secret";
    private static final String DELIVERY = "delivery-0001";
    private static final byte[] BODY = "{\"event\":\"user.updated\",\"id\":\"u-1\"}"
            .getBytes(StandardCharsets.UTF_8);

    private StringRedisTemplate redis;
    private ValueOperations<String, String> ops;
    private SyncCallbackVerifier verifier;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        redis = mock(StringRedisTemplate.class);
        ops = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(ops);
        when(ops.setIfAbsent(anyString(), anyString(), any(Duration.class))).thenReturn(true);
        verifier = new SyncCallbackVerifier(redis);
    }

    @Test
    @DisplayName("合法签名通过，并按 sourceId + delivery 认领一个覆盖整个重放窗口的 nonce")
    void validSignatureIsAccepted() {
        String timestamp = now();

        assertThat(check(SECRET, timestamp, DELIVERY, signature(SECRET, DELIVERY, timestamp, BODY), BODY))
                .isEqualTo(Verdict.ACCEPTED);

        ArgumentCaptor<String> key = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Duration> ttl = ArgumentCaptor.forClass(Duration.class);
        verify(ops).setIfAbsent(key.capture(), eq("1"), ttl.capture());
        assertThat(key.getValue()).isEqualTo("nxi:sync:callback:nonce:" + SOURCE_ID + ":" + DELIVERY);
        // 标记必须活得比「时间戳还能通过校验」的整个窗口长，否则重放在标记过期后重新生效
        assertThat(ttl.getValue()).isGreaterThanOrEqualTo(SyncCallbackVerifier.TIMESTAMP_SKEW.multipliedBy(2));
    }

    @Test
    @DisplayName("请求体被改过一个字节即拒绝，且不认领 nonce")
    void tamperedBodyIsRejected() {
        String timestamp = now();
        String signature = signature(SECRET, DELIVERY, timestamp, BODY);
        byte[] tampered = "{\"event\":\"user.deleted\",\"id\":\"u-1\"}".getBytes(StandardCharsets.UTF_8);

        assertThat(check(SECRET, timestamp, DELIVERY, signature, tampered)).isEqualTo(Verdict.BAD_SIGNATURE);
        verify(ops, never()).setIfAbsent(anyString(), anyString(), any(Duration.class));
    }

    @Test
    @DisplayName("拒绝密钥不对即：签名算法与基串都对也过不去")
    void wrongSecretIsRejected() {
        String timestamp = now();
        String forged = signature("not-the-configured-secret", DELIVERY, timestamp, BODY);

        assertThat(check(SECRET, timestamp, DELIVERY, forged, BODY)).isEqualTo(Verdict.BAD_SIGNATURE);
        verify(ops, never()).setIfAbsent(anyString(), anyString(), any(Duration.class));
    }

    @Test
    @DisplayName("没配密钥一律 fail-closed，绝不回落成「没密钥就放行」")
    void missingSecretFailsClosed() {
        String timestamp = now();
        String signature = signature(SECRET, DELIVERY, timestamp, BODY);

        assertThat(check(null, timestamp, DELIVERY, signature, BODY)).isEqualTo(Verdict.NO_SECRET);
        assertThat(check("", timestamp, DELIVERY, signature, BODY)).isEqualTo(Verdict.NO_SECRET);
        assertThat(check("   ", timestamp, DELIVERY, signature, BODY)).isEqualTo(Verdict.NO_SECRET);
        verify(ops, never()).setIfAbsent(anyString(), anyString(), any(Duration.class));
    }

    @Test
    @DisplayName("三个必填头缺任何一个都拒绝")
    void missingHeadersAreRejected() {
        String timestamp = now();
        String signature = signature(SECRET, DELIVERY, timestamp, BODY);

        assertThat(check(SECRET, null, DELIVERY, signature, BODY)).isEqualTo(Verdict.MISSING_HEADER);
        assertThat(check(SECRET, timestamp, null, signature, BODY)).isEqualTo(Verdict.MISSING_HEADER);
        assertThat(check(SECRET, timestamp, DELIVERY, null, BODY)).isEqualTo(Verdict.MISSING_HEADER);
        assertThat(check(SECRET, "  ", DELIVERY, signature, BODY)).isEqualTo(Verdict.MISSING_HEADER);
        assertThat(check(SECRET, timestamp, "  ", signature, BODY)).isEqualTo(Verdict.MISSING_HEADER);
        assertThat(check(SECRET, timestamp, DELIVERY, "  ", BODY)).isEqualTo(Verdict.MISSING_HEADER);
        verify(ops, never()).setIfAbsent(anyString(), anyString(), any(Duration.class));
    }

    @Test
    @DisplayName("拒绝畸形签名头：缺前缀、长度不对、非十六进制、前缀大小写不符")
    void malformedSignatureIsRejected() {
        String timestamp = now();
        String valid = signature(SECRET, DELIVERY, timestamp, BODY);
        String hex = valid.substring("sha256=".length());

        assertThat(check(SECRET, timestamp, DELIVERY, hex, BODY)).isEqualTo(Verdict.BAD_SIGNATURE);
        assertThat(check(SECRET, timestamp, DELIVERY, "sha256=" + hex.substring(1), BODY))
                .isEqualTo(Verdict.BAD_SIGNATURE);
        assertThat(check(SECRET, timestamp, DELIVERY, "sha256=" + "z".repeat(64), BODY))
                .isEqualTo(Verdict.BAD_SIGNATURE);
        assertThat(check(SECRET, timestamp, DELIVERY, "SHA256=" + hex, BODY)).isEqualTo(Verdict.BAD_SIGNATURE);
        assertThat(check(SECRET, timestamp, DELIVERY, "sha1=" + hex, BODY)).isEqualTo(Verdict.BAD_SIGNATURE);
        verify(ops, never()).setIfAbsent(anyString(), anyString(), any(Duration.class));
    }

    @Test
    @DisplayName("时间戳超出 ±5 分钟窗口即拒绝，窗口内照常通过")
    void staleAndFutureTimestampsAreRejected() {
        long now = System.currentTimeMillis();
        long skew = SyncCallbackVerifier.TIMESTAMP_SKEW.toMillis();

        assertThat(at(SECRET, now - skew - 1000)).isEqualTo(Verdict.BAD_TIMESTAMP);
        assertThat(at(SECRET, now + skew + 1000)).isEqualTo(Verdict.BAD_TIMESTAMP);
        assertThat(at(SECRET, now - skew + 1000)).isEqualTo(Verdict.ACCEPTED);
        assertThat(at(SECRET, now + skew - 1000)).isEqualTo(Verdict.ACCEPTED);
    }

    @Test
    @DisplayName("时间戳不是毫秒数字即拒绝，不去猜它的单位；超长头部先按畸形挡掉")
    void nonNumericTimestampIsRejected() {
        String timestamp = "not-a-number";
        String signature = signature(SECRET, DELIVERY, timestamp, BODY);

        assertThat(check(SECRET, timestamp, DELIVERY, signature, BODY)).isEqualTo(Verdict.BAD_TIMESTAMP);
        assertThat(check(SECRET, "", DELIVERY, signature, BODY)).isEqualTo(Verdict.MISSING_HEADER);
        // 位数上限先于解析生效：ISO-8601 字符串与 17 位数字都算畸形头部，而不是「时间戳超窗」
        String iso = "2026-12-29T00:00:00Z";
        assertThat(check(SECRET, iso, DELIVERY, signature(SECRET, DELIVERY, iso, BODY), BODY))
                .isEqualTo(Verdict.MISSING_HEADER);
        String overlong = "1".repeat(17);
        assertThat(check(SECRET, overlong, DELIVERY, signature(SECRET, DELIVERY, overlong, BODY), BODY))
                .isEqualTo(Verdict.MISSING_HEADER);
        verify(ops, never()).setIfAbsent(anyString(), anyString(), any(Duration.class));
    }

    @Test
    @DisplayName("同一个 delivery ID 第二次投递判为重放")
    void replayedNonceIsRejected() {
        when(ops.setIfAbsent(anyString(), anyString(), any(Duration.class))).thenReturn(false);
        String timestamp = now();

        assertThat(check(SECRET, timestamp, DELIVERY, signature(SECRET, DELIVERY, timestamp, BODY), BODY))
                .isEqualTo(Verdict.REPLAY);
    }

    @Test
    @DisplayName("Redis 不可用时按拒绝处理：无法判定重放就不能放行")
    void redisFailureFailsClosed() {
        when(ops.setIfAbsent(anyString(), anyString(), any(Duration.class)))
                .thenThrow(new IllegalStateException("redis down"));
        String timestamp = now();

        assertThat(check(SECRET, timestamp, DELIVERY, signature(SECRET, DELIVERY, timestamp, BODY), BODY))
                .isEqualTo(Verdict.NONCE_STORE_UNAVAILABLE);
    }

    @Test
    @DisplayName("nonce 按 sourceId 分键：两个源用同一个 delivery ID 互不影响")
    void nonceIsScopedPerSource() {
        String timestamp = now();
        String signature = signature(SECRET, DELIVERY, timestamp, BODY);

        assertThat(verifier.verify(SOURCE_ID, SECRET, timestamp, DELIVERY, signature, BODY))
                .isEqualTo(Verdict.ACCEPTED);
        assertThat(verifier.verify(OTHER_SOURCE_ID, SECRET, timestamp, DELIVERY, signature, BODY))
                .isEqualTo(Verdict.ACCEPTED);

        ArgumentCaptor<String> keys = ArgumentCaptor.forClass(String.class);
        verify(ops, times(2)).setIfAbsent(keys.capture(), eq("1"), any(Duration.class));
        assertThat(keys.getAllValues()).containsExactly(
                "nxi:sync:callback:nonce:" + SOURCE_ID + ":" + DELIVERY,
                "nxi:sync:callback:nonce:" + OTHER_SOURCE_ID + ":" + DELIVERY);
    }

    @Test
    @DisplayName("签的是原始字节而不是解码后的字符串：非法 UTF-8 体仍验得过，解码等价的另一份字节验不过")
    void rawBytesAreSignedNotTheDecodedString() {
        byte[] invalidUtf8 = {(byte) 0xFF, (byte) 0xFE, 0x00, 0x01};
        String timestamp = now();
        String signature = signature(SECRET, DELIVERY, timestamp, invalidUtf8);

        assertThat(check(SECRET, timestamp, DELIVERY, signature, invalidUtf8)).isEqualTo(Verdict.ACCEPTED);

        // 0xFF 与 0xFE 单独解码都变成 U+FFFD：先解码再编码的实现会把这两份不同的体算成同一个签名
        byte[] decodingEquivalent = {(byte) 0xFE, (byte) 0xFF, 0x00, 0x01};
        assertThat(new String(invalidUtf8, StandardCharsets.UTF_8))
                .isEqualTo(new String(decodingEquivalent, StandardCharsets.UTF_8));
        assertThat(check(SECRET, timestamp, DELIVERY, signature, decodingEquivalent))
                .isEqualTo(Verdict.BAD_SIGNATURE);
    }

    @Test
    @DisplayName("空请求体按零字节参与签名，null 与 empty 是同一个签名")
    void emptyBodyIsSigned() {
        String timestamp = now();
        String signature = signature(SECRET, DELIVERY, timestamp, new byte[0]);

        assertThat(check(SECRET, timestamp, DELIVERY, signature, new byte[0])).isEqualTo(Verdict.ACCEPTED);
        assertThat(check(SECRET, timestamp, DELIVERY, signature, null)).isEqualTo(Verdict.ACCEPTED);
    }

    @Test
    @DisplayName("拒绝超长 delivery ID ：它会拼进 Redis 键，不能让调用方决定键长")
    void oversizedDeliveryHeaderIsRejected() {
        String timestamp = now();
        String delivery = "d".repeat(129);
        String signature = signature(SECRET, delivery, timestamp, BODY);

        assertThat(check(SECRET, timestamp, delivery, signature, BODY)).isEqualTo(Verdict.MISSING_HEADER);
        verify(ops, never()).setIfAbsent(anyString(), anyString(), any(Duration.class));
    }

    @Test
    @DisplayName("hex 数字大小写不敏感（按字节比较），但前缀必须逐字是小写 sha256=")
    void uppercaseHexIsAccepted() {
        String timestamp = now();
        String lower = signature(SECRET, DELIVERY, timestamp, BODY);
        String hex = lower.substring("sha256=".length());

        assertThat(check(SECRET, timestamp, DELIVERY, "sha256=" + hex.toUpperCase(Locale.ROOT), BODY))
                .isEqualTo(Verdict.ACCEPTED);
        assertThat(check(SECRET, timestamp, DELIVERY, lower.toUpperCase(Locale.ROOT), BODY))
                .isEqualTo(Verdict.BAD_SIGNATURE);
    }

    // ============================== 测试侧的发送端实现 ==============================

    /**
     * 走一遍完整判定。刻意不叫 {@code verify}：本类的成员方法会遮蔽静态导入的
     * {@code Mockito.verify}，同名之后所有 {@code verify(ops, never())} 都会被解析到这个五参方法上。
     */
    private Verdict check(String secret, String timestamp, String delivery, String signature, byte[] body) {
        return verifier.verify(SOURCE_ID, secret, timestamp, delivery, signature, body);
    }

    /** 用指定时刻的时间戳走完整流程，签名按同一个时刻算。 */
    private Verdict at(String secret, long epochMillis) {
        String timestamp = String.valueOf(epochMillis);
        return check(secret, timestamp, DELIVERY, signature(secret, DELIVERY, timestamp, BODY), BODY);
    }

    private static String now() {
        return String.valueOf(System.currentTimeMillis());
    }

    /**
     * 按文档约定独立实现一遍发送端签名：{@code sha256=} + HMAC-SHA256(delivery.timestamp.body) 的小写 hex。
     * 刻意不复用生产代码的任何方法。
     */
    private static String signature(String secret, String delivery, String timestamp, byte[] body) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            mac.update((delivery + "." + timestamp + ".").getBytes(StandardCharsets.UTF_8));
            mac.update(body == null ? new byte[0] : body);
            return "sha256=" + HexFormat.of().formatHex(mac.doFinal());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("测试侧 HMAC 计算失败", e);
        }
    }
}
