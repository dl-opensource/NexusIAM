package com.nexusiam.auth.support;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link ContactChannels} 的判定表。
 *
 * <p>这些方法由 {@code RegisterService} 的 private static 抽取而来，供验证码首因子登录共用同一套判定。
 * 抽取的理由是：{@link ContactChannels#targetMatches} 决定「提交的联系方式是否属于该主体」，
 * {@link ContactChannels#normalizeOrNull} 决定「库里存的联系方式能否用于投递」，两份独立实现一旦漂移
 * 即构成绕过路径。因此这里断言的不只是行为，还有<b>两个归一化入口必须永远给出同一个结果</b>。</p>
 *
 * <p>{@code normalizeOrNull} 的作用：登录验证码签发接口承诺「账号不存在」与「账号存在但
 * 手机号是脏数据」返回逐字段相同的响应。若那里调用会抛异常的 {@code normalizeTarget}，
 * 一条脏数据就会以「手机号格式不正确」的形式泄露账号存在性。</p>
 */
class ContactChannelsTest {

    @ParameterizedTest
    @CsvSource({
            "EMAIL, EMAIL", "email, EMAIL", "mail, EMAIL", "MAIL, EMAIL",
            "MOBILE, MOBILE", "sms, MOBILE", "SMS, MOBILE", "phone, MOBILE", "Phone, MOBILE"
    })
    @DisplayName("通道名收敛：MAIL/SMS/PHONE 与大小写一律归到 EMAIL / MOBILE")
    void normalizeChannelAcceptsEveryHouseSpelling(String raw, String expected) {
        assertEquals(expected, ContactChannels.normalizeChannel(raw));
    }

    @Test
    @DisplayName("通道名先 trim 再判：门户传上来的值经常带着复制粘贴的空白")
    void normalizeChannelTrimsSurroundingWhitespace() {
        // @CsvSource 默认就去掉首尾空白，测不到 trim，这里直接调
        assertEquals(ContactChannels.EMAIL, ContactChannels.normalizeChannel("  email  "));
        assertEquals(ContactChannels.MOBILE, ContactChannels.normalizeChannel("\tsms\n"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"WECHAT", "PUSH", "EMAIL_SMS", "-"})
    @DisplayName("未知通道直接拒，不猜一个默认值：猜错就是把验证码发到另一个渠道去")
    void normalizeChannelRejectsUnknown(String raw) {
        BizException e = assertThrows(BizException.class, () -> ContactChannels.normalizeChannel(raw));
        assertEquals(ErrorCode.BAD_REQUEST, e.getErrorCode());
    }

    @Test
    @DisplayName("通道为 null 也判定为未知，而不是隐式当作邮箱")
    void normalizeChannelRejectsNull() {
        assertThrows(BizException.class, () -> ContactChannels.normalizeChannel(null));
    }

    @Test
    @DisplayName("通知渠道名沿用仓库里既有的 SMS 叫法，对外契约仍是 MOBILE")
    void notifyChannelKeepsTheLegacySmsSpelling() {
        assertEquals("SMS", ContactChannels.notifyChannelOf(ContactChannels.MOBILE));
        assertEquals("EMAIL", ContactChannels.notifyChannelOf(ContactChannels.EMAIL));
    }

    @Test
    @DisplayName("手机号归一化抹掉空格、括号与连字符，保留 + 国家码")
    void normalizeTargetStripsMobileSeparators() {
        assertEquals("+8613800000000", ContactChannels.normalizeTarget("MOBILE", " +86 138-0000-0000 "));
        assertEquals("13800000000", ContactChannels.normalizeTarget("MOBILE", "(138) 0000 0000"));
    }

    @Test
    @DisplayName("邮箱按原样保留，不改变大小写：库列是 ai_ci 校对，比对交给 targetMatches")
    void normalizeTargetKeepsEmailCase() {
        assertEquals("Otp.User@Example.COM", ContactChannels.normalizeTarget("EMAIL", " Otp.User@Example.COM "));
    }

    @ParameterizedTest
    @ValueSource(strings = {"not-an-email", "a@b", "@example.com", "a b@example.com", ""})
    @DisplayName("非法邮箱：提交值报错，库存值返回 null")
    void malformedEmailIsRejectedOrNulled(String raw) {
        BizException e = assertThrows(BizException.class, () -> ContactChannels.normalizeTarget("EMAIL", raw));
        assertEquals(ErrorCode.BAD_REQUEST, e.getErrorCode());
        assertNull(ContactChannels.normalizeOrNull("EMAIL", raw));
    }

    @ParameterizedTest
    @ValueSource(strings = {"1234", "abcdefghij", "+8613800000000123456789", "138-0000-abc", ""})
    @DisplayName("非法手机号：提交值报错，库存值返回 null")
    void malformedMobileIsRejectedOrNulled(String raw) {
        BizException e = assertThrows(BizException.class, () -> ContactChannels.normalizeTarget("MOBILE", raw));
        assertEquals(ErrorCode.BAD_REQUEST, e.getErrorCode());
        assertNull(ContactChannels.normalizeOrNull("MOBILE", raw));
    }

    @ParameterizedTest
    @CsvSource({
            "EMAIL, otp.user@example.com",
            "EMAIL, a.b+c@sub.example.co.uk",
            "MOBILE, +8613800000000",
            "MOBILE, 13800000000",
            "MOBILE, +86 138-0000-0000"
    })
    @DisplayName("两个归一化入口对合法值必须给出同一个答案：漂移就是绕过")
    void bothNormalizersAgreeOnValidInput(String channel, String raw) {
        assertEquals(ContactChannels.normalizeTarget(channel, raw),
                ContactChannels.normalizeOrNull(channel, raw));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    @DisplayName("null / 空 / 全空白：normalizeOrNull 一律返回 null，绝不抛异常")
    void normalizeOrNullNeverThrowsOnBlank(String raw) {
        assertNull(ContactChannels.normalizeOrNull("EMAIL", raw));
        assertNull(ContactChannels.normalizeOrNull("MOBILE", raw));
    }

    @Test
    @DisplayName("邮箱比对大小写不敏感")
    void targetMatchesIgnoresEmailCase() {
        assertTrue(ContactChannels.targetMatches("EMAIL", "OTP.User@Example.com", "otp.user@example.com"));
        assertTrue(ContactChannels.targetMatches("EMAIL", " otp.user@example.com ", "otp.user@example.com"));
    }

    @Test
    @DisplayName("手机号比对忽略分隔符，但数字必须一致")
    void targetMatchesIgnoresMobileSeparators() {
        assertTrue(ContactChannels.targetMatches("MOBILE", "+86 138-0000-0000", "+8613800000000"));
        assertFalse(ContactChannels.targetMatches("MOBILE", "+8613800000001", "+8613800000000"));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    @DisplayName("库里没存联系方式时一律判不匹配：返回 true 就是让任意验证码通过")
    void targetMatchesFailsClosedOnBlankStored(String stored) {
        assertFalse(ContactChannels.targetMatches("EMAIL", "otp.user@example.com", stored));
        assertFalse(ContactChannels.targetMatches("MOBILE", "+8613800000000", stored));
    }

    @Test
    @DisplayName("提交值为 null 时判不匹配而不是抛 NPE：这个方法现在是公开 API，有两个调用方")
    void targetMatchesFailsClosedOnNullSubmitted() {
        assertFalse(ContactChannels.targetMatches("EMAIL", null, "otp.user@example.com"));
        assertFalse(ContactChannels.targetMatches("MOBILE", null, "+8613800000000"));
    }

    @Test
    @DisplayName("打招呼：邮箱取 @ 前面那段（注册时账号还不存在、没有用户名可用），手机号原样")
    void greetingFallsBackToTheEmailLocalPart() {
        assertEquals("otp.user", ContactChannels.greetingOf("EMAIL", "otp.user@example.com"));
        assertEquals("+8613800000000", ContactChannels.greetingOf("MOBILE", "+8613800000000"));
        assertEquals("no-at-sign", ContactChannels.greetingOf("EMAIL", "no-at-sign"));
    }

    @Test
    @DisplayName("限流键只放哈希：邮箱、手机号、IP 都是个人信息，不该明文散落在 Redis 里")
    void hashNeverLeaksThePlaintext() {
        String hashed = ContactChannels.hash("otp.user@example.com");
        assertEquals(64, hashed.length(), "SHA-256 十六进制应当是 64 位");
        assertTrue(hashed.matches("[0-9a-f]{64}"));
        assertFalse(hashed.contains("otp.user"));
        assertFalse(hashed.contains("example.com"));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    @DisplayName("空值哈希到一个固定桶而不是抛异常：限流不该因为缺一个 IP 就整条路 500")
    void hashToleratesBlank(String raw) {
        assertEquals(64, ContactChannels.hash(raw).length());
    }

    @Test
    @DisplayName("同一邮箱不论大小写都算同一个目标，否则换个写法就能绕过按地址的配额")
    void targetHashFoldsEmailCase() {
        assertEquals(ContactChannels.targetHash("EMAIL", "otp.user@example.com"),
                ContactChannels.targetHash("EMAIL", "OTP.USER@Example.COM"));
    }

    @Test
    @DisplayName("手机号不折大小写：+ 与数字里没有大小写，折了反而会把不同号码并到一起")
    void targetHashKeepsMobileDigits() {
        assertNotEquals(ContactChannels.targetHash("MOBILE", "+8613800000000"),
                ContactChannels.targetHash("MOBILE", "+8613800000001"));
    }
}
