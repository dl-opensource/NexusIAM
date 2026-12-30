package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;

/**
 * SAML 时间处理。
 *
 * <p>SAML 的 xs:dateTime 在协议消息里一律是 UTC 秒精度（{@code yyyy-MM-dd'T'HH:mm:ss'Z'}），
 * 但 SP 也可能给出带毫秒或带时区偏移的写法，解析要宽容、输出要严格。</p>
 */
public final class SamlTime {

    private static final DateTimeFormatter STRICT_UTC =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC);

    private SamlTime() {
    }

    public static String format(Instant instant) {
        return STRICT_UTC.format(instant == null ? Instant.now() : instant);
    }

    /** 解析失败返回 null（调用方决定是否致命），不抛异常 —— 时间字段缺失在 SAML 里是允许的。 */
    public static Instant parse(String value) {
        String trimmed = SamlXmlSupport.emptyToNull(value);
        if (trimmed == null) {
            return null;
        }
        try {
            return Instant.parse(trimmed);
        } catch (DateTimeParseException ignored) {
            // 继续尝试宽松格式
        }
        for (DateTimeFormatter formatter : new DateTimeFormatter[]{
                DateTimeFormatter.ISO_OFFSET_DATE_TIME,
                DateTimeFormatter.ISO_INSTANT,
                DateTimeFormatter.ISO_LOCAL_DATE_TIME.withZone(ZoneOffset.UTC)}) {
            try {
                return Instant.from(formatter.parse(trimmed));
            } catch (java.time.DateTimeException ignored) {
                // 尝试下一种格式
            }
        }
        return null;
    }

    /** 过期判定，允许 {@link SamlConstants#CLOCK_SKEW_SECONDS} 的时钟偏移。 */
    public static boolean isExpired(Instant notOnOrAfter, Instant now) {
        if (notOnOrAfter == null) {
            return false;
        }
        return notOnOrAfter.plusSeconds(SamlConstants.CLOCK_SKEW_SECONDS).isBefore(now);
    }

    /** 尚未生效判定，允许时钟偏移。 */
    public static boolean isNotYetValid(Instant notBefore, Instant now) {
        if (notBefore == null) {
            return false;
        }
        return notBefore.minusSeconds(SamlConstants.CLOCK_SKEW_SECONDS).isAfter(now);
    }

    public static Instant plus(Instant base, Duration duration) {
        return (base == null ? Instant.now() : base).plus(duration);
    }

    public static void requireRecent(Instant issueInstant, Duration maxAge, String what) {
        if (issueInstant == null) {
            return;
        }
        Instant now = Instant.now();
        if (issueInstant.isAfter(now.plusSeconds(SamlConstants.CLOCK_SKEW_SECONDS))) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, what + " 的 IssueInstant 在未来，疑似重放");
        }
        if (issueInstant.plus(maxAge).plusSeconds(SamlConstants.CLOCK_SKEW_SECONDS).isBefore(now)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    what + " 已过期（IssueInstant 早于 " + maxAge.toMinutes() + " 分钟前）");
        }
    }
}
