package com.nexusiam.auth.support;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * 匿名认证流程里的「联系方式通道」归一化与比对。
 *
 * <p>这些方法由 {@code RegisterService} 的 private static 抽取而来，供注册与验证码登录（首因子）
 * 共用同一套判定：{@link #normalizeTarget} 与 {@link #targetMatches} 决定
 * 「提交的联系方式是否属于该主体」，两份独立实现一旦漂移即构成绕过路径。</p>
 *
 * <p>刻意<b>不</b>把「模板编码」「一次性令牌类型」一并抽取：
 * 注册签发 {@code EMAIL_VERIFY}/{@code MOBILE_VERIFY}，登录签发 {@code LOGIN_OTP}，
 * 用途标记必须不同，否则注册验证码可在登录端点作为凭据使用。这两项由各调用方自行持有，
 * 合并到一处会诱导错误复用。</p>
 */
public final class ContactChannels {

    /** 对外契约（请求体、令牌 payload）用的通道名。通知渠道另有一套叫法，见 {@link #notifyChannelOf}。 */
    public static final String EMAIL = "EMAIL";
    public static final String MOBILE = "MOBILE";

    private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");
    private static final Pattern MOBILE_PATTERN = Pattern.compile("^\\+?[0-9]{5,20}$");

        /** 手机号里允许出现的分隔符：空格、括号、连字符。归一化时一律去除后再比较。 */
    private static final String MOBILE_SEPARATORS = "[\\s()\\-]";

    private ContactChannels() {
    }

        /** 对外契约用 MOBILE，通知与令牌沿用仓库里既有的 SMS 命名。 */
    public static String notifyChannelOf(String channel) {
        return MOBILE.equals(channel) ? "SMS" : EMAIL;
    }

    /** 把请求里各种写法（MAIL / SMS / PHONE，大小写与空白任意）收敛成 {@link #EMAIL} 或 {@link #MOBILE}。 */
    public static String normalizeChannel(String raw) {
        String value = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
        return switch (value) {
            case "EMAIL", "MAIL" -> EMAIL;
            case "MOBILE", "SMS", "PHONE" -> MOBILE;
            default -> throw new BizException(ErrorCode.BAD_REQUEST, "不支持的核验通道: " + raw);
        };
    }

    /** 归一化并校验格式。手机号去掉分隔符后只留数字（可带 + 国家码）。校验的是<b>用户提交</b>的值，不合法就该报错。 */
    public static String normalizeTarget(String channel, String raw) {
        String value = normalizeOrNull(channel, raw);
        if (value == null) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    EMAIL.equals(channel) ? "邮箱格式不正确" : "手机号格式不正确");
        }
        return value;
    }

    /**
     * 同 {@link #normalizeTarget} 的规则，但不合法时返回 {@code null} 而不是抛异常。
     *
     * <p>校验<b>库里存的</b>联系方式必须用本方法：登录验证码流程对「账号不存在」与「账号存在但未绑定手机」
     * 承诺返回完全相同的响应，若此处抛出「手机号格式不正确」，一条脏数据即成为账号存在性探针。</p>
     */
    public static String normalizeOrNull(String channel, String raw) {
        String value = raw == null ? "" : raw.trim();
        if (EMAIL.equals(channel)) {
            return EMAIL_PATTERN.matcher(value).matches() ? value : null;
        }
        String digits = value.replaceAll(MOBILE_SEPARATORS, "");
        return MOBILE_PATTERN.matcher(digits).matches() ? digits : null;
    }

    /** 邮箱大小写不敏感（库列是 ai_ci 校对），手机号按归一化后的数字串比。 */
    public static boolean targetMatches(String channel, String submitted, String stored) {
        if (submitted == null || stored == null || stored.isBlank()) {
            return false;
        }
        if (EMAIL.equals(channel)) {
            return submitted.trim().equalsIgnoreCase(stored.trim());
        }
        return submitted.replaceAll(MOBILE_SEPARATORS, "").equals(stored.replaceAll(MOBILE_SEPARATORS, ""));
    }

        /** 验证码邮件的称呼。注册时账号尚不存在、无用户名可用：取邮箱 @ 之前的部分。 */
    public static String greetingOf(String channel, String target) {
        if (!EMAIL.equals(channel)) {
            return target;
        }
        int at = target.indexOf('@');
        return at > 0 ? target.substring(0, at) : target;
    }

        /** 限流键里只放哈希：邮箱、手机号、IP 都是个人信息，不得以明文形式留在 Redis 中。 */
    public static String hash(String value) {
        return CodecUtils.sha256Hex(value == null || value.isBlank() ? "unknown" : value.trim());
    }

        /** 同一邮箱不论大小写都视为同一个目标，否则改变写法即可绕过按地址的配额。 */
    public static String targetHash(String channel, String target) {
        return hash(EMAIL.equals(channel) && target != null ? target.toLowerCase(Locale.ROOT) : target);
    }
}
