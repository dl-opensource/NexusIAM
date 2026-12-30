package com.nexusiam.mfa.impl;

/**
 * 联系方式脱敏。验证码下发接口只回传脱敏目标，避免账号枚举。
 */
public final class MaskUtils {

    private MaskUtils() {
    }

    public static String maskEmail(String email) {
        if (email == null || email.isBlank()) {
            return null;
        }
        int at = email.indexOf('@');
        if (at <= 0) {
            return "***";
        }
        String name = email.substring(0, at);
        String domain = email.substring(at);
        String head = name.length() == 1 ? name : name.charAt(0) + "***";
        return head + domain;
    }

    public static String maskMobile(String mobile) {
        if (mobile == null || mobile.isBlank()) {
            return null;
        }
        String value = mobile.trim();
        if (value.length() < 7) {
            return "***";
        }
        return value.substring(0, 3) + "****" + value.substring(value.length() - 4);
    }

    public static String mask(String target, String channel) {
        if ("SMS".equalsIgnoreCase(channel)) {
            return maskMobile(target);
        }
        return maskEmail(target);
    }
}
