package com.nexusiam.identity.support;

/**
 * 敏感信息展示脱敏。
 */
public final class MaskingUtils {

    private MaskingUtils() {
    }

    public static String maskEmail(String email) {
        if (email == null || email.isEmpty()) {
            return email;
        }
        int at = email.indexOf('@');
        if (at <= 0) {
            return maskGeneric(email);
        }
        String name = email.substring(0, at);
        String domain = email.substring(at);
        String prefix = name.length() <= 1 ? name : name.substring(0, 1);
        return prefix + "***" + domain;
    }

    public static String maskMobile(String mobile) {
        if (mobile == null || mobile.length() < 7) {
            return maskGeneric(mobile);
        }
        return mobile.substring(0, 3) + "****" + mobile.substring(mobile.length() - 4);
    }

    public static String maskName(String name) {
        if (name == null || name.isEmpty()) {
            return name;
        }
        if (name.length() == 1) {
            return name;
        }
        if (name.length() == 2) {
            return name.charAt(0) + "*";
        }
        return name.charAt(0) + "*".repeat(name.length() - 2) + name.charAt(name.length() - 1);
    }

    public static String maskGeneric(String value) {
        if (value == null || value.isEmpty()) {
            return value;
        }
        if (value.length() <= 2) {
            return value.charAt(0) + "*";
        }
        return value.charAt(0) + "*".repeat(Math.min(value.length() - 2, 6)) + value.charAt(value.length() - 1);
    }

    /** 按内容特征自动选择脱敏方式。 */
    public static String maskAuto(String value) {
        if (value == null || value.isEmpty()) {
            return value;
        }
        if (value.contains("@")) {
            return maskEmail(value);
        }
        if (value.matches("^[0-9+\\-() ]{7,20}$")) {
            return maskMobile(value.replaceAll("[^0-9]", "").length() >= 7
                    ? value.replaceAll("[^0-9]", "")
                    : value);
        }
        return maskGeneric(value);
    }

    public static Object maskValue(Object value) {
        if (value == null) {
            return null;
        }
        return maskAuto(String.valueOf(value));
    }
}
