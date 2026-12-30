package com.nexusiam.mfa.impl;

/**
 * MFA 因子编码常量。策略里的 enabled_factors、nxi_auth_attempt.auth_type 均以此为准。
 */
public final class MfaFactors {

    private MfaFactors() {
    }

    public static final String TOTP = "TOTP";
    public static final String WEBAUTHN = "WEBAUTHN";
    public static final String PASSKEY = "PASSKEY";
    public static final String EMAIL_OTP = "EMAIL_OTP";
    public static final String SMS_OTP = "SMS_OTP";
    public static final String PUSH = "PUSH";
    public static final String RECOVERY_CODE = "RECOVERY_CODE";
    public static final String MAGIC_LINK = "MAGIC_LINK";

    public static boolean isPasswordless(String factor) {
        return PASSKEY.equalsIgnoreCase(factor) || WEBAUTHN.equalsIgnoreCase(factor);
    }

    public static boolean isOtpChannel(String factor) {
        return EMAIL_OTP.equalsIgnoreCase(factor) || SMS_OTP.equalsIgnoreCase(factor);
    }

    public static String normalize(String factor) {
        return factor == null ? null : factor.trim().toUpperCase();
    }
}
