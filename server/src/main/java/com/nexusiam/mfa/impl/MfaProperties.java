package com.nexusiam.mfa.impl;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Data
@Component
@ConfigurationProperties(prefix = "nexusiam.mfa")
public class MfaProperties {

    private Totp totp = new Totp();
    private Otp otp = new Otp();
    private RecoveryCode recoveryCode = new RecoveryCode();
    private MagicLink magicLink = new MagicLink();
    private Push push = new Push();
    private Adaptive adaptive = new Adaptive();

    @Data
    public static class Totp {
        private String issuer = "NexusIAM";
        private int digits = 6;
        private int period = 30;
        private int window = 1;
        private String algorithm = "HmacSHA1";
        private int secretBytes = 20;
        private int qrSize = 240;
    }

    @Data
    public static class Otp {
        private int digits = 6;
        private int emailTtlSeconds = 300;
        private int smsTtlSeconds = 180;
        private int resendIntervalSeconds = 60;
        private int maxAttempts = 5;
        private int limitPerMinute = 1;
        private int limitPerHour = 10;
        private int limitPerDay = 20;
    }

    @Data
    public static class RecoveryCode {
        private int count = 10;
        private int length = 10;
        private int ttlDays = 365;
    }

    @Data
    public static class MagicLink {
        private int ttlSeconds = 600;
        private String path = "/login/magic";
    }

    @Data
    public static class Push {
        private int ttlSeconds = 120;
        private boolean numberMatching = true;
        private int maxPendingPerDevice = 1;
    }

    @Data
    public static class Adaptive {
        /** 第一因子为无密码（Passkey/WebAuthn 已含持有者证明）时豁免二次验证 */
        private boolean passwordlessExempt = true;
        /** 会话中间态有效期（秒） */
        private int pendingTtlSeconds = 600;
    }
}
