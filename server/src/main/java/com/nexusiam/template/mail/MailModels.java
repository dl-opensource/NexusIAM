package com.nexusiam.template.mail;

import lombok.Builder;
import lombok.Data;

import java.util.List;

/**
 * 一次邮件发送的统一入参与结果。
 */
public final class MailModels {

    private MailModels() {
    }

    @Data
    @Builder
    public static class MailMessage {
        private List<String> to;
        private String subject;
        private String html;
        private String text;
    }

    @Data
    @Builder
    public static class SendOutcome {
        private boolean success;
        private String provider;
        private String providerMessageId;
        private String errorCode;
        private String errorMessage;
    }
}
