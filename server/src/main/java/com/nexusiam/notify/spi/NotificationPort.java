package com.nexusiam.notify.spi;

import lombok.Builder;
import lombok.Data;

import java.util.List;
import java.util.Map;

/**
 * 消息通知端口。统一封装邮件 / 短信 / 站内信 / Webhook 卡片，
 * 模板渲染、品牌继承、发送日志均由实现方处理。
 */
public interface NotificationPort {

    /** 按模板编码发送。locale 为空时使用收件人偏好或租户默认语言。 */
    SendResult send(SendRequest request);

    List<SendResult> sendBatch(List<SendRequest> requests);

    /** 渲染预览，不落发送日志。 */
    String preview(String templateCode, String locale, Map<String, Object> variables);

    @Data
    @Builder
    class SendRequest {
        private Long tenantId;
        private String channel;
        private String templateCode;
        private String scene;
        private String locale;
        private List<String> recipients;
        private Long recipientUserId;
        private String recipientName;
        @Builder.Default
        private Map<String, Object> variables = new java.util.LinkedHashMap<>();
        /** 关联的事件 ID，便于将通知与审计事件关联 */
        private String relatedEventId;
        private String bizType;
        private String bizId;
        private boolean recordInbox;
    }

    @Data
    @Builder
    class SendResult {
        private boolean success;
        private String channel;
        private String recipient;
        private String providerMessageId;
        private String errorCode;
        private String errorMessage;
        private Long sendLogId;
    }
}
