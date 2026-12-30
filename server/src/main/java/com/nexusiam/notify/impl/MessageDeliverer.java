package com.nexusiam.notify.impl;

import com.nexusiam.common.api.BizException;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.template.SendLogService;
import com.nexusiam.template.TemplateService;
import com.nexusiam.template.mail.MailConfigService;
import com.nexusiam.template.mail.MailDispatchService;
import com.nexusiam.template.mail.MailModels;
import com.nexusiam.template.sms.SmsConfigService;
import com.nexusiam.template.sms.SmsSenders;
import com.nexusiam.webhook.WebhookDispatcher;
import com.nexusiam.webhook.WebhookProperties;
import com.nexusiam.webhook.WebhookService;
import com.nexusiam.webhook.entity.WebhookEntity;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * 消息投递执行器：按渠道分发到邮件 / 短信 / 站内信 / Webhook，
 * 负责限流、失败重试与发送日志状态流转。同步执行，异步由 NotificationAsyncWorker 包装。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class MessageDeliverer {

    private final MailConfigService mailConfigService;
    private final MailDispatchService mailDispatchService;
    private final SmsConfigService smsConfigService;
    private final SmsSenders.SmsDispatchService smsDispatchService;
    private final SendLogService sendLogService;
    private final InboxService inboxService;
    private final WebhookService webhookService;
    private final WebhookDispatcher webhookDispatcher;
    private final WebhookProperties webhookProperties;
    private final ObjectProvider<UserDirectoryPort> userDirectoryProvider;

    @Data
    @Builder
    public static class DeliveryTask {
        private Long tenantId;
        private String channel;
        private String recipient;
        private Long recipientUserId;
        private String recipientName;
        private String locale;
        private Long sendLogId;
        private TemplateService.RenderedMessage rendered;
        private String relatedEventId;
        private String bizType;
        private String bizId;
        private boolean recordInbox;
    }

    public NotificationPort.SendResult deliver(DeliveryTask task) {
        try {
            return switch (task.getChannel()) {
                case "EMAIL" -> deliverEmail(task);
                case "SMS" -> deliverSms(task);
                case "INBOX" -> deliverInbox(task);
                case "WEBHOOK" -> deliverWebhook(task);
                default -> failure(task, "UNSUPPORTED_CHANNEL", "不支持的通知渠道: " + task.getChannel());
            };
        } catch (BizException e) {
            return failure(task, e.getErrorCode() == null ? "SEND_FAILED" : e.getErrorCode().name(), e.getMessage());
        } catch (Exception e) {
            log.warn("notify deliver failed channel={} recipient={}: {}",
                    task.getChannel(), task.getRecipient(), e.getMessage());
            return failure(task, "SEND_FAILED", e.getMessage());
        }
    }

    // ============================== 邮件 ==============================

    private NotificationPort.SendResult deliverEmail(DeliveryTask task) {
        var config = mailConfigService.resolveDefault(task.getTenantId());
        if (config == null) {
            return failure(task, "MAIL_CONFIG_MISSING", "未配置可用的邮件通道");
        }
        mailConfigService.acquireQuota(config);
        MailModels.MailMessage message = MailModels.MailMessage.builder()
                .to(List.of(task.getRecipient()))
                .subject(task.getRendered().getSubject())
                .html(isHtml(task.getRendered()) ? task.getRendered().getContent() : null)
                .text(isHtml(task.getRendered()) ? null : task.getRendered().getContent())
                .build();
        MailModels.SendOutcome outcome = sendWithRetry(task.getSendLogId(), () -> mailDispatchService.send(config,
                mailConfigService.decryptPassword(config), mailConfigService.decryptApiKey(config), message));
        if (outcome.isSuccess()) {
            sendLogService.markSent(task.getSendLogId(), outcome.getProviderMessageId());
            sendLogService.markDelivered(task.getSendLogId());
            if (task.isRecordInbox() && task.getRecipientUserId() != null) {
                writeInboxCopy(task);
            }
            return success(task, outcome.getProviderMessageId());
        }
        return failure(task, outcome.getErrorCode(), outcome.getErrorMessage());
    }

    // ============================== 短信 ==============================

    private NotificationPort.SendResult deliverSms(DeliveryTask task) {
        var config = smsConfigService.resolveDefault(task.getTenantId());
        if (config == null) {
            return failure(task, "SMS_CONFIG_MISSING", "未配置可用的短信通道");
        }
        Map<String, Object> params = task.getRendered().getVariables() == null
                ? Map.of() : task.getRendered().getVariables();
        SmsSenders.SmsMessage message = SmsSenders.SmsMessage.builder()
                .mobile(task.getRecipient())
                .content(task.getRendered().getContent())
                .signName(task.getRendered().getSmsSignName() == null
                        ? config.getSignName() : task.getRendered().getSmsSignName())
                .templateId(task.getRendered().getSmsTplId())
                .templateParams(params)
                .build();
        MailModels.SendOutcome outcome = sendWithRetry(task.getSendLogId(), () -> smsDispatchService.send(config,
                smsConfigService.decryptAccessKey(config), smsConfigService.decryptAccessSecret(config), message));
        if (outcome.isSuccess()) {
            sendLogService.markSent(task.getSendLogId(), outcome.getProviderMessageId());
            sendLogService.markDelivered(task.getSendLogId());
            if (task.isRecordInbox() && task.getRecipientUserId() != null) {
                writeInboxCopy(task);
            }
            return success(task, outcome.getProviderMessageId());
        }
        return failure(task, outcome.getErrorCode(), outcome.getErrorMessage());
    }

    // ============================== 站内信 ==============================

    private NotificationPort.SendResult deliverInbox(DeliveryTask task) {
        Long userId = resolveUserId(task);
        if (userId == null) {
            return failure(task, "RECIPIENT_UNRESOLVED", "无法确定站内信接收用户");
        }
        TemplateService.RenderedMessage rendered = task.getRendered();
        Long messageId = inboxService.write(task.getTenantId(), userId, categoryOf(rendered.getScene()),
                rendered.getSubject(), rendered.getContent(), levelOf(rendered.getScene()),
                stringVar(rendered, "actionUrl"), rendered.getScene(), task.getBizId(), task.getSendLogId());
        sendLogService.markSent(task.getSendLogId(), "inbox-" + messageId);
        sendLogService.markDelivered(task.getSendLogId());
        NotificationPort.SendResult result = success(task, "inbox-" + messageId);
        result.setRecipient(String.valueOf(userId));
        return result;
    }

    private Long resolveUserId(DeliveryTask task) {
        if (task.getRecipientUserId() != null) {
            return task.getRecipientUserId();
        }
        String recipient = task.getRecipient();
        if (recipient == null || recipient.isBlank()) {
            return null;
        }
        if (recipient.chars().allMatch(Character::isDigit)) {
            return Long.parseLong(recipient);
        }
        UserDirectoryPort directory = userDirectoryProvider.getIfAvailable();
        if (directory == null) {
            return null;
        }
        return directory.findByLoginId(task.getTenantId(), recipient)
                .map(principal -> principal.getId())
                .orElse(null);
    }

    // ============================== Webhook 卡片 ==============================

    private NotificationPort.SendResult deliverWebhook(DeliveryTask task) {
        TemplateService.RenderedMessage rendered = task.getRendered();
        String eventType = "notify." + (rendered.getScene() == null
                ? "message" : rendered.getScene().toLowerCase());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("eventId", task.getRelatedEventId() == null
                ? com.nexusiam.common.util.CodecUtils.uuid() : task.getRelatedEventId());
        body.put("eventType", eventType);
        body.put("tenantId", task.getTenantId());
        body.put("occurredAt", LocalDateTime.now().toString());
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("channel", "WEBHOOK");
        data.put("scene", rendered.getScene());
        data.put("title", rendered.getSubject());
        data.put("content", rendered.getContent());
        data.put("contentType", rendered.getContentType());
        data.put("bizType", task.getBizType());
        data.put("bizId", task.getBizId());
        if (rendered.getVariables() != null) {
            data.put("variables", rendered.getVariables());
        }
        body.put("data", data);

        List<WebhookEntity> subscribers = webhookService.findSubscribers(task.getTenantId(), eventType);
        if (subscribers.isEmpty()) {
            return failure(task, "NO_WEBHOOK_SUBSCRIBER", "没有订阅 " + eventType + " 的 Webhook");
        }
        List<String> failed = new ArrayList<>();
        String lastDeliveryId = null;
        for (WebhookEntity webhook : subscribers) {
            if (!WebhookService.matchesFilter(webhook.getFilterExpression(), body)) {
                continue;
            }
            try {
                var delivery = webhookDispatcher.deliver(webhook, String.valueOf(body.get("eventId")),
                        eventType, body);
                lastDeliveryId = String.valueOf(delivery.getId());
                if (!"SUCCESS".equals(delivery.getStatus())) {
                    failed.add(webhook.getName());
                }
            } catch (Exception e) {
                failed.add(webhook.getName());
            }
        }
        if (failed.size() == subscribers.size()) {
            return failure(task, "WEBHOOK_DELIVERY_FAILED", "全部 Webhook 投递失败: " + String.join(",", failed));
        }
        sendLogService.markSent(task.getSendLogId(), lastDeliveryId);
        sendLogService.markDelivered(task.getSendLogId());
        return success(task, lastDeliveryId);
    }

    // ============================== 通用 ==============================

    /** 失败重试：重试次数取 nexusiam.webhook.max-retries，指数退避。 */
    private MailModels.SendOutcome sendWithRetry(Long sendLogId,
                                                 java.util.function.Supplier<MailModels.SendOutcome> action) {
        int maxAttempts = Math.max(1, webhookProperties.getMaxRetries());
        MailModels.SendOutcome outcome = null;
        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            if (sendLogId != null) {
                sendLogService.incrementAttempt(sendLogId, attempt);
            }
            outcome = action.get();
            if (outcome.isSuccess()) {
                return outcome;
            }
            if (attempt < maxAttempts) {
                sleep(200L * (1L << Math.min(attempt - 1, 4)));
            }
        }
        return outcome;
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void writeInboxCopy(DeliveryTask task) {
        try {
            TemplateService.RenderedMessage rendered = task.getRendered();
            inboxService.write(task.getTenantId(), task.getRecipientUserId(), categoryOf(rendered.getScene()),
                    rendered.getSubject(), rendered.getContent(), levelOf(rendered.getScene()),
                    stringVar(rendered, "actionUrl"), rendered.getScene(), task.getBizId(), task.getSendLogId());
        } catch (Exception e) {
            log.warn("write inbox copy failed: {}", e.getMessage());
        }
    }

    private NotificationPort.SendResult success(DeliveryTask task, String providerMessageId) {
        return NotificationPort.SendResult.builder()
                .success(true)
                .channel(task.getChannel())
                .recipient(task.getRecipient())
                .providerMessageId(providerMessageId)
                .sendLogId(task.getSendLogId())
                .build();
    }

    private NotificationPort.SendResult failure(DeliveryTask task, String errorCode, String errorMessage) {
        if (task.getSendLogId() != null) {
            try {
                sendLogService.markFailed(task.getSendLogId(), 1, errorCode, errorMessage);
            } catch (Exception e) {
                log.warn("update send log failed: {}", e.getMessage());
            }
        }
        return NotificationPort.SendResult.builder()
                .success(false)
                .channel(task.getChannel())
                .recipient(task.getRecipient())
                .errorCode(errorCode)
                .errorMessage(errorMessage)
                .sendLogId(task.getSendLogId())
                .build();
    }

    private static boolean isHtml(TemplateService.RenderedMessage rendered) {
        return rendered.getContentType() == null || "HTML".equalsIgnoreCase(rendered.getContentType());
    }

    private static String stringVar(TemplateService.RenderedMessage rendered, String key) {
        Object value = rendered.getVariables() == null ? null : rendered.getVariables().get(key);
        return value == null ? null : String.valueOf(value);
    }

    /** 场景 → 站内信分类。 */
    static String categoryOf(String scene) {
        if (scene == null) {
            return "SYSTEM";
        }
        return switch (scene.toUpperCase()) {
            case "ANOMALY_LOGIN", "ALERT", "MFA_CODE" -> "SECURITY";
            case "ACCESS_REVIEW", "DELEGATION", "PERMISSION_CHANGE" -> "APPROVAL";
            case "WELCOME", "NOTIFY" -> "NOTIFY";
            default -> "SYSTEM";
        };
    }

    /** 场景 → 站内信级别。 */
    static String levelOf(String scene) {
        if (scene == null) {
            return "INFO";
        }
        return switch (scene.toUpperCase()) {
            case "ALERT", "ANOMALY_LOGIN" -> "WARN";
            case "ACCESS_REVIEW", "DELEGATION" -> "WARN";
            case "WELCOME" -> "SUCCESS";
            default -> "INFO";
        };
    }

    /** 从用户目录解析收件地址（邮箱 / 手机号），目录不可用时返回空。 */
    Optional<String> resolveAddress(Long tenantId, Long userId, String channel) {
        UserDirectoryPort directory = userDirectoryProvider.getIfAvailable();
        if (directory == null || userId == null) {
            return Optional.empty();
        }
        return directory.findById(tenantId, userId).map(principal -> "SMS".equals(channel)
                ? principal.getMobile() : principal.getEmail());
    }

    /** 从用户目录解析语言偏好。 */
    Optional<String> resolveLocale(Long tenantId, Long userId) {
        UserDirectoryPort directory = userDirectoryProvider.getIfAvailable();
        if (directory == null || userId == null) {
            return Optional.empty();
        }
        return directory.findById(tenantId, userId).map(principal -> principal.getLocale());
    }

    /** 从用户目录解析显示名。 */
    Optional<String> resolveDisplayName(Long tenantId, Long userId) {
        UserDirectoryPort directory = userDirectoryProvider.getIfAvailable();
        if (directory == null || userId == null) {
            return Optional.empty();
        }
        return directory.findById(tenantId, userId).map(principal -> principal.getDisplayName());
    }
}
