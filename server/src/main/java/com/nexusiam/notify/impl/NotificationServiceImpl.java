package com.nexusiam.notify.impl;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.template.SendLogService;
import com.nexusiam.template.TemplateService;
import com.nexusiam.template.entity.MsgTemplateEntity;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * 通知服务实现：模板渲染（含品牌变量自动注入）→ 收件人解析 → 渠道分发 → 发送日志。
 * 默认异步执行（nexusiam.mail.send-async），用户目录不可用时降级为显式收件人。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class NotificationServiceImpl implements NotificationPort {

    private final TemplateService templateService;
    private final SendLogService sendLogService;
    private final MessageDeliverer deliverer;
    private final NotificationAsyncWorker worker;
    private final NotifyProperties properties;
    private final com.nexusiam.template.mail.MailConfigService mailConfigService;
    private final com.nexusiam.template.sms.SmsConfigService smsConfigService;

    /** 一个具体的收件目标。 */
    private record Recipient(String address, Long userId, String name, String locale) {
    }

    @Override
    public SendResult send(SendRequest request) {
        List<SendResult> results = dispatch(request);
        return results.isEmpty() ? SendResult.builder()
                .success(false)
                .channel(request.getChannel())
                .errorCode("NO_RECIPIENT")
                .errorMessage("没有可用的收件人")
                .build() : results.get(0);
    }

    @Override
    public List<SendResult> sendBatch(List<SendRequest> requests) {
        List<SendResult> results = new ArrayList<>();
        if (requests == null) {
            return results;
        }
        for (SendRequest request : requests) {
            try {
                results.addAll(dispatch(request));
            } catch (BizException e) {
                results.add(SendResult.builder()
                        .success(false)
                        .channel(request.getChannel())
                        .errorCode(e.getErrorCode() == null ? "SEND_FAILED" : e.getErrorCode().name())
                        .errorMessage(e.getMessage())
                        .build());
            } catch (Exception e) {
                log.warn("batch notify failed: {}", e.getMessage());
                results.add(SendResult.builder()
                        .success(false)
                        .channel(request.getChannel())
                        .errorCode("SEND_FAILED")
                        .errorMessage(e.getMessage())
                        .build());
            }
        }
        return results;
    }

    @Override
    public String preview(String templateCode, String locale, Map<String, Object> variables) {
        TemplateService.RenderedMessage rendered = templateService.renderByCode(currentTenant(), templateCode,
                locale, variables);
        return rendered.getContent();
    }

    // ============================== 内部实现 ==============================

    private List<SendResult> dispatch(SendRequest request) {
        Long tenantId = request.getTenantId() == null ? currentTenant() : request.getTenantId();
        MsgTemplateEntity template = templateService.findByCode(tenantId, request.getTemplateCode());
        if (template == null) {
            throw new BizException(ErrorCode.TEMPLATE_NOT_FOUND,
                    "消息模板不存在: " + request.getTemplateCode());
        }
        String channel = (request.getChannel() == null || request.getChannel().isBlank()
                ? template.getChannel() : request.getChannel()).toUpperCase();
        List<Recipient> recipients = resolveRecipients(tenantId, request, channel);
        if (recipients.isEmpty()) {
            return List.of();
        }

        Map<String, TemplateService.RenderedMessage> renderedByLocale = new LinkedHashMap<>();
        List<SendResult> results = new ArrayList<>();
        for (Recipient recipient : recipients) {
            String locale = request.getLocale() != null && !request.getLocale().isBlank()
                    ? request.getLocale() : recipient.locale();
            TemplateService.RenderedMessage rendered = renderedByLocale.computeIfAbsent(
                    locale == null ? "" : locale,
                    key -> templateService.renderTemplate(tenantId, template,
                            key.isBlank() ? null : key, request.getVariables()));

            Long sendLogId = sendLogService.createPending(tenantId, channel, template.getCode(), template.getId(),
                    template.getScene(), rendered.getLocale(), recipient.address(), recipient.name(),
                    rendered.getSubject(), rendered.getContent(), providerOf(channel, tenantId),
                    rendered.getVariables(), request.getRelatedEventId()).getId();

            MessageDeliverer.DeliveryTask task = MessageDeliverer.DeliveryTask.builder()
                    .tenantId(tenantId)
                    .channel(channel)
                    .recipient(recipient.address())
                    .recipientUserId(recipient.userId())
                    .recipientName(recipient.name())
                    .locale(rendered.getLocale())
                    .sendLogId(sendLogId)
                    .rendered(rendered)
                    .relatedEventId(request.getRelatedEventId())
                    .bizType(request.getBizType())
                    .bizId(request.getBizId())
                    .recordInbox(request.isRecordInbox())
                    .build();

            if (properties.isSendAsync()) {
                worker.submit(() -> deliverer.deliver(task));
                results.add(SendResult.builder()
                        .success(true)
                        .channel(channel)
                        .recipient(recipient.address())
                        .sendLogId(sendLogId)
                        .build());
            } else {
                results.add(deliverer.deliver(task));
            }
        }
        return results;
    }

    /**
     * 收件人解析：显式收件人优先；否则通过用户目录端口按 userId 取邮箱 / 手机号。
     * 目录未装配时自动降级，不抛异常。
     */
    private List<Recipient> resolveRecipients(Long tenantId, SendRequest request, String channel) {
        List<Recipient> recipients = new ArrayList<>();
        if ("WEBHOOK".equals(channel)) {
            recipients.add(new Recipient("webhook", request.getRecipientUserId(), request.getRecipientName(),
                    request.getLocale()));
            return recipients;
        }
        Optional<String> directoryLocale = deliverer.resolveLocale(tenantId, request.getRecipientUserId());
        Optional<String> directoryName = deliverer.resolveDisplayName(tenantId, request.getRecipientUserId());
        if (request.getRecipients() != null && !request.getRecipients().isEmpty()) {
            for (String address : request.getRecipients()) {
                if (address == null || address.isBlank()) {
                    continue;
                }
                recipients.add(new Recipient(address.trim(), request.getRecipientUserId(),
                        request.getRecipientName() != null ? request.getRecipientName() : directoryName.orElse(null),
                        request.getLocale() != null ? request.getLocale() : directoryLocale.orElse(null)));
            }
            return recipients;
        }
        if (request.getRecipientUserId() != null) {
            // 站内信的收件人为用户本人：deliverInbox 依据 recipientUserId 定位，地址列仅作留痕。
            // 若同时反查邮箱/手机号，未绑定任何联系方式的用户将收不到站内信，且该失败是静默的
            if ("INBOX".equals(channel)) {
                recipients.add(new Recipient(String.valueOf(request.getRecipientUserId()),
                        request.getRecipientUserId(),
                        request.getRecipientName() != null ? request.getRecipientName() : directoryName.orElse(null),
                        request.getLocale() != null ? request.getLocale() : directoryLocale.orElse(null)));
                return recipients;
            }
            Optional<String> address = deliverer.resolveAddress(tenantId, request.getRecipientUserId(), channel);
            if (address.isPresent() && !address.get().isBlank()) {
                recipients.add(new Recipient(address.get(), request.getRecipientUserId(),
                        request.getRecipientName() != null ? request.getRecipientName() : directoryName.orElse(null),
                        request.getLocale() != null ? request.getLocale() : directoryLocale.orElse(null)));
            } else {
                log.warn("通知收件人解析失败 tenant={} userId={} channel={}", tenantId,
                        request.getRecipientUserId(), channel);
            }
        }
        return recipients;
    }

    private String providerOf(String channel, Long tenantId) {
        try {
            if ("EMAIL".equals(channel)) {
                var config = mailConfigService.resolveDefault(tenantId);
                return config == null ? properties.getDefaultProvider() : config.getProvider();
            }
            if ("SMS".equals(channel)) {
                var config = smsConfigService.resolveDefault(tenantId);
                return config == null ? "MOCK" : config.getProvider();
            }
        } catch (Exception e) {
            log.debug("resolve provider failed: {}", e.getMessage());
        }
        return channel;
    }

    private static Long currentTenant() {
        Long tenantId = SecurityUtils.currentTenantId();
        return tenantId == null ? 0L : tenantId;
    }
}
