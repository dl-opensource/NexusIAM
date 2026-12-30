package com.nexusiam.governance.service;

import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.governance.support.GovNotice;
import com.nexusiam.notify.impl.InboxService;
import com.nexusiam.notify.spi.NotificationPort;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * 治理模块的统一通知出口。
 *
 * <p>复用现有的通知/站内信模块，而不是自己写一套：审批与审查通知的送达日志、品牌变量注入、
 * 多语言渲染、异步投递都已经由 {@code NotificationServiceImpl} + {@code MessageDeliverer} 做好。</p>
 *
 * <p>两条链路的分工是刻意设计的：</p>
 * <ul>
 *   <li><b>站内信</b>直接调 {@link InboxService#write} 落库，不经模板。审批待办是安全产品的硬需求，
 *       不能因为租户删了模板、或者模板变量对不上就发不出去。</li>
 *   <li><b>邮件 / Webhook / 短信</b>走 {@link NotificationPort#send}，{@code recordInbox} 显式置 false，
 *       否则 {@code MessageDeliverer} 会再写一条站内信造成重复。</li>
 * </ul>
 *
 * <p>任何一条外部渠道失败都只记日志、不抛出：通知是审批的副作用，副作用失败不应该把已经做出的
 * 审批决定回滚掉。模板缺失（租户没配短信模板是常态）降级为 debug，避免刷屏。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class GovNotifier {

    private static final String DEFAULT_CHANNELS = GovConstants.CHANNEL_INBOX;

    private final InboxService inboxService;
    private final ObjectProvider<NotificationPort> notificationPort;

    /**
     * 发送通知。
     *
     * @param tenantId 收件人所属租户
     * @param userIds  收件人；为空时静默返回（例如节点没有解析出审批人）
     * @param channels 逗号分隔的渠道，取自 {@code nxi_approval_flow.notify_channels}，为空则只发站内信
     * @param notice   通知内容
     */
    public void send(Long tenantId, Collection<Long> userIds, String channels, GovNotice notice) {
        Set<Long> recipients = GovDirectory.distinct(userIds);
        if (recipients.isEmpty() || notice == null) {
            return;
        }
        Set<String> targetChannels = parseChannels(channels);
        writeInbox(tenantId, recipients, notice);
        if (targetChannels.size() == 1 && targetChannels.contains(GovConstants.CHANNEL_INBOX)) {
            return;
        }
        NotificationPort port = notificationPort.getIfAvailable();
        if (port == null) {
            log.debug("通知端口未装配，跳过外部渠道 tenant={} scene={}", tenantId, notice.getScene());
            return;
        }
        Map<String, Object> variables = notice.templateVariables();
        for (String channel : targetChannels) {
            if (GovConstants.CHANNEL_INBOX.equals(channel)) {
                continue;
            }
            String templateCode = templateCodeOf(channel, notice.getScene());
            if (templateCode == null) {
                log.debug("渠道 {} 没有对应场景 {} 的内置模板，跳过", channel, notice.getScene());
                continue;
            }
            for (Long userId : recipients) {
                sendExternal(port, tenantId, channel, templateCode, notice, userId, variables);
            }
        }
    }

    /** 站内信：逐个收件人写入，单人失败不影响其他人。 */
    private void writeInbox(Long tenantId, Set<Long> recipients, GovNotice notice) {
        for (Long userId : recipients) {
            try {
                inboxService.write(tenantId, userId, GovConstants.INBOX_CATEGORY,
                        notice.getTitle(), notice.getBody(), levelOf(notice.getLevel()),
                        notice.getLinkUrl(), notice.getBizType(), notice.getBizId(), null);
            } catch (Exception e) {
                log.warn("审批站内信写入失败 tenant={} userId={} bizType={}: {}",
                        tenantId, userId, notice.getBizType(), e.getMessage());
            }
        }
    }

    private void sendExternal(NotificationPort port, Long tenantId, String channel, String templateCode,
                              GovNotice notice, Long userId, Map<String, Object> variables) {
        try {
            NotificationPort.SendResult result = port.send(NotificationPort.SendRequest.builder()
                    .tenantId(tenantId)
                    .channel(channel)
                    .templateCode(templateCode)
                    .scene(notice.getScene())
                    .recipientUserId(userId)
                    .recipientName(notice.getRecipientName())
                    .variables(variables)
                    .bizType(notice.getBizType())
                    .bizId(notice.getBizId())
                    // 站内信已由 writeInbox 直接落库，这里必须关掉，否则同一件事会出现两条
                    .recordInbox(false)
                    .build());
            if (result != null && !result.isSuccess()) {
                logFailure(channel, templateCode, userId, result.getErrorCode(), result.getErrorMessage());
            }
        } catch (Exception e) {
            logFailure(channel, templateCode, userId, e.getClass().getSimpleName(), e.getMessage());
        }
    }

    private void logFailure(String channel, String templateCode, Long userId, String code, String message) {
        if (code != null && code.contains("TEMPLATE_NOT_FOUND")) {
            log.debug("通知模板缺失 channel={} template={} userId={}", channel, templateCode, userId);
            return;
        }
        log.warn("治理通知发送失败 channel={} template={} userId={} code={} msg={}",
                channel, templateCode, userId, code, message);
    }

    /**
     * 渠道 → 内置模板编码。
     *
     * <p>只映射 {@code TemplateSeedData} 里真实存在的模板：短信没有 NOTIFY / ACCESS_REVIEW /
     * PERMISSION_CHANGE 场景的内置模板，返回 null 直接跳过，而不是发一次注定失败的请求。</p>
     */
    private static String templateCodeOf(String channel, String scene) {
        String normalizedScene = scene == null || scene.isBlank() ? "NOTIFY" : scene.trim().toUpperCase();
        String slug = normalizedScene.toLowerCase().replace('_', '-');
        return switch (channel) {
            case GovConstants.CHANNEL_EMAIL -> "builtin.email." + slug;
            // Webhook 只有一张通用通知卡片模板，所有场景共用
            case GovConstants.CHANNEL_WEBHOOK -> "builtin.webhook.notify-card";
            default -> null;
        };
    }

    private static String levelOf(String level) {
        if (level == null || level.isBlank()) {
            return "INFO";
        }
        String upper = level.trim().toUpperCase();
        return InboxService.LEVELS.contains(upper) ? upper : "INFO";
    }

    private static Set<String> parseChannels(String channels) {
        Set<String> result = new LinkedHashSet<>();
        String source = channels == null || channels.isBlank() ? DEFAULT_CHANNELS : channels;
        for (String part : source.split("[,;\\s]+")) {
            String token = part.trim().toUpperCase();
            if (!token.isEmpty()) {
                result.add(token);
            }
        }
        if (result.isEmpty()) {
            result.add(GovConstants.CHANNEL_INBOX);
        }
        return result;
    }
}
