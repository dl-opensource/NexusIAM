package com.nexusiam.mfa.impl.factor;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.template.TemplateSeedData;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * INTERNAL provider：通过站内信 + 前端轮询完成推送审批，不依赖任何移动端通道。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class InternalPushSender implements PushSender {

    /** 站内信通道的 provider 编码；{@code MfaPolicyService.supportedPushProviders()} 直接引用它。 */
    public static final String PROVIDER = "INTERNAL";

    private final Optional<NotificationPort> notificationPort;

    @Override
    public Set<String> providers() {
        return Set.of(PROVIDER);
    }

    @Override
    public int order() {
        return 100;
    }

    @Override
    public boolean send(PushMessage message) {
        if (notificationPort.isEmpty()) {
            log.info("[push:INTERNAL] NotificationPort 未就绪，挑战 {} 仅由前端轮询接口消费", message.getChallengeId());
            return true;
        }
        Map<String, Object> variables = new LinkedHashMap<>();
        variables.put("challengeId", message.getChallengeId());
        variables.put("title", message.getTitle());
        variables.put("content", message.getBody());
        variables.put("numberMatching", message.getNumberMatching());
        variables.put("actionUrl", message.getActionUrl());
        variables.put("context", JsonUtils.toMap(message.getContext()));
        try {
            notificationPort.get().send(NotificationPort.SendRequest.builder()
                    .tenantId(message.getTenantId())
                    .channel("INBOX")
                    // 模板编码必须取自内置清单：自造编码（如 "MFA_PUSH_APPROVAL"）在模板表中不存在，
                    // dispatch 一律抛 TEMPLATE_NOT_FOUND、send 返回 false，内置推送因子完全不可用
                    .templateCode(TemplateSeedData.builtinCode("INBOX", "MFA_CODE"))
                    .scene("MFA_CODE")
                    .recipientUserId(message.getUserId())
                    .variables(variables)
                    .bizType("MFA_PUSH")
                    .bizId(message.getChallengeId())
                    .recordInbox(true)
                    .build());
            return true;
        } catch (Exception e) {
            log.warn("send internal push inbox failed: {}", e.getMessage());
            return false;
        }
    }
}
