package com.nexusiam.common.event;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Component;

/**
 * 身份事件发布器。事件先在本进程内广播（Webhook、告警、UEBA 均为监听者），
 * 保证"身份即 API"下所有能力都能对事件作出反应。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class IdentityEventPublisher {

    private final ApplicationEventPublisher publisher;

    public void publish(IdentityEvent event) {
        if (event == null) {
            return;
        }
        log.debug("publishing identity event {} tenant={}", event.getEventType(), event.getTenantId());
        publisher.publishEvent(event);
    }

    public void publish(String eventType) {
        publish(IdentityEvent.of(eventType));
    }

    public void publish(String eventType, Long tenantId) {
        publish(IdentityEvent.of(eventType, tenantId));
    }
}
