package com.nexusiam.webhook;

import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.config.AsyncConfig;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

/**
 * 监听进程内身份事件，异步分发给匹配的 Webhook 订阅方。
 *
 * <p><b>必须是 {@code AFTER_COMMIT}，不能是普通的 {@code @EventListener}。</b>
 * Webhook 是出站动作：对端据此开号、停号、改权限。事件是在各服务的
 * {@code @Transactional} 方法里发的，普通监听在<b>发布那一刻</b>就把投递任务提交给线程池，
 * 事务还没提交——于是两件事都会发生：事务回滚了，对端仍收到了「用户已创建」；
 * 投递线程读到的还是旧状态，出去的是一份与最终结果对不上的通知。
 * {@code AFTER_COMMIT} 等事务提交后才提交任务（非事务发布靠 {@code fallbackExecution} 兼容），
 * 与 {@code AppProvisioningEventListener} 同一个理由、同一个写法。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class WebhookEventListener {

    private final WebhookDispatcher webhookDispatcher;

    @Async(AsyncConfig.EXECUTOR_NOTIFY)
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onIdentityEvent(IdentityEvent event) {
        if (event == null || event.getEventType() == null) {
            return;
        }
        try {
            webhookDispatcher.dispatch(event);
        } catch (Exception e) {
            log.warn("webhook dispatch failed for {}: {}", event.getEventType(), e.getMessage());
        }
    }
}
