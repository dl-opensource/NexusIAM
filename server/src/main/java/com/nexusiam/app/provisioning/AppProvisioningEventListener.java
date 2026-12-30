package com.nexusiam.app.provisioning;

import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.config.AsyncConfig;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

/**
 * 监听身份事件，把账号变更翻译成下游开通投递。
 *
 * <p>与 {@code WebhookEventListener} 一样跑在 {@code notifyExecutor} 上：开号/改号是用户操作的
 * 附带动静，不能让下游 SCIM 端点的超时拖慢创建用户的请求。</p>
 *
 * <p><b>必须是 {@code AFTER_COMMIT}，不能是普通的 {@code @EventListener}。</b>
 * 普通监听在<b>发布那一刻</b>就把任务提交给线程池，而事件是在 {@code UserService.create()} 的
 * 事务里发的：异步线程完全可能在提交之前跑到 {@code selectById}，读不到这行新用户，
 * 于是命中「用户还没建好」的跳过分支——<b>这条事件永久丢了</b>。新建用户未必有后续改动，
 * 所以不会有「下一次事件」把它找回来：下游就是少一个人，而台账里连一行痕迹都没有。
 * {@code AFTER_COMMIT} 等事务提交后才提交任务（非事务发布靠 {@code fallbackExecution} 兼容），
 * 与 {@code AccountDisposalListener} 同一个理由、同一个写法。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AppProvisioningEventListener {

    private final AppProvisioningService provisioningService;

    @Async(AsyncConfig.EXECUTOR_NOTIFY)
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onIdentityEvent(IdentityEvent event) {
        try {
            provisioningService.enqueue(event);
        } catch (Exception e) {
            log.warn("开通入队失败 event={}: {}", event == null ? null : event.getEventType(), e.getMessage());
        }
    }
}
