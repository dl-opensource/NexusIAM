package com.nexusiam.notify.impl;

import com.nexusiam.config.AsyncConfig;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

/**
 * 异步投递包装器。独立成组件避免 @Async 自调用失效，
 * 租户与 MDC 上下文由 AsyncConfig 的 TaskDecorator 透传。
 */
@Slf4j
@Component
public class NotificationAsyncWorker {

    @Async(AsyncConfig.EXECUTOR_NOTIFY)
    public void submit(Runnable task) {
        try {
            task.run();
        } catch (Exception e) {
            log.warn("async notify task failed: {}", e.getMessage());
        }
    }
}
