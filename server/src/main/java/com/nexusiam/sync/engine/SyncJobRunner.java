package com.nexusiam.sync.engine;

import com.nexusiam.config.AsyncConfig;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

/**
 * 把 {@link SyncEngine#executeJob(Long, Long, String, boolean)} 丢到同步线程池上执行的薄壳。
 *
 * <p>为什么需要它：{@code SyncEngine.startSync} 需要「提交异步任务」，而 {@code @Async} 依赖
 * Spring AOP 代理，同类内部自调用不会走代理，所以异步入口必须放在另一个 Bean 上。同时
 * {@code SyncEngine} 依赖本类、本类又依赖 {@code SyncEngine}，因此这里用
 * {@link ObjectProvider} 延迟取 Bean，让 Spring 看不到循环引用（Boot 2.6+ 默认禁止循环依赖），
 * 而 {@code SyncEngine} 那一侧保持硬依赖，代理与 {@code @Async} 都正常工作。</p>
 *
 * <p>线程池 {@code AsyncConfig.EXECUTOR_SYNC}：core 1 / max 4 / queue 200 / CallerRunsPolicy。
 * 队列达到上限时任务退化为调用线程同步执行——此时 Redis 锁仍然由 {@code SyncEngine.executeJob}
 * 的 {@code finally} 释放，不会出现锁泄漏，只是接口响应变慢。</p>
 *
 * <p>{@code AsyncConfig} 的 {@code TaskDecorator} 会把 MDC 与 {@code TenantContext} 带进异步线程，
 * 但不会带 {@link SyncContext}；{@link SyncContext} 是引擎在每次调用 {@code UserWritePort} 前后
 * 就地 begin/end 的线程本地标记，天然只存在于执行线程上，无需跨线程传递。</p>
 */
@Slf4j
@Component
public class SyncJobRunner {

    private final ObjectProvider<SyncEngine> engineProvider;
    private final SyncLock syncLock;

    public SyncJobRunner(ObjectProvider<SyncEngine> engineProvider, SyncLock syncLock) {
        this.engineProvider = engineProvider;
        this.syncLock = syncLock;
    }

    /**
     * 异步执行一个已经建好 {@code nxi_sync_job} 行、并且已经拿到 Redis 锁的同步任务。
     *
     * @param jobId        nxi_sync_job.id
     * @param sourceId     身份源 ID。由调用方带上而不是让引擎去任务行里读：万一任务行不可见，
     *                     引擎仍然能释放这把锁，不会把身份源锁到 30 分钟 TTL 到期
     * @param lockToken    {@code SyncLock.tryLock} 返回的持有者令牌，用于 Lua compare-and-delete 释放
     * @param thenOutbound 入站阶段结束后是否接着推出站阶段（{@code BIDIRECTIONAL} 一次触发）。
     *                     出站阶段在同一把锁、同一个线程里链式执行，并自己建一条任务行
     */
    @Async(AsyncConfig.EXECUTOR_SYNC)
    public void run(Long jobId, Long sourceId, String lockToken, boolean thenOutbound) {
        try {
            engineProvider.getObject().executeJob(jobId, sourceId, lockToken, thenOutbound);
        } catch (RuntimeException e) {
            // executeJob 内部已捕获几乎所有异常并写了 FAILED，此处只覆盖「引擎本身未启动」的情况。
            // 锁的释放同样由 executeJob 负责；如果连它都没进去（比如 Bean 取不到），这里补一次释放，
            // 否则该身份源要等到锁的 30 分钟 TTL 到期才能重试。release 是 Lua 比对令牌后才删，重复调用无害。
            log.error("[sync] 同步任务异步执行异常 jobId={}", jobId, e);
            syncLock.release(sourceId, lockToken);
        }
    }
}
