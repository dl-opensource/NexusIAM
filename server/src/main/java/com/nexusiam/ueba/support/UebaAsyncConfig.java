package com.nexusiam.ueba.support;

import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.task.TaskDecorator;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionHandler;

/**
 * UEBA 专用异步执行器。
 *
 * <p>不复用 {@code AsyncConfig} 里已有的三个池的原因：它们全部是 {@code CallerRunsPolicy}，
 * 队列满时任务会<b>回到提交线程上同步执行</b>。实时检测的提交线程就是登录请求线程，
 * 因此一次「基线读取变慢 + 通知积压」的叠加会把几十毫秒的登录延长到几秒，
 * 而 UEBA 只是登录的旁路观测者，不应决定登录的耗时。</p>
 *
 * <p>因此这里单独开一个小池，并把拒绝策略换成「记日志后丢弃」：漏掉一次实时判定
 * 优于把判定移到登录线程上。漏掉的代价是有界的：{@code BATCH_TYPES} 里的
 * NEW_GEO / NEW_DEVICE / ANOMALY_HOUR / IMPOSSIBLE_TRAVEL 当晚的批量扫描会重新覆盖同一段审计历史，
 * 只有 DORMANT_ACCOUNT 是纯实时项，丢弃时会在日志里留下明确的一行供运维追查。</p>
 *
 * <p>{@code TaskDecorator} 沿用 {@code AsyncConfig} 里那唯一一个 Bean：
 * 检测过程中落库的告警审计必须带上触发它的那次登录的 traceId 与租户上下文，
 * 否则一条 CRITICAL 告警在审计链里查不到来源。</p>
 */
@Slf4j
@Configuration
public class UebaAsyncConfig {

    /** 实时检测执行器的 Bean 名，供 {@code @Async} 按名引用。 */
    public static final String EXECUTOR_UEBA = "uebaExecutor";

    /** 单次登录的实时检测只有几次索引查询，1 个常驻线程即可处理正常流量。 */
    private static final int CORE_POOL_SIZE = 1;

    /** 登录风暴时允许扩到 4 个线程；再多就会把数据库连接池抢光，反而拖慢登录本身。 */
    private static final int MAX_POOL_SIZE = 4;

    /** 缓冲 1000 次登录判定。按每秒 50 次登录算也有 20 秒余量，正常抖动不该丢任务。 */
    private static final int QUEUE_CAPACITY = 1000;

    @Bean(name = EXECUTOR_UEBA)
    public Executor uebaExecutor(TaskDecorator decorator) {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(CORE_POOL_SIZE);
        executor.setMaxPoolSize(MAX_POOL_SIZE);
        executor.setQueueCapacity(QUEUE_CAPACITY);
        executor.setThreadNamePrefix("nxi-ueba-");
        executor.setTaskDecorator(decorator);
        executor.setRejectedExecutionHandler(discardAndLog());
        executor.initialize();
        return executor;
    }

    /**
     * 丢弃并留痕。
     *
     * <p>刻意不抛异常：{@code @Async} 的提交动作发生在调用方线程上，抛出
     * {@code RejectedExecutionException} 会直接冒到登录流程里去。</p>
     */
    private RejectedExecutionHandler discardAndLog() {
        return (task, pool) -> log.warn(
                "UEBA 实时检测队列已满，本次登录判定被丢弃 active={} queued={} completed={}；"
                        + "若持续出现说明检测耗时超过登录速率，应调大 nexusiam.ueba 池或关闭 realtime-detection-enabled",
                pool.getPoolSize(), pool.getQueue().size(), pool.getCompletedTaskCount());
    }
}
