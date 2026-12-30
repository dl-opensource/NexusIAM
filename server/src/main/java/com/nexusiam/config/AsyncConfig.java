package com.nexusiam.config;

import com.nexusiam.common.tenant.TenantContext;
import org.slf4j.MDC;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.task.TaskDecorator;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.scheduling.concurrent.ThreadPoolTaskScheduler;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Map;
import java.util.concurrent.Executor;
import java.util.concurrent.ThreadPoolExecutor;

@Configuration
@EnableAsync
@EnableScheduling
public class AsyncConfig {

    public static final String EXECUTOR_AUDIT = "auditExecutor";
    public static final String EXECUTOR_NOTIFY = "notifyExecutor";
    public static final String EXECUTOR_SYNC = "syncExecutor";

    /** 跨线程传递 MDC、租户上下文与安全上下文，保证异步任务的审计与日志仍带 traceId 与操作人。 */
    @Bean
    public TaskDecorator contextPropagatingDecorator() {
        return runnable -> {
            Map<String, String> mdc = MDC.getCopyOfContextMap();
            TenantContext.Ctx ctx = TenantContext.get();
            // TenantResolveFilter 在 Spring Security 认证之前执行完毕，TenantContext 中不含登录主体，
            // 不一起传递 SecurityContext 会使异步落库的审计全部记为 ANONYMOUS。
            SecurityContext security = SecurityContextHolder.getContext();
            return () -> {
                // 三个执行器均为 CallerRunsPolicy：队列满时该包装体直接在提交任务的请求线程上执行，
                // 因此收尾必须还原为进入前的状态而非一律清空，否则活跃请求会丢失租户与登录主体。
                Map<String, String> previousMdc = MDC.getCopyOfContextMap();
                TenantContext.Ctx previousCtx = TenantContext.get();
                SecurityContext previousSecurity = SecurityContextHolder.getContext();
                try {
                    if (mdc != null) {
                        MDC.setContextMap(mdc);
                    } else {
                        MDC.clear();
                    }
                    if (ctx != null) {
                        TenantContext.set(ctx);
                    }
                    SecurityContextHolder.setContext(security);
                    runnable.run();
                } finally {
                    if (previousMdc != null) {
                        MDC.setContextMap(previousMdc);
                    } else {
                        MDC.clear();
                    }
                    if (previousCtx != null) {
                        TenantContext.set(previousCtx);
                    } else {
                        TenantContext.clear();
                    }
                    SecurityContextHolder.setContext(previousSecurity);
                }
            };
        };
    }

    @Bean(name = EXECUTOR_AUDIT)
    public Executor auditExecutor(TaskDecorator decorator) {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(2);
        executor.setMaxPoolSize(8);
        executor.setQueueCapacity(5000);
        executor.setThreadNamePrefix("nxi-audit-");
        executor.setRejectedExecutionHandler(new ThreadPoolExecutor.CallerRunsPolicy());
        executor.setTaskDecorator(decorator);
        executor.initialize();
        return executor;
    }

    @Bean(name = EXECUTOR_NOTIFY)
    public Executor notifyExecutor(TaskDecorator decorator) {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(2);
        executor.setMaxPoolSize(16);
        executor.setQueueCapacity(2000);
        executor.setThreadNamePrefix("nxi-notify-");
        executor.setRejectedExecutionHandler(new ThreadPoolExecutor.CallerRunsPolicy());
        executor.setTaskDecorator(decorator);
        executor.initialize();
        return executor;
    }

    @Bean(name = EXECUTOR_SYNC)
    public Executor syncExecutor(TaskDecorator decorator) {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(4);
        executor.setQueueCapacity(200);
        executor.setThreadNamePrefix("nxi-sync-");
        executor.setRejectedExecutionHandler(new ThreadPoolExecutor.CallerRunsPolicy());
        executor.setTaskDecorator(decorator);
        executor.initialize();
        return executor;
    }

    @Bean
    public ThreadPoolTaskScheduler taskScheduler() {
        ThreadPoolTaskScheduler scheduler = new ThreadPoolTaskScheduler();
        scheduler.setPoolSize(4);
        scheduler.setThreadNamePrefix("nxi-sched-");
        scheduler.setWaitForTasksToCompleteOnShutdown(true);
        scheduler.setAwaitTerminationSeconds(20);
        scheduler.initialize();
        return scheduler;
    }
}
