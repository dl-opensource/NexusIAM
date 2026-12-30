package com.nexusiam.auth.oidc;

import com.nexusiam.session.impl.RedisLockSupport;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.Map;

/**
 * OIDC 令牌数据保留期清理的调度外壳，逻辑全在 {@link OidcTokenCleanupService}。
 *
 * <p>照 {@code SessionCleanupTask} 的结构写：单一职责的 {@code @Component}、
 * {@code fixedDelayString} 用 {@code ${…:default}} 占位、{@code RedisLockSupport.runWithLock}
 * 做多节点互斥、抢不到锁时 {@code log.debug} 而不是 {@code warn}——另一个节点正在做，这不是异常。</p>
 *
 * <p>{@code RedisLockSupport} 住在 {@code session.impl} 但类注释写的是「供定时任务在多实例部署下互斥执行」，
 * 是个通用组件；本类是它第一个跨模块的使用方。另一条路是照 {@code UserGroupService} 那样
 * 就地再写一遍 SETNX，那只会多出一份需要各自维护的锁实现。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class OidcTokenCleanupTask {

    private static final String LOCK_NAME = "oidc:token-cleanup";
    private static final Duration LOCK_TTL = Duration.ofMinutes(10);

    private final OidcTokenCleanupService cleanupService;
    private final OidcTokenProperties properties;
    private final RedisLockSupport lockSupport;

    @Scheduled(fixedDelayString = "${nexusiam.oidc.cleanup-interval-millis:3600000}", initialDelay = 60000)
    public void cleanup() {
        if (!properties.isEnabled()) {
            return;
        }
        boolean executed = lockSupport.runWithLock(LOCK_NAME, LOCK_TTL, () -> {
            Map<String, Integer> deleted = cleanupService.cleanup();
            int total = deleted.values().stream().mapToInt(Integer::intValue).sum();
            if (total > 0) {
                log.info("OIDC 令牌数据保留期清理完成: {}", deleted);
            } else {
                log.debug("OIDC 令牌数据保留期清理：无可清理数据");
            }
        });
        if (!executed) {
            log.debug("其他节点正在执行 OIDC 令牌数据清理，本次跳过");
        }
    }
}
