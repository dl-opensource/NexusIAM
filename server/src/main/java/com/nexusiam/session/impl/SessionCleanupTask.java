package com.nexusiam.session.impl;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * 过期会话清理。多实例部署时通过 Redis 分布式锁保证只有一个节点执行。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SessionCleanupTask {

    private static final String LOCK_EXPIRE_SESSIONS = "session:expire";
    private static final Duration LOCK_TTL = Duration.ofMinutes(5);

    private final SessionService sessionService;
    private final RedisLockSupport lockSupport;

    @Scheduled(fixedDelayString = "${nexusiam.session.cleanup-interval-millis:60000}", initialDelay = 20000)
    public void expireSessions() {
        boolean executed = lockSupport.runWithLock(LOCK_EXPIRE_SESSIONS, LOCK_TTL, sessionService::expireStaleSessions);
        if (!executed) {
            log.debug("其他节点正在执行过期会话清理，本次跳过");
        }
    }
}
