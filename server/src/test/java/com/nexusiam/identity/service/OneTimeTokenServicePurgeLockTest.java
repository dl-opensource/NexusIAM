package com.nexusiam.identity.service;

import com.nexusiam.audit.AuditService;
import com.nexusiam.identity.mapper.OneTimeTokenMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.session.impl.RedisLockSupport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.scheduling.annotation.Scheduled;

import java.lang.reflect.Method;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 一次性令牌每日清理的多节点互斥（纯 Mockito，无 Spring 上下文/DB/Redis）。
 *
 * <p>{@code purgeExpired} 是一条不带 LIMIT 的批量 DELETE。N 个副本同时到点执行，
 * N-1 条只会去和第一条抢同一批行的写锁：轻则 DELETE 互相等待、清理窗口被拉长，
 * 重则在大表上使 innodb_lock_wait_timeout 耗尽，连带影响正常的令牌签发与核销。</p>
 */
class OneTimeTokenServicePurgeLockTest {

    private static final String EXPECTED_LOCK = "identity:one-time-token-purge";

    private OneTimeTokenMapper tokenMapper;
    private RedisLockSupport lockSupport;
    private OneTimeTokenService service;

    @BeforeEach
    void setUp() {
        tokenMapper = mock(OneTimeTokenMapper.class);
        lockSupport = mock(RedisLockSupport.class);
        service = new OneTimeTokenService(tokenMapper, mock(UserMapper.class), mock(AuditService.class), lockSupport);
    }

    @Test
    @DisplayName("取得锁：清理照常执行一次")
    void purgeRunsWhenLockIsAcquired() {
        grantLock();
        when(tokenMapper.purgeExpired()).thenReturn(17);

        service.purgeExpired();

        verify(tokenMapper).purgeExpired();
    }

    @Test
    @DisplayName("未取得锁：不得发出 DELETE，否则两个节点会争用同一批行的写锁")
    void purgeIsSkippedWhenAnotherNodeHoldsTheLock() {
        service.purgeExpired();

        verify(tokenMapper, never()).purgeExpired();
    }

    @Test
    @DisplayName("锁名固定为 identity:one-time-token-purge，TTL 不短于一条无 LIMIT 批量 DELETE 的耗时")
    void lockNameAndTtlAreTheIntendedOnes() {
        service.purgeExpired();

        ArgumentCaptor<String> name = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Duration> ttl = ArgumentCaptor.forClass(Duration.class);
        verify(lockSupport).runWithLock(name.capture(), ttl.capture(), any(Runnable.class));
        assertEquals(EXPECTED_LOCK, name.getValue());
        assertTrue(ttl.getValue().toMinutes() >= 5,
                "TTL 短于清理耗时会让锁在半途过期，另一个节点重新起跑：" + ttl.getValue());
    }

    @Test
    @DisplayName("cron 走 ${属性:默认值} 占位，运维改配置即可调点，不用重新构建")
    void scheduleIsRetunableWithoutRebuild() throws Exception {
        Method method = OneTimeTokenService.class.getDeclaredMethod("purgeExpired");
        Scheduled scheduled = method.getAnnotation(Scheduled.class);

        assertEquals("${nexusiam.identity.one-time-token.purge-cron:0 40 3 * * ?}", scheduled.cron());
    }

    /** 使锁获取成功：实际执行 Runnable，否则用例通过也不能证明任务体被执行。 */
    private void grantLock() {
        when(lockSupport.runWithLock(anyString(), any(Duration.class), any(Runnable.class)))
                .thenAnswer(invocation -> {
                    ((Runnable) invocation.getArgument(2)).run();
                    return true;
                });
    }
}
