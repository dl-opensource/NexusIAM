package com.nexusiam.authz.support;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.Arrays;
import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * 授权缓存失效时机单元测试（纯 Mockito，无 Spring 上下文/DB/Redis）。
 *
 * <p>关键点只有一条：<b>失效必须发生在事务提交之后</b>。在事务内就删缓存的话，
 * 并发读会在提交前把旧值重新写回缓存，提交后这份旧值还要再活一个 TTL，
 * 「刚回收的权限还能用一分钟」仍成立。</p>
 */
class AuthzCacheInvalidatorTest {

    @AfterEach
    void clearSynchronization() {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.clearSynchronization();
        }
    }

    @Test
    @DisplayName("没有事务时立即失效缓存")
    void evictsImmediatelyWithoutTransaction() {
        AuthzCache cache = mock(AuthzCache.class);

        new AuthzCacheInvalidator(cache).evictSubject(7L, "GROUP", 42L);

        verify(cache).evictSubject(7L, "GROUP", 42L);
    }

    @Test
    @DisplayName("有事务时推迟到提交之后再失效，提交前不动缓存")
    void defersEvictionUntilAfterCommit() {
        AuthzCache cache = mock(AuthzCache.class);
        TransactionSynchronizationManager.initSynchronization();

        new AuthzCacheInvalidator(cache).evictSubject(7L, "USER", 42L);

        verify(cache, never()).evictSubject(any(), any(), any());
        TransactionSynchronizationManager.getSynchronizations()
                .forEach(TransactionSynchronization::afterCommit);
        verify(cache).evictSubject(7L, "USER", 42L);
    }

    @Test
    @DisplayName("批量作废目录账号：每个账号各清一次，空名单与重复 id 不重复清")
    void evictsDirectorySubjectsOncePerAccount() {
        AuthzCache cache = mock(AuthzCache.class);

        new AuthzCacheInvalidator(cache).evictDirectorySubjects(7L, Arrays.asList(1L, 2L, 2L, null));

        verify(cache).evictSubject(7L, "USER", 1L);
        verify(cache).evictSubject(7L, "USER", 2L);
        verify(cache, times(2)).evictSubject(any(), any(), any());
    }

    @Test
    @DisplayName("主体类型或 id 为空时不做任何事")
    void ignoresIncompleteReferences() {
        AuthzCache cache = mock(AuthzCache.class);
        AuthzCacheInvalidator invalidator = new AuthzCacheInvalidator(cache);

        invalidator.evictSubject(7L, null, 42L);
        invalidator.evictSubject(7L, "USER", null);
        invalidator.evictDirectorySubjects(7L, List.of());

        verify(cache, never()).evictSubject(any(), any(), any());
    }
}
