package com.nexusiam.policy.engine;

import com.nexusiam.mfa.impl.RedisKeys;
import com.nexusiam.policy.mapper.PolicyMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 跨节点策略缓存失效。用一个 Map 模拟 Redis，验证信号的产生、消费与不重复转发。
 */
class PolicyCacheCrossNodeTest {

    private PolicyMapper policyMapper;
    private Map<String, String> store;
    private ValueOperations<String, String> ops;
    private PolicyCache cache;
    private AtomicInteger reloads;

    @SuppressWarnings("unchecked")
    @BeforeEach
    void setUp() {
        reloads = new AtomicInteger();
        policyMapper = mock(PolicyMapper.class);
        when(policyMapper.selectActivePolicies(anyLong())).thenAnswer(call -> {
            reloads.incrementAndGet();
            return List.of();
        });
        when(policyMapper.selectRevisionSignature(anyLong())).thenReturn("0:0");

        store = new ConcurrentHashMap<>();
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        ops = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(ops);
        doAnswer(call -> store.get(call.getArgument(0))).when(ops).get(anyString());
        doAnswer(call -> {
            store.put(call.getArgument(0), call.getArgument(1));
            return null;
        }).when(ops).set(anyString(), anyString());

        cache = new PolicyCache(policyMapper, new PolicyEngineProperties(), redis);
    }

    /** 模拟「节点已运行一段时间」：先读取到一个信号，之后的变化才计为其他节点的变更。 */
    private void baseline() {
        store.put(RedisKeys.policyRevision(), "0:baseline");
        cache.pollRemoteRevision();
    }

    private int loads() {
        return reloads.get();
    }

    @Test
    @DisplayName("租户级失效广播的是该租户，不是全量")
    void tenantInvalidationPublishesThatTenant() {
        cache.invalidate(7L);

        assertThat(store.get(RedisKeys.policyRevision())).startsWith("7:");
    }

    @Test
    @DisplayName("平台策略变更广播全量失效")
    void platformInvalidationPublishesWildcard() {
        cache.invalidate(0L);

        assertThat(store.get(RedisKeys.policyRevision())).startsWith("*:");
    }

    @Test
    @DisplayName("同一租户连续两次变更，信号必须不同——否则其它节点看不出第二次")
    void repeatedInvalidationsProduceDistinctSignals() {
        cache.invalidate(7L);
        String first = store.get(RedisKeys.policyRevision());
        cache.invalidate(7L);

        assertThat(store.get(RedisKeys.policyRevision())).isNotEqualTo(first);
    }

    @Test
    @DisplayName("首次读到的信号只作基线，不失效")
    void firstObservedSignalIsOnlyABaseline() {
        store.put(RedisKeys.policyRevision(), "7:someone-else");
        cache.policiesFor(7L);
        int before = loads();

        cache.pollRemoteRevision();

        cache.policiesFor(7L);
        assertThat(loads()).isEqualTo(before);
    }

    @Test
    @DisplayName("收到别人的信号后本地失效，且绝不把信号再发一遍")
    void remoteSignalInvalidatesLocallyWithoutEcho() {
        baseline();
        cache.policiesFor(7L);
        int before = loads();
        store.put(RedisKeys.policyRevision(), "7:someone-else");

        cache.pollRemoteRevision();

        assertThat(store.get(RedisKeys.policyRevision())).isEqualTo("7:someone-else");
        cache.policiesFor(7L);
        assertThat(loads()).isGreaterThan(before);
    }

    @Test
    @DisplayName("别人只改了租户 7，租户 9 的缓存不该被牵连")
    void tenantSignalLeavesOtherTenantsCached() {
        baseline();
        cache.policiesFor(7L);
        cache.policiesFor(9L);
        int before = loads();
        store.put(RedisKeys.policyRevision(), "7:someone-else");

        cache.pollRemoteRevision();

        cache.policiesFor(9L);
        assertThat(loads()).isEqualTo(before);
    }

    @Test
    @DisplayName("全量信号清掉所有租户的缓存")
    void wildcardSignalClearsEveryTenant() {
        baseline();
        cache.policiesFor(7L);
        cache.policiesFor(9L);
        int before = loads();
        store.put(RedisKeys.policyRevision(), "*:someone-else");

        cache.pollRemoteRevision();

        cache.policiesFor(7L);
        cache.policiesFor(9L);
        assertThat(loads()).isEqualTo(before + 2);
    }

    @Test
    @DisplayName("认不出的信号按全量失效处理，不抛异常")
    void unparsableSignalFallsBackToFullInvalidation() {
        baseline();
        cache.policiesFor(7L);
        store.put(RedisKeys.policyRevision(), "not-a-tenant");

        assertThatCode(() -> cache.pollRemoteRevision()).doesNotThrowAnyException();

        assertThat(cache.stats().get("tenantsCached")).isEqualTo(0);
    }

    @Test
    @DisplayName("Redis 写失败不影响本地失效，也不把异常抛给写操作")
    void redisWriteFailureDegradesToTtl() {
        doThrow(new IllegalStateException("redis down")).when(ops).set(anyString(), anyString());
        cache.policiesFor(7L);
        int before = loads();

        assertThatCode(() -> cache.invalidate(7L)).doesNotThrowAnyException();

        cache.policiesFor(7L);
        assertThat(loads()).isGreaterThan(before);
    }

    @Test
    @DisplayName("Redis 读失败只是这一轮收不到信号，下一轮照常")
    void redisReadFailureIsTransient() {
        baseline();
        cache.policiesFor(7L);
        doThrow(new IllegalStateException("redis down")).when(ops).get(anyString());

        assertThatCode(() -> cache.pollRemoteRevision()).doesNotThrowAnyException();

        doAnswer(call -> store.get(call.getArgument(0))).when(ops).get(anyString());
        store.put(RedisKeys.policyRevision(), "7:someone-else");
        int before = loads();
        cache.pollRemoteRevision();
        cache.policiesFor(7L);
        assertThat(loads()).isGreaterThan(before);
    }

    @Test
    @DisplayName("自己发出的信号不会被自己的下一轮轮询再处理一次")
    void ownSignalIsNotReprocessed() {
        cache.policiesFor(7L);
        cache.invalidate(7L);
        cache.policiesFor(7L);
        int before = loads();

        cache.pollRemoteRevision();

        cache.policiesFor(7L);
        assertThat(loads()).isEqualTo(before);
    }
}