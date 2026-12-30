package com.nexusiam.sso.federation.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 匿名联邦端点的按 IP 限流（纯 Mockito，不起 Redis）。
 *
 * <p>这一族端点需要单独计数器的原因：{@code TenantRateLimitFilter} 只对解析得出租户的请求计数
 * （平台级租户直接放行），而 ACS 与 SP 元数据本来就是匿名可达的，加进配额前缀也计不到一次调用。
 * 匿名 + 无计数 + CPU 密集（DOM 解析加逐张证书验签）构成最低成本的服务耗尽路径。</p>
 *
 * <p>三条容易被写错的性质单独固定：<b>窗口每次命中都顺延</b>（{@code INCR} 与 {@code EXPIRE} 是两次命令，
 * 中间被打断会留下一个永不过期的计数键，该 IP 此后每被使用一次就更接近永久封禁）；
 * <b>Redis 故障时拒绝而不是放行</b>；<b>键里不留明文 IP</b>（限流计数器不应成为一份可读的访问日志）。</p>
 */
class FederationAnonymousRateLimiterTest {

    private static final String IP = "203.0.113.77";
    private static final int ACS_LIMIT = 60;

    private StringRedisTemplate redis;
    private ValueOperations<String, String> values;
    private FederationAnonymousRateLimiter limiter;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        redis = mock(StringRedisTemplate.class);
        values = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(values);
        limiter = new FederationAnonymousRateLimiter(redis, ACS_LIMIT, 60, 30);
    }

    @Test
    @DisplayName("窗口内放行，超出阈值才拒：一次正常登录只会提交一次断言")
    void allowsUpToTheLimitAndRefusesBeyondIt() {
        when(values.increment(anyString())).thenReturn(1L, 2L, ACS_LIMIT + 1L);
        when(redis.getExpire(anyString(), eq(TimeUnit.SECONDS))).thenReturn(37L);

        limiter.acquireAssertionConsumer(IP);
        limiter.acquireAssertionConsumer(IP);

        FederationRateLimitedException error = assertThrows(FederationRateLimitedException.class,
                () -> limiter.acquireAssertionConsumer(IP));
        assertEquals(37L, error.retryAfter().getSeconds(),
                "提示里的等待秒数要取自计数键的真实剩余 TTL，写死一个数会导致无效等待");
        assertEquals(ACS_LIMIT, error.limit());
    }

    @Test
    @DisplayName("每次都重新顺延窗口：不留永不过期的计数键把一个 IP 永久锁死")
    void windowIsRefreshedOnEveryHit() {
        when(values.increment(anyString())).thenReturn(1L, 2L, 3L);

        limiter.acquireAssertionConsumer(IP);
        limiter.acquireAssertionConsumer(IP);
        limiter.acquireAssertionConsumer(IP);

        verify(values, times(3)).increment(anyString());
        verify(redis, times(3)).expire(anyString(), eq(Duration.ofMinutes(1)));
    }

    @Test
    @DisplayName("计数键按维度分开：拉元数据的流量不该把登录页的发起按钮一起限掉")
    void dimensionsAreCountedSeparately() {
        when(values.increment(anyString())).thenReturn(1L);

        limiter.acquireAssertionConsumer(IP);
        limiter.acquireAuthorize(IP);
        limiter.acquireSpMetadata(IP);

        ArgumentCaptor<String> key = ArgumentCaptor.forClass(String.class);
        verify(values, times(3)).increment(key.capture());
        List<String> keys = key.getAllValues();
        assertTrue(keys.stream().anyMatch(k -> k.contains(":acs:")), keys.toString());
        assertTrue(keys.stream().anyMatch(k -> k.contains(":authorize:")), keys.toString());
        assertTrue(keys.stream().anyMatch(k -> k.contains(":sp-metadata:")), keys.toString());
    }

    @Test
    @DisplayName("键里只有 IP 的摘要：限流计数器不该变成一份可以被读出来的访问日志")
    void keyCarriesADigestInsteadOfThePlainIp() {
        when(values.increment(anyString())).thenReturn(1L);

        limiter.acquireAssertionConsumer(IP);

        org.mockito.ArgumentCaptor<String> key = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(values).increment(key.capture());
        assertFalse(key.getValue().contains("203.0.113.77"), key.getValue());
        assertTrue(key.getValue().startsWith("nxi:sso:upstream:anon-rl:acs:"), key.getValue());
        String digest = key.getValue().substring("nxi:sso:upstream:anon-rl:acs:".length());
        assertEquals(64, digest.length(), "SHA-256 的十六进制形式是 64 个字符：" + digest);
    }

    @Test
    @DisplayName("不同来源各算各的：一个吵闹的 IP 不该把整条 ACS 限死")
    void differentIpsAreCountedApart() {
        when(values.increment(anyString())).thenReturn(1L, 1L, ACS_LIMIT + 1L);
        when(redis.getExpire(anyString(), eq(TimeUnit.SECONDS))).thenReturn(10L);

        limiter.acquireAssertionConsumer("198.51.100.1");
        limiter.acquireAssertionConsumer(IP);
        assertThrows(FederationRateLimitedException.class, () -> limiter.acquireAssertionConsumer(IP));
    }

    @Test
    @DisplayName("Redis 故障时拒绝请求（fail-close）：拿不到计数就放行等于没有这道闸")
    void redisOutageIsNotSilentlyAllowed() {
        when(values.increment(anyString())).thenThrow(new IllegalStateException("Redis 不可用"));

        IllegalStateException error = assertThrows(IllegalStateException.class,
                () -> limiter.acquireAssertionConsumer(IP));

        assertEquals("Redis 不可用", error.getMessage(),
                "异常必须原样冒出去，不能被包成一句「限流服务暂不可用」再放行");
    }

    @Test
    @DisplayName("阈值置 0 表示关掉这一维：完全不碰 Redis，而不是每个请求都抛错")
    void zeroLimitDisablesTheDimensionEntirely() {
        FederationAnonymousRateLimiter off =
                new FederationAnonymousRateLimiter(redis, 0, 0, 0);

        off.acquireAssertionConsumer(IP);
        off.acquireAuthorize(IP);
        off.acquireSpMetadata(IP);

        verify(values, never()).increment(anyString());
        verify(redis, never()).expire(anyString(), any(Duration.class));
    }
}
