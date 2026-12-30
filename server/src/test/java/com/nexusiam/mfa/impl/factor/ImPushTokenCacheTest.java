package com.nexusiam.mfa.impl.factor;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * access_token 缓存的分键与降级（纯 Mockito，不连 Redis）。
 *
 * <p>发送器都是 {@code @Component} 单例，被所有请求、所有租户共用。令牌存进实例字段时，
 * A 租户的 access_token 会被用于发送 B 租户的消息，构成跨租户越权。
 * 因此 key 必须是「provider + tenantId + 凭据指纹」三段，且指纹是哈希而非凭据本身：
 * Redis key 会出现在 KEYS/SCAN 输出、慢日志与监控面板里。</p>
 */
class ImPushTokenCacheTest {

    private StringRedisTemplate redis;
    private ValueOperations<String, String> ops;
    private ImPushSenders.ImPushTokenCache cache;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        redis = mock(StringRedisTemplate.class);
        ops = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(ops);
        cache = new ImPushSenders.ImPushTokenCache(redis);
    }

    // ============================== 分键 ==============================

    @Test
    @DisplayName("同一份凭据、不同租户：key 必须不同，否则 A 租户的令牌会发给 B 租户")
    void keySeparatesTenantsHoldingTheSameCredentials() {
        assertNotEquals(ImPushSenders.ImPushTokenCache.key("DINGTALK", 1L, "AK", "SK"),
                ImPushSenders.ImPushTokenCache.key("DINGTALK", 2L, "AK", "SK"));
    }

    @Test
    @DisplayName("同一租户、不同凭据：key 必须不同，否则换了 appSecret 还在用旧令牌")
    void keySeparatesCredentialsInsideTheSameTenant() {
        assertNotEquals(ImPushSenders.ImPushTokenCache.key("DINGTALK", 1L, "AK", "SK-old"),
                ImPushSenders.ImPushTokenCache.key("DINGTALK", 1L, "AK", "SK-new"));
        assertNotEquals(ImPushSenders.ImPushTokenCache.key("DINGTALK", 1L, "AK-1", "SK"),
                ImPushSenders.ImPushTokenCache.key("DINGTALK", 1L, "AK-2", "SK"));
    }

    @Test
    @DisplayName("同一份凭据被两个通道共用时也不能互相命中")
    void keySeparatesProviders() {
        assertNotEquals(ImPushSenders.ImPushTokenCache.key("DINGTALK", 1L, "ID", "SECRET"),
                ImPushSenders.ImPushTokenCache.key("WECOM", 1L, "ID", "SECRET"));
    }

    @Test
    @DisplayName("同租户同凭据必须稳定命中同一个 key，否则缓存永远落空、每次都去撞厂商限流")
    void keyIsStableForTheSameInput() {
        assertEquals(ImPushSenders.ImPushTokenCache.key("FEISHU", 9L, "cli_x", "sec_x"),
                ImPushSenders.ImPushTokenCache.key("FEISHU", 9L, "cli_x", "sec_x"));
    }

    @Test
    @DisplayName("key 里只有凭据的 SHA-256，不出现明文——Redis key 会进 KEYS/SCAN 输出与监控面板")
    void keyNeverCarriesThePlaintextCredential() {
        String key = ImPushSenders.ImPushTokenCache.key("DINGTALK", 1L, "app-key-value", "app-secret-value");

        assertTrue(key.startsWith("nexusiam:mfa:push:token:DINGTALK:1:"), key);
        assertFalse(key.contains("app-secret-value"), key);
        assertFalse(key.contains("app-key-value"), key);
        // 指纹段是 SHA-256 的 64 位十六进制
        assertEquals(64, key.substring(key.lastIndexOf(':') + 1).length(), key);
    }

    @Test
    @DisplayName("tenantId 为空时退到 0，不抛 NPE")
    void keyToleratesAMissingTenant() {
        String withNull = ImPushSenders.ImPushTokenCache.key("DINGTALK", null, "AK", "SK");

        assertTrue(withNull.startsWith("nexusiam:mfa:push:token:DINGTALK:0:"), withNull);
        assertEquals(ImPushSenders.ImPushTokenCache.key("DINGTALK", 0L, "AK", "SK"), withNull);
    }

    // ============================== 有效期 ==============================

    @Test
    @DisplayName("写入时比厂商给的有效期提前 5 分钟过期，避免拿着已作废的令牌发消息")
    void putExpiresFiveMinutesBeforeTheVendorDoes() {
        cache.put("k", "tok", 7200L);

        assertEquals(Duration.ofSeconds(6900L), capturedTtl());
    }

    @Test
    @DisplayName("厂商给的有效期短于 5 分钟时保留 60 秒下限，不至于算出负 TTL 让 Redis 报错")
    void putKeepsAOneMinuteFloorForShortLivedTokens() {
        cache.put("k", "tok", 60L);

        assertEquals(Duration.ofSeconds(60L), capturedTtl());
    }

    @Test
    @DisplayName("读取：命中就返回，空白视为未命中")
    void getReturnsTheCachedTokenAndTreatsBlankAsAMiss() {
        when(ops.get(anyString())).thenReturn("tok-cached");
        assertEquals("tok-cached", cache.get("k"));

        when(ops.get(anyString())).thenReturn("   ");
        assertNull(cache.get("k"));
    }

    // ============================== 降级 ==============================

    @Test
    @DisplayName("Redis 不可用时只记日志、退化为实时换取：缓存是优化项，不得因短暂故障阻断登录")
    void redisOutageDegradesToALiveTokenFetch() {
        when(redis.opsForValue()).thenThrow(new IllegalStateException("connection refused"));

        assertNull(cache.get("k"));
        assertDoesNotThrow(() -> cache.put("k", "tok", 7200L));
    }

    private Duration capturedTtl() {
        ArgumentCaptor<Duration> ttl = ArgumentCaptor.forClass(Duration.class);
        verify(ops).set(eq("k"), eq("tok"), ttl.capture());
        return ttl.getValue();
    }
}
