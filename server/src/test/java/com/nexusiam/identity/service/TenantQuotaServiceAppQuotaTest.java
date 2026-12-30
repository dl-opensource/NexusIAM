package com.nexusiam.identity.service;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.service.AppService;
import com.nexusiam.asset.mapper.FileAssetMapper;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantQuotaGuard;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.mapper.UserMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 按应用维度的第二道速率限制。固定四项事实：
 *
 * <ol>
 *   <li><b>归属不明一律不限。</b>未注册的 client_id 是正常输入，应由授权服务器返回
 *       {@code invalid_client}；在此返回 429 会将配置错误表现为限流。</li>
 *   <li><b>计数键用应用主键，不用 client_id。</b>client_id 可被管理员改写，
 *       沿用旧键会使新旧标识各计一半，阈值实际翻倍。</li>
 *   <li><b>fail open。</b>Redis 与查库任一故障都放行，与租户配额同一口径。</li>
 *   <li><b>缓存只缓存查得到的应用。</b>缓存未命中的 client_id 会使任意字符串成为一个新键，
 *       而该输入由攻击者可控。</li>
 * </ol>
 */
class TenantQuotaServiceAppQuotaTest {

    private static final long TENANT = 7L;
    private static final long APP_ID = 42L;
    private static final String CLIENT_ID = "nxi_crm_web";

    private AppMapper appMapper;
    private StringRedisTemplate redis;
    private ValueOperations<String, String> valueOps;
    private TenantQuotaService service;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        appMapper = mock(AppMapper.class);
        redis = mock(StringRedisTemplate.class);
        valueOps = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(valueOps);
        service = new TenantQuotaService(mock(TenantMapper.class), mock(UserMapper.class), appMapper,
                mock(FileAssetMapper.class), redis, Optional.of(mock(TenantResolver.class)));
    }

    @Test
    @DisplayName("未注册的 client_id 不限，也不计数：那是 invalid_client 的活，不是配额的活")
    void anUnknownClientIsUnlimited() {
        when(appMapper.selectOne(any())).thenReturn(null);

        TenantQuotaGuard.ApiQuota quota = service.acquireAppRequest(CLIENT_ID);

        assertTrue(quota.allowed());
        assertEquals(0, quota.limit());
        verify(valueOps, never()).increment(anyString());
    }

    @Test
    @DisplayName("client_id 为空/空白时连库都不查")
    void aBlankClientIsUnlimitedWithoutALookup() {
        assertTrue(service.acquireAppRequest(null).allowed());
        assertTrue(service.acquireAppRequest("   ").allowed());

        verify(appMapper, never()).selectOne(any());
        verify(valueOps, never()).increment(anyString());
    }

    @Test
    @DisplayName("没配上限的应用一次都不计数：不限的应用不该为每个请求付一次 Redis 往返")
    void anAppWithoutALimitSkipsRedis() {
        when(appMapper.selectOne(any())).thenReturn(app(TENANT, null));

        assertTrue(service.acquireAppRequest(CLIENT_ID).allowed());

        verify(valueOps, never()).increment(anyString());
    }

    @Test
    @DisplayName("平台租户的应用不受限：与租户配额同一口径，平台自己的流量不该被某个客户的套餐卡住")
    void aPlatformAppIsUnlimited() {
        when(appMapper.selectOne(any())).thenReturn(app(TenantContext.PLATFORM_TENANT_ID, 600));

        TenantQuotaGuard.ApiQuota quota = service.acquireAppRequest(CLIENT_ID);

        assertTrue(quota.allowed());
        assertEquals(0, quota.limit());
        verify(valueOps, never()).increment(anyString());
    }

    @Test
    @DisplayName("上限 3：窗口内前 3 次放行，第 4 次被拒并给出窗口内的重试秒数")
    void theFourthRequestIsRejected() {
        when(appMapper.selectOne(any())).thenReturn(app(TENANT, 3));
        when(valueOps.increment(anyString())).thenReturn(1L, 2L, 3L, 4L);

        for (int i = 1; i <= 3; i++) {
            TenantQuotaGuard.ApiQuota quota = service.acquireAppRequest(CLIENT_ID);
            assertTrue(quota.allowed(), "第 " + i + " 次不该被拒");
            assertEquals(3, quota.limit());
            assertEquals(i, quota.used());
        }

        TenantQuotaGuard.ApiQuota rejected = service.acquireAppRequest(CLIENT_ID);
        assertFalse(rejected.allowed());
        assertEquals(4, rejected.used());
        assertTrue(rejected.retryAfterSeconds() >= 1 && rejected.retryAfterSeconds() <= 60,
                "重试秒数必须落在窗口长度内: " + rejected.retryAfterSeconds());
    }

    @Test
    @DisplayName("计数键用应用主键而不是 client_id：改名后新老实名不会各算一半")
    void theCounterKeyUsesTheAppId() {
        when(appMapper.selectOne(any())).thenReturn(app(TENANT, 600));
        when(valueOps.increment(anyString())).thenReturn(1L);

        service.acquireAppRequest(CLIENT_ID);

        ArgumentCaptor<String> key = ArgumentCaptor.forClass(String.class);
        verify(valueOps).increment(key.capture());
        assertTrue(key.getValue().contains(":" + APP_ID + ":"), key.getValue());
        assertFalse(key.getValue().contains(CLIENT_ID),
                "client_id 可被改写，进键就等于让阈值随改名翻倍: " + key.getValue());
    }

    @Test
    @DisplayName("Redis 不可用时放行：配额是商业约束，不该让一次抖动把令牌端点全变成 429")
    void redisOutageFailsOpen() {
        when(appMapper.selectOne(any())).thenReturn(app(TENANT, 3));
        when(valueOps.increment(anyString())).thenThrow(new IllegalStateException("redis down"));

        TenantQuotaGuard.ApiQuota quota = service.acquireAppRequest(CLIENT_ID);

        assertTrue(quota.allowed());
        assertEquals(0, quota.limit(), "放行时上限按 0 报，调用方据此不写 X-RateLimit 头");
    }

    @Test
    @DisplayName("查库本身出问题也放行，而不是把令牌签发变成 500")
    void aLookupFailureFailsOpen() {
        when(appMapper.selectOne(any())).thenThrow(new IllegalStateException("db down"));

        assertTrue(service.acquireAppRequest(CLIENT_ID).allowed());

        verify(valueOps, never()).increment(anyString());
    }

    @Test
    @DisplayName("热路径只查一次库；evictAppQuota 之后立刻重查，让管理员改的上限当场生效")
    void theLookupIsCachedUntilEvicted() {
        when(appMapper.selectOne(any())).thenReturn(app(TENANT, 600));
        when(valueOps.increment(anyString())).thenReturn(1L);

        service.acquireAppRequest(CLIENT_ID);
        service.acquireAppRequest(CLIENT_ID);
        verify(appMapper, times(1)).selectOne(any());

        service.evictAppQuota(CLIENT_ID);
        service.acquireAppRequest(CLIENT_ID);
        verify(appMapper, times(2)).selectOne(any());
    }

    @Test
    @DisplayName("查不到的 client_id 不进缓存：否则任意字符串都会在堆内新增一个键")
    void unknownClientsAreNotCached() {
        when(appMapper.selectOne(any())).thenReturn(null);

        service.acquireAppRequest("random-one");
        service.acquireAppRequest("random-one");

        verify(appMapper, times(2)).selectOne(any());
    }

    @Test
    @DisplayName("用量快照只读不自增：读取用量不得消耗接入方的额度")
    void theSnapshotDoesNotConsumeQuota() {
        when(appMapper.selectOne(any())).thenReturn(app(TENANT, 600));
        when(valueOps.get(anyString())).thenReturn("17");

        long[] snapshot = service.appRateSnapshot(CLIENT_ID);

        assertEquals(600L, snapshot[0]);
        assertEquals(17L, snapshot[1]);
        verify(valueOps, never()).increment(anyString());
    }

    @Test
    @DisplayName("上限为 0（不限）时快照仍报真实计数：不限不等于没流量")
    void theSnapshotReportsTrafficEvenWhenUnlimited() {
        when(appMapper.selectOne(any())).thenReturn(app(TENANT, null));
        when(valueOps.get(anyString())).thenReturn("5");

        long[] snapshot = service.appRateSnapshot(CLIENT_ID);

        assertEquals(0L, snapshot[0]);
        assertEquals(5L, snapshot[1]);
    }

    @Test
    @DisplayName("快照读不到计数时返回 0 而不抛异常：抽屉不可用的影响大于数值不精确")
    void theSnapshotSurvivesARedisFailure() {
        when(appMapper.selectOne(any())).thenReturn(app(TENANT, 600));
        when(valueOps.get(anyString())).thenThrow(new IllegalStateException("redis down"));

        assertEquals(0L, service.appRateSnapshot(CLIENT_ID)[1]);
    }

    private static AppEntity app(long tenantId, Integer rpm) {
        AppEntity entity = new AppEntity();
        entity.setId(APP_ID);
        entity.setTenantId(tenantId);
        entity.setClientId(CLIENT_ID);
        entity.setCode("crm-web");
        entity.setProtocol("OIDC");
        entity.setJwtConfig(rpm == null ? null : "{\"" + AppService.CFG_RATE_LIMIT_RPM + "\":" + rpm + "}");
        return entity;
    }
}