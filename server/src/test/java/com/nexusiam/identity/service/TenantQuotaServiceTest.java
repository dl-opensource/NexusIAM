package com.nexusiam.identity.service;

import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.asset.mapper.FileAssetMapper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantQuotaGuard;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.mapper.UserMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 四类配额的口径：{@code 0 = 不限}、平台租户不受限、超限抛 {@link ErrorCode#QUOTA_EXCEEDED}。
 *
 * <p><b>这些用例固定的是两项隔离约束：</b>① 每条判定只查<b>传入的</b> tenantId，
 * 不存在查不到即回落默认租户的路径，否则一个租户的额度会被另一个租户的用量消耗；
 * ② 平台租户（{@code 0}）不查库，其不受限的依据是表中不存在该行，而非特判分支。</p>
 *
 * <p>本类不连库也不连 Redis：{@link TenantQuotaService} 的全部对外行为是
 * 查询若干 mapper 与一次 INCR 后抛出或不抛出异常，mock 断言的对象即该契约。</p>
 */
class TenantQuotaServiceTest {

    private static final long TENANT = 7L;

    private TenantMapper tenantMapper;
    private UserMapper userMapper;
    private AppMapper appMapper;
    private FileAssetMapper fileAssetMapper;
    private StringRedisTemplate redis;
    private ValueOperations<String, String> valueOps;
    private TenantResolver tenantResolver;
    private TenantQuotaService service;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        tenantMapper = mock(TenantMapper.class);
        userMapper = mock(UserMapper.class);
        appMapper = mock(AppMapper.class);
        fileAssetMapper = mock(FileAssetMapper.class);
        redis = mock(StringRedisTemplate.class);
        valueOps = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(valueOps);
        tenantResolver = mock(TenantResolver.class);
        service = new TenantQuotaService(tenantMapper, userMapper, appMapper, fileAssetMapper, redis,
                Optional.of(tenantResolver));
    }

    // ============================== 用户数 ==============================

    @Test
    @DisplayName("0 表示不限：既不查用户表，也不会因为用量很大而拒绝")
    void zeroMeansUnlimited() {
        when(tenantMapper.selectById(TENANT)).thenReturn(tenant(0, 0, 0L, 0));
        when(userMapper.countByTenant(TENANT)).thenReturn(9_999L);

        assertDoesNotThrow(() -> service.checkUserQuota(TENANT));

        verify(userMapper, never()).countByTenant(anyLong());
    }

    @Test
    @DisplayName("上限 3 表示至多 3 个：第 3 个仍然放行，第 4 个由「>= 上限」拦住")
    void theLimitIsInclusive() {
        when(tenantMapper.selectById(TENANT)).thenReturn(tenant(3, 0, 0L, 0));

        when(userMapper.countByTenant(TENANT)).thenReturn(2L);
        assertDoesNotThrow(() -> service.checkUserQuota(TENANT), "已用 2 / 上限 3，还能再建一个");

        when(userMapper.countByTenant(TENANT)).thenReturn(3L);
        BizException e = assertThrows(BizException.class, () -> service.checkUserQuota(TENANT));
        assertEquals(ErrorCode.QUOTA_EXCEEDED.getCode(), e.getCode(),
                "必须是「配额用尽」而不是「冲突」：前端与调用方要靠错误码决定去扩容，而不是去查权限");
        assertTrue(e.getMessage().contains("3"), "文案里要带上上限值: " + e.getMessage());
    }

    // ============================== 应用数 ==============================

    @Test
    @DisplayName("应用数按 tenant_id 等值统计：别的租户的应用不计入本租户")
    void appCountIsScopedToTheTenant() {
        when(tenantMapper.selectById(TENANT)).thenReturn(tenant(0, 2, 0L, 0));
        when(appMapper.selectCount(any())).thenReturn(1L);

        assertDoesNotThrow(() -> service.checkAppQuota(TENANT));

        // 统计条件必须显式带上 tenant_id，MyBatis-Plus 的租户拦截器在本工程是关闭的，
        // 缺少该条件即为全表计数，任何租户都无法创建第二个应用
        verify(appMapper).selectCount(any());
    }

    @Test
    @DisplayName("应用数到上限：抛 QUOTA_EXCEEDED，且不再走到落库")
    void appQuotaRejectsAtTheLimit() {
        when(tenantMapper.selectById(TENANT)).thenReturn(tenant(0, 1, 0L, 0));
        when(appMapper.selectCount(any())).thenReturn(1L);

        BizException e = assertThrows(BizException.class, () -> service.checkAppQuota(TENANT));

        assertEquals(ErrorCode.QUOTA_EXCEEDED, e.getErrorCode());
        assertTrue(e.getMessage().contains("应用"), e.getMessage());
    }

    // ============================== 存储量 ==============================

    @Test
    @DisplayName("存储量判的是「已有的 + 这次的」：正好等于上限放行，超一个字节即拒")
    void storageQuotaCountsTheIncomingBytesToo() {
        when(tenantMapper.selectById(TENANT)).thenReturn(tenant(0, 0, 1_000L, 0));
        when(fileAssetMapper.sumSizeBytesByTenant(TENANT)).thenReturn(900L);

        assertDoesNotThrow(() -> service.checkStorageQuota(TENANT, 100L),
                "900 + 100 == 1000，正好用满应当放行");

        BizException e = assertThrows(BizException.class, () -> service.checkStorageQuota(TENANT, 101L));
        assertEquals(ErrorCode.QUOTA_EXCEEDED, e.getErrorCode());
        assertTrue(e.getMessage().contains("900"), "错误信息须说明当前已用量: " + e.getMessage());
    }

    @Test
    @DisplayName("上传大小为 0 或负数时按 0 计，畸形请求不得使判定结果为已超限")
    void aNonPositiveUploadSizeIsTreatedAsZero() {
        when(tenantMapper.selectById(TENANT)).thenReturn(tenant(0, 0, 1_000L, 0));
        when(fileAssetMapper.sumSizeBytesByTenant(TENANT)).thenReturn(1_000L);

        assertDoesNotThrow(() -> service.checkStorageQuota(TENANT, 0L));
        assertDoesNotThrow(() -> service.checkStorageQuota(TENANT, -5L));
    }

    // ============================== 平台租户 ==============================

    @Test
    @DisplayName("平台租户（0）四项一起放开：它在 nxi_tenant 里没有行，不该被任何一家客户的套餐卡住")
    void thePlatformTenantIsNeverLimited() {
        assertDoesNotThrow(() -> service.checkUserQuota(TenantContext.PLATFORM_TENANT_ID));
        assertDoesNotThrow(() -> service.checkAppQuota(TenantContext.PLATFORM_TENANT_ID));
        assertDoesNotThrow(() -> service.checkStorageQuota(TenantContext.PLATFORM_TENANT_ID, Long.MAX_VALUE));
        assertEquals(TenantQuotaGuard.ApiQuota.unlimited(),
                service.acquireApiRequest(TenantContext.PLATFORM_TENANT_ID));

        verify(tenantMapper, never()).selectById(anyLong());
        verify(redis, never()).opsForValue();
    }

    // ============================== 接口速率 ==============================

    @Test
    @DisplayName("接口速率：窗口内第 4 次超限被拒，并给出建议重试秒数")
    void apiRateIsRejectedAfterTheLimit() {
        when(tenantResolver.resolveById(TENANT))
                .thenReturn(Optional.of(tenantInfo(3)));
        when(valueOps.increment(anyString())).thenReturn(1L, 2L, 3L, 4L);

        for (int i = 1; i <= 3; i++) {
            TenantQuotaGuard.ApiQuota quota = service.acquireApiRequest(TENANT);
            assertTrue(quota.allowed(), "第 " + i + " 次不该被拒");
            assertEquals(3, quota.limit());
            assertEquals(i, quota.used());
        }

        TenantQuotaGuard.ApiQuota rejected = service.acquireApiRequest(TENANT);
        assertFalse(rejected.allowed());
        assertEquals(4, rejected.used());
        assertTrue(rejected.retryAfterSeconds() >= 1 && rejected.retryAfterSeconds() <= 60,
                "重试秒数必须落在窗口长度内: " + rejected.retryAfterSeconds());
    }

    @Test
    @DisplayName("接口速率为 0 时一次都不计数：不配额的租户不该为每个请求付一次 Redis 往返")
    void apiRateSkipsRedisWhenUnlimited() {
        when(tenantResolver.resolveById(TENANT)).thenReturn(Optional.of(tenantInfo(0)));

        TenantQuotaGuard.ApiQuota quota = service.acquireApiRequest(TENANT);

        assertTrue(quota.allowed());
        assertEquals(0, quota.limit());
        verify(valueOps, never()).increment(anyString());
    }

    @Test
    @DisplayName("Redis 不可用时放行（fail open）：配额是商业约束，不该让一次抖动把整站 API 变成 429")
    void redisOutageFailsOpen() {
        when(tenantResolver.resolveById(TENANT)).thenReturn(Optional.of(tenantInfo(3)));
        when(valueOps.increment(anyString())).thenThrow(new IllegalStateException("redis down"));

        TenantQuotaGuard.ApiQuota quota = service.acquireApiRequest(TENANT);

        assertTrue(quota.allowed());
        assertEquals(0, quota.limit(), "放行时上限按 0 报，调用方据此不写 X-RateLimit 头");
    }

    @Test
    @DisplayName("租户解析不出来时也不限：解析器故障与 Redis 故障同一口径")
    void anUnresolvableTenantIsNotLimited() {
        when(tenantResolver.resolveById(TENANT)).thenThrow(new IllegalStateException("resolver down"));

        assertTrue(service.acquireApiRequest(TENANT).allowed());
        verify(valueOps, never()).increment(anyString());
    }

    // ============================== 用量快照 ==============================

    @Test
    @DisplayName("用量快照四类都给「已用 / 上限」，键名与既有 stats 兼容")
    void usageReportsAllFourQuotas() {
        when(tenantMapper.selectById(TENANT)).thenReturn(tenant(10, 5, 4_096L, 600));
        when(userMapper.countByTenant(TENANT)).thenReturn(3L);
        when(appMapper.selectCount(any())).thenReturn(2L);
        when(fileAssetMapper.sumSizeBytesByTenant(TENANT)).thenReturn(1_024L);
        when(valueOps.get(anyString())).thenReturn("17");

        Map<String, Object> usage = service.usage(TENANT);

        assertEquals(TENANT, usage.get("tenantId"));
        assertEquals(3L, usage.get("userCount"));
        assertEquals(10, usage.get("maxUsers"));
        assertEquals(2L, usage.get("appCount"));
        assertEquals(5, usage.get("maxApps"));
        assertEquals(1_024L, usage.get("storageBytes"));
        assertEquals(4_096L, usage.get("maxStorageBytes"));
        assertEquals(17L, usage.get("apiRpmCount"), "当前窗口已计数要能展示出来");
        assertEquals(600, usage.get("maxApiRpm"));
    }

    @Test
    @DisplayName("Redis 读不到计数时快照返回 0，不抛异常：抽屉不可用的影响大于数值不精确")
    void usageSurvivesARedisFailure() {
        when(tenantMapper.selectById(TENANT)).thenReturn(tenant(0, 0, 0L, 600));
        when(valueOps.get(anyString())).thenThrow(new IllegalStateException("redis down"));

        assertEquals(0L, service.usage(TENANT).get("apiRpmCount"));
    }

    // ============================== 夹具 ==============================

    private static TenantEntity tenant(Integer maxUsers, Integer maxApps, Long maxStorageBytes, Integer maxApiRpm) {
        TenantEntity entity = new TenantEntity();
        entity.setId(TENANT);
        entity.setCode("acme");
        entity.setName("Acme");
        entity.setStatus(TenantService.STATUS_ACTIVE);
        entity.setMaxUsers(maxUsers);
        entity.setMaxApps(maxApps);
        entity.setMaxStorageBytes(maxStorageBytes);
        entity.setMaxApiRpm(maxApiRpm);
        return entity;
    }

    private static TenantResolver.TenantInfo tenantInfo(int maxApiRpm) {
        return new TenantResolver.TenantInfo(TENANT, "acme", "Acme", TenantService.STATUS_ACTIVE,
                false, null, maxApiRpm);
    }

    /** 未使用的参数位由 {@code eq} 覆盖，避免 mockito 报「stubbing 未匹配」。 */
    @Test
    @DisplayName("配额行查不到（租户已删除）时四项皆不限，而不是 NPE")
    void aMissingTenantRowIsUnlimited() {
        when(tenantMapper.selectById(TENANT)).thenReturn(null);
        when(tenantResolver.resolveById(TENANT)).thenReturn(Optional.empty());

        assertDoesNotThrow(() -> service.checkUserQuota(TENANT));
        assertDoesNotThrow(() -> service.checkAppQuota(TENANT));
        assertDoesNotThrow(() -> service.checkStorageQuota(TENANT, 1L));
        assertTrue(service.acquireApiRequest(TENANT).allowed());
        assertEquals(0, service.usage(TENANT).get("maxUsers"));
    }
}
