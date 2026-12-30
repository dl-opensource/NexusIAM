package com.nexusiam.identity.service;

import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.web.TenantPortalUrls;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.dto.TenantSaveRequest;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.mapper.TenantFederationMapper;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 租户管理的三条配额接线：<b>落库时有默认值</b>、<b>编辑时能改</b>、<b>用量快照来自配额服务</b>。
 *
 * <p>四类配额的判定逻辑在 {@code TenantQuotaServiceTest}，本类只固定 {@link TenantService} 一侧的
 * 契约，该侧的遗漏不会立即报错：</p>
 * <ul>
 *   <li>{@code create} 不填配额时，{@code applyRequest} 只在非 null 时赋值，实体因此带 null 传下，
 *       而 {@code nxi_tenant} 的三列是 {@code NOT NULL DEFAULT 0}。SQL 严格模式下插入直接失败；
 *       非严格模式下插入 0，但该行为由数据库提供，不应依赖。</li>
 *   <li>{@code update} 缺少一行 setter 时，管理员在界面将配额从 500 改为 200 会静默失败，
 *       而页面显示保存成功。</li>
 *   <li>用量快照必须来自 {@code TenantQuotaService.usage}，否则同一批数值存在两套算法。</li>
 * </ul>
 */
class TenantQuotaWiringTest {

    private static final Long HOME = 1L;
    private static final Long TARGET = 42L;

    private TenantMapper tenantMapper;
    private TenantQuotaService quotaService;
    private TenantService service;

    @BeforeEach
    void setUp() {
        tenantMapper = mock(TenantMapper.class);
        quotaService = mock(TenantQuotaService.class);
        service = new TenantService(tenantMapper, mock(TenantFederationMapper.class), mock(UserMapper.class),
                mock(DataCryptoService.class), mock(AuditService.class), mock(IdentityEventPublisher.class),
                mock(TenantResolverImpl.class),
                new TenantPortalUrls(Optional.empty(), "http://localhost:8080"),
                quotaService);
        when(tenantMapper.selectCount(any())).thenReturn(0L);

        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(HOME)
                .tenantCode("default")
                .username("root")
                .platformAdmin(true)
                .build());
        authenticate();
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    // ============================== 落库的默认值 ==============================

    @Test
    @DisplayName("创建时不填配额：四项一律落成 0，而不是把 null 交给 NOT NULL 的列")
    void createDefaultsAllFourQuotasToZero() {
        service.create(request("acme"));

        TenantEntity inserted = inserted();
        assertEquals(0, inserted.getMaxUsers());
        assertEquals(0, inserted.getMaxApps(), "null 会让严格模式的 MySQL 直接拒绝这次插入");
        assertEquals(0L, inserted.getMaxStorageBytes());
        assertEquals(0, inserted.getMaxApiRpm());
    }

    @Test
    @DisplayName("创建时填了配额：四个值原样落库，不做任何换算")
    void createKeepsTheQuotasFromTheRequest() {
        TenantSaveRequest request = request("acme");
        request.setMaxUsers(100);
        request.setMaxApps(20);
        request.setMaxStorageBytes(10L * 1024 * 1024 * 1024);
        request.setMaxApiRpm(6000);

        service.create(request);

        TenantEntity inserted = inserted();
        assertEquals(100, inserted.getMaxUsers());
        assertEquals(20, inserted.getMaxApps());
        assertEquals(10L * 1024 * 1024 * 1024, inserted.getMaxStorageBytes(),
                "存储量是字节：前端把 MB 换算成字节才发过来，服务端不认识 MB");
        assertEquals(6000, inserted.getMaxApiRpm());
    }

    @Test
    @DisplayName("编辑时三项新配额都会被覆盖：少一处 setter 就是「保存成功但没生效」")
    void updateOverwritesTheThreeNewQuotas() {
        TenantEntity existing = entity();
        when(tenantMapper.selectById(TARGET)).thenReturn(existing);
        TenantSaveRequest request = request("acme");
        request.setMaxApps(5);
        request.setMaxStorageBytes(1073741824L);
        request.setMaxApiRpm(120);

        service.update(TARGET, request);

        ArgumentCaptor<TenantEntity> captor = ArgumentCaptor.forClass(TenantEntity.class);
        verify(tenantMapper).updateById(captor.capture());
        assertEquals(5, captor.getValue().getMaxApps());
        assertEquals(1073741824L, captor.getValue().getMaxStorageBytes());
        assertEquals(120, captor.getValue().getMaxApiRpm());
    }

    // ============================== 用量快照 ==============================

    @Test
    @DisplayName("用量快照 = 配额服务的九项 + 租户状态，状态由本类补而不是配额服务猜")
    void statsMergesTheUsageMapWithTheTenantStatus() {
        when(tenantMapper.selectById(TARGET)).thenReturn(entity());
        Map<String, Object> usage = new LinkedHashMap<>();
        usage.put("tenantId", TARGET);
        usage.put("userCount", 320L);
        usage.put("maxUsers", 500);
        usage.put("appCount", 12L);
        usage.put("maxApps", 20);
        usage.put("storageBytes", 512L * 1024 * 1024);
        usage.put("maxStorageBytes", 1024L * 1024 * 1024);
        usage.put("apiRpmCount", 34L);
        usage.put("maxApiRpm", 1200);
        when(quotaService.usage(TARGET)).thenReturn(usage);

        Map<String, Object> stats = service.stats(TARGET);

        verify(quotaService).usage(TARGET);
        assertEquals(10, stats.size(), "九项用量 + status：数量不符会使前端渲染为破折号");
        /*
         * 状态最后 put：其之前必须与配额服务给出的九项完全一致，顺序也一致。
         * 顺序是契约的一部分：抽屉按该顺序排列格子，插入中间项会使「用户数」的位置
         * 显示「本分钟请求数」。
         */
        assertEquals(new ArrayList<>(usage.keySet()),
                new ArrayList<>(stats.keySet()).subList(0, usage.size()));
        assertEquals("ACTIVE", stats.get("status"));
    }

    // ============================== 用户数配额的转交 ==============================

    @Test
    @DisplayName("checkUserQuota 只做转交：四类配额的判定与文案都在 TenantQuotaService 一处")
    void checkUserQuotaIsDelegated() {
        service.checkUserQuota(TARGET);

        verify(quotaService).checkUserQuota(TARGET);
    }

    // ============================== 辅助 ==============================

    private TenantEntity inserted() {
        ArgumentCaptor<TenantEntity> captor = ArgumentCaptor.forClass(TenantEntity.class);
        verify(tenantMapper).insert(captor.capture());
        TenantEntity entity = captor.getValue();
        assertNotNull(entity, "未落库则无可断言的实体");
        assertTrue(entity.getStatus() != null && !entity.getStatus().isBlank(), "新建租户必须是 ACTIVE");
        return entity;
    }

    private static TenantSaveRequest request(String code) {
        TenantSaveRequest request = new TenantSaveRequest();
        request.setCode(code);
        request.setName(code);
        return request;
    }

    private static TenantEntity entity() {
        TenantEntity entity = new TenantEntity();
        entity.setId(TARGET);
        entity.setCode("acme");
        entity.setName("Acme 客户");
        entity.setStatus("ACTIVE");
        return entity;
    }

    private void authenticate() {
        UserPrincipal principal = UserPrincipal.builder()
                .id(9L)
                .tenantId(HOME)
                .tenantCode("default")
                .username("root")
                .status("ACTIVE")
                .platformAdmin(true)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
    }
}
