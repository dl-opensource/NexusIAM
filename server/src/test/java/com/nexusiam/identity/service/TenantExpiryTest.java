package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.common.web.TenantPortalUrls;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.dto.StatusChangeRequest;
import com.nexusiam.identity.dto.TenantSaveRequest;
import com.nexusiam.identity.dto.TenantVO;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.mapper.TenantFederationMapper;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.LocalDateTime;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 租户到期时间作为生效规则的判定与入参边界。
 *
 * <p>本类固定三项互相独立的事实：</p>
 * <ol>
 *   <li><b>判定。</b>{@code TenantResolver.TenantInfo#isActive()} 是全平台唯一的可用性判据，
 *       到期必须并入该方法，否则两条调用链（每个请求的 {@code TenantResolveFilter} 与平台管理员切换）
 *       会形成不一致的口径。</li>
 *   <li><b>拒绝时的错误信息。</b>到期与停用必须分别返回：前者修改日期即可恢复，后者需人工解封。</li>
 *   <li><b>入参边界。</b>过去的时间与默认租户上的到期时间都必须拒绝，后者会同时阻断平台管理员
 *       自身的登录入口，且界面内没有恢复路径。</li>
 * </ol>
 */
class TenantExpiryTest {

    private static final Long HOME = 1L;
    private static final Long TARGET = 42L;

    private TenantMapper tenantMapper;
    private AuditService auditService;
    private TenantService service;

    /**
     * {@code clearTenantColumns} 走的是 {@code LambdaUpdateWrapper.set(...)}，它要当场把方法引用解析成
     * 列名；mapper 是 mock 的，没人替 {@code TenantEntity} 建表元数据，脱离 Spring 时必须手工初始化。
     */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, TenantEntity.class);
    }

    @BeforeEach
    void setUp() {
        tenantMapper = mock(TenantMapper.class);
        auditService = mock(AuditService.class);
        IdentityEventPublisher eventPublisher = mock(IdentityEventPublisher.class);
        service = new TenantService(tenantMapper, mock(TenantFederationMapper.class), mock(UserMapper.class),
                mock(DataCryptoService.class), auditService, eventPublisher, mock(TenantResolverImpl.class),
                new TenantPortalUrls(Optional.empty(), "http://localhost:8080"),
                mock(TenantQuotaService.class));

        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(HOME)
                .tenantCode("default")
                .username("root")
                .platformAdmin(true)
                .build());
        authenticate(true);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    // ============================== 判定 ==============================

    @Test
    @DisplayName("到期时刻在将来：租户照常可用；不设到期则永不过期")
    void onlyElapsedExpiryDeactivatesTheTenant() {
        TenantResolver.TenantInfo future = info("ACTIVE", LocalDateTime.now().plusDays(1));
        assertTrue(future.isActive());
        assertFalse(future.isExpired());

        TenantResolver.TenantInfo never = info("ACTIVE", null);
        assertTrue(never.isActive(), "没填到期日就是「一直有效」，不能因为 null 被当成已过期");
        assertFalse(never.isExpired());

        TenantResolver.TenantInfo past = info("ACTIVE", LocalDateTime.now().minusNanos(1));
        assertFalse(past.isActive(), "越过到期时刻一秒就不该再放行");
        assertTrue(past.isExpired());
        assertTrue(past.isStatusActive(), "状态位仍是 ACTIVE——正因如此才要单独把它和「被停用」区分开");
    }

    @Test
    @DisplayName("状态与到期各自独立：挂起的租户即使未到期也不可用")
    void statusAndExpiryAreIndependent() {
        TenantResolver.TenantInfo suspended = info("SUSPENDED", LocalDateTime.now().plusDays(10));

        assertFalse(suspended.isActive());
        assertFalse(suspended.isExpired(), "状态与到期是两个独立维度，合并后无法区分不可用的原因");
        assertFalse(suspended.isStatusActive());
    }

    @Test
    @DisplayName("VO 带上 expired 与 daysToExpire：前端不必自己按浏览器时钟再算一遍")
    void voExposesTheVerdict() {
        TenantEntity expired = entity("ACTIVE", LocalDateTime.now().minusDays(2));
        TenantVO expiredVo = TenantVO.from(expired);
        assertEquals(Boolean.TRUE, expiredVo.getExpired());
        assertTrue(expiredVo.getDaysToExpire() != null && expiredVo.getDaysToExpire() <= -1,
                () -> "过期天数为负，才能说清「已经过期几天」。实际：" + expiredVo.getDaysToExpire());

        TenantEntity open = entity("ACTIVE", LocalDateTime.now().plusDays(30));
        TenantVO openVo = TenantVO.from(open);
        assertEquals(Boolean.FALSE, openVo.getExpired());
        assertNotNull(openVo.getDaysToExpire());

        TenantVO forever = TenantVO.from(entity("ACTIVE", null));
        assertEquals(Boolean.FALSE, forever.getExpired());
        assertNull(forever.getDaysToExpire(), "不设到期时天数无意义，给 null 比给一个天文数字诚实");
    }

    // ============================== 入参边界 ==============================

    @Test
    @DisplayName("创建：到期时间必须在未来，过去的时间被拒绝并提示「挂起」")
    void createRejectsAnExpiryInThePast() {
        when(tenantMapper.selectCount(any())).thenReturn(0L);

        TenantSaveRequest request = request("acme", LocalDateTime.now().minusMinutes(1));

        BizException ex = assertThrows(BizException.class, () -> service.create(request));
        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("挂起"),
                () -> "过去的时间只会得到一个 status=ACTIVE 却什么都不通的租户，要指条明路。实际：" + ex.getMessage());
        verify(tenantMapper, never()).insert(any(TenantEntity.class));
    }

    @Test
    @DisplayName("创建：默认租户不允许设置到期，否则会同时阻断平台管理员自身的登录入口")
    void createRejectsAnExpiryOnTheDefaultTenant() {
        when(tenantMapper.selectCount(any())).thenReturn(0L);

        TenantSaveRequest request = request("default", LocalDateTime.now().plusDays(30));
        request.setIsDefault(true);

        BizException ex = assertThrows(BizException.class, () -> service.create(request));
        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("默认租户"));
        verify(tenantMapper, never()).insert(any(TenantEntity.class));
    }

    @Test
    @DisplayName("创建：未来的到期时间正常落库")
    void createAcceptsAFutureExpiry() {
        when(tenantMapper.selectCount(any())).thenReturn(0L);
        LocalDateTime expireAt = LocalDateTime.now().plusDays(30);

        service.create(request("acme", expireAt));

        ArgumentCaptor<TenantEntity> captor = ArgumentCaptor.forClass(TenantEntity.class);
        verify(tenantMapper).insert(captor.capture());
        assertEquals(expireAt, captor.getValue().getExpireAt());
    }

    @Test
    @DisplayName("更新：到期时间传 null 就是清除——设过的日期必须能去掉，不能只能改数据库")
    void updateClearsTheExpiryWhenNull() {
        TenantEntity existing = entity("ACTIVE", LocalDateTime.now().plusDays(10));
        existing.setId(TARGET);
        when(tenantMapper.selectById(TARGET)).thenReturn(existing);

        TenantSaveRequest request = request("acme", null);
        service.update(TARGET, request);

        ArgumentCaptor<TenantEntity> captor = ArgumentCaptor.forClass(TenantEntity.class);
        verify(tenantMapper).updateById(captor.capture());
        assertNull(captor.getValue().getExpireAt(),
                "控制台表单是整份提交的，清空日期控件后前端传的就是显式 null；"
                        + "沿用「null 表示不修改」会让这个字段只能加不能减");
    }

    @Test
    @DisplayName("更新：将到期时间改为过去同样拒绝，且不写库")
    void updateRejectsAnExpiryInThePast() {
        TenantEntity existing = entity("ACTIVE", null);
        existing.setId(TARGET);
        when(tenantMapper.selectById(TARGET)).thenReturn(existing);

        TenantSaveRequest request = request("acme", LocalDateTime.now().minusHours(1));

        BizException ex = assertThrows(BizException.class, () -> service.update(TARGET, request));
        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        verify(tenantMapper, never()).updateById(any(TenantEntity.class));
    }

    // ============================== 拒绝点 ==============================

    @Test
    @DisplayName("切换租户：已到期的租户要回 TENANT_EXPIRED，并说清是哪一刻到的期")
    void actAsRejectsAnExpiredTenant() {
        TenantEntity expired = entity("ACTIVE", LocalDateTime.of(2026, 1, 1, 8, 30));
        expired.setId(TARGET);
        when(tenantMapper.selectById(TARGET)).thenReturn(expired);

        BizException ex = assertThrows(BizException.class, () -> service.actAs(TARGET));

        assertEquals(ErrorCode.TENANT_EXPIRED.getCode(), ex.getCode(),
                "切进一个已到期的租户，接下来的每个读写都会被拦：分开报比统一成「当前不可用」更有用");
        assertTrue(ex.getMessage().contains("2026-01-01 08:30"), () -> "实际：" + ex.getMessage());
        verifyNoInteractions(auditService);
    }

    @Test
    @DisplayName("切换租户：状态是 ACTIVE 且未到期时照常成功")
    void actAsStillWorksBeforeExpiry() {
        TenantEntity open = entity("ACTIVE", LocalDateTime.now().plusDays(5));
        open.setId(TARGET);
        when(tenantMapper.selectById(TARGET)).thenReturn(open);

        TenantVO vo = service.actAs(TARGET);

        assertEquals(TARGET, vo.getId());
        assertEquals(Boolean.FALSE, vo.getExpired());
    }

    private TenantResolver.TenantInfo info(String status, LocalDateTime expireAt) {
        return new TenantResolver.TenantInfo(HOME, "acme", "Acme", status, false, expireAt);
    }

    @Test
    @DisplayName("切换租户：状态已是 SUSPENDED 且已过期，仍要回 TENANT_EXPIRED 而不是「当前不可用」")
    void actAsReportsExpiryEvenWhenTheStatusWasAlreadySuspended() {
        TenantEntity expired = entity("SUSPENDED", LocalDateTime.of(2026, 1, 1, 8, 30));
        expired.setId(TARGET);
        when(tenantMapper.selectById(TARGET)).thenReturn(expired);

        BizException ex = assertThrows(BizException.class, () -> service.actAs(TARGET));

        assertEquals(ErrorCode.TENANT_EXPIRED.getCode(), ex.getCode(),
                "到期会被定时任务自动置成 SUSPENDED，两个条件于是同时成立。先判状态的话，"
                        + "「把日期往后改就能进」会退化成「寻求解除封禁」");
    }

    @Test
    @DisplayName("切换租户：人工挂起且未过期，仍然只说「当前不可用」——两种原因必须分得开")
    void actAsKeepsThePlainForbiddenMessageForAManualSuspension() {
        TenantEntity suspended = entity("SUSPENDED", LocalDateTime.now().plusDays(30));
        suspended.setId(TARGET);
        when(tenantMapper.selectById(TARGET)).thenReturn(suspended);

        BizException ex = assertThrows(BizException.class, () -> service.actAs(TARGET));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("SUSPENDED"), () -> "实际：" + ex.getMessage());
    }

    // ============================== 状态的自动收回与恢复 ==============================

    @Test
    @DisplayName("延长到期时间：把处于挂起的租户一并恢复，不需要再点一次「恢复」")
    void renewingTheExpiryResumesTheTenantInOneStep() {
        TenantEntity suspended = entity("SUSPENDED", LocalDateTime.now().minusDays(2));
        suspended.setId(TARGET);
        when(tenantMapper.selectById(TARGET)).thenReturn(suspended);

        service.update(TARGET, request("acme", LocalDateTime.now().plusDays(30)));

        ArgumentCaptor<TenantEntity> captor = ArgumentCaptor.forClass(TenantEntity.class);
        verify(tenantMapper).updateById(captor.capture());
        assertEquals("ACTIVE", captor.getValue().getStatus(),
                "到期时任务已将状态置为 SUSPENDED；续期若不一并恢复，客户侧表现为续期后仍不可用");

        ArgumentCaptor<com.nexusiam.audit.AuditEvent> audits =
                ArgumentCaptor.forClass(com.nexusiam.audit.AuditEvent.class);
        verify(auditService, org.mockito.Mockito.atLeast(2)).record(audits.capture());
        assertTrue(audits.getAllValues().stream()
                        .anyMatch(event -> "tenant.status_changed".equals(event.getEventType())),
                "状态变了就要有一条独立的状态变更审计，不然运维只能去 diff 两条 updated 的字段");
    }

    @Test
    @DisplayName("人工挂起且未到期：改其他字段不会把租户忽然恢复")
    void editingAnUnrelatedFieldDoesNotResumeAManuallySuspendedTenant() {
        TenantEntity suspended = entity("SUSPENDED", LocalDateTime.now().plusDays(10));
        suspended.setId(TARGET);
        when(tenantMapper.selectById(TARGET)).thenReturn(suspended);

        service.update(TARGET, request("acme", LocalDateTime.now().plusDays(10)));

        ArgumentCaptor<TenantEntity> captor = ArgumentCaptor.forClass(TenantEntity.class);
        verify(tenantMapper).updateById(captor.capture());
        assertEquals("SUSPENDED", captor.getValue().getStatus(),
                "原本没过期、是人工挂的：恢复必须是人主动做的决定");
    }

    @Test
    @DisplayName("已归档的租户：即使日期被改到未来也不恢复，归档是终态")
    void anArchivedTenantIsNeverResumedByAnEdit() {
        TenantEntity archived = entity("ARCHIVED", LocalDateTime.now().minusDays(2));
        archived.setId(TARGET);
        when(tenantMapper.selectById(TARGET)).thenReturn(archived);

        service.update(TARGET, request("acme", LocalDateTime.now().plusDays(30)));

        ArgumentCaptor<TenantEntity> captor = ArgumentCaptor.forClass(TenantEntity.class);
        verify(tenantMapper).updateById(captor.capture());
        assertEquals("ARCHIVED", captor.getValue().getStatus());
    }

    @Test
    @DisplayName("把状态恢复为活跃：到期时间还没改，直接拒并指向正确的动作")
    void resumingAnExpiredTenantIsRejected() {
        TenantEntity expired = entity("SUSPENDED", LocalDateTime.of(2026, 1, 1, 8, 30));
        expired.setId(TARGET);
        when(tenantMapper.selectById(TARGET)).thenReturn(expired);

        BizException ex = assertThrows(BizException.class,
                () -> service.changeStatus(TARGET, statusRequest("ACTIVE")));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("2026-01-01 08:30"),
                () -> "要说清为什么拒，否则看起来像「按钮坏了」。实际：" + ex.getMessage());
        verify(tenantMapper, never()).updateById(any(TenantEntity.class));
    }

    @Test
    @DisplayName("人工挂起且未到期：恢复仍可做")
    void resumingAManuallySuspendedTenantStillWorks() {
        TenantEntity suspended = entity("SUSPENDED", LocalDateTime.now().plusDays(10));
        suspended.setId(TARGET);
        when(tenantMapper.selectById(TARGET)).thenReturn(suspended);

        service.changeStatus(TARGET, statusRequest("ACTIVE"));

        ArgumentCaptor<TenantEntity> captor = ArgumentCaptor.forClass(TenantEntity.class);
        verify(tenantMapper).updateById(captor.capture());
        assertEquals("ACTIVE", captor.getValue().getStatus());
    }

    private TenantSaveRequest request(String name, LocalDateTime expireAt) {
        TenantSaveRequest request = new TenantSaveRequest();
        request.setCode("acme");
        request.setName(name);
        request.setExpireAt(expireAt);
        return request;
    }

    private StatusChangeRequest statusRequest(String status) {
        StatusChangeRequest request = new StatusChangeRequest();
        request.setStatus(status);
        request.setReason("测试");
        return request;
    }

    private static TenantEntity entity(String status, LocalDateTime expireAt) {
        TenantEntity entity = new TenantEntity();
        entity.setId(TARGET);
        entity.setCode("acme");
        entity.setName("Acme 客户");
        entity.setStatus(status);
        entity.setExpireAt(expireAt);
        return entity;
    }

    private void authenticate(boolean platformAdmin) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(9L)
                .tenantId(HOME)
                .tenantCode("default")
                .username("root")
                .status("ACTIVE")
                .platformAdmin(platformAdmin)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
    }
}
