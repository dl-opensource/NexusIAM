package com.nexusiam.session.impl;

import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.session.impl.entity.SessionPolicyEntity;
import com.nexusiam.session.impl.mapper.SessionPolicyMapper;
import org.apache.ibatis.annotations.Select;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.lang.reflect.Method;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 会话策略的生效解析与保存期守卫（纯 Mockito，无 Spring 容器/DB；身份由 {@link #setAuthentication} 构造）。
 *
 * <p>覆盖三类相互独立的缺陷，与 {@code MfaPolicyService} 同源但取值不同：</p>
 * <ol>
 *   <li><b>TENANT 档的生效结果取决于插入顺序。</b>按「全部 ACTIVE 行里 id 最小的那条」解析时，
 *       种子数据一次写入两条 {@code tenant_id = 0} 的 TENANT 作用域 ACTIVE 策略，
 *       「高安全会话策略」（REJECT_NEW、2 个并发、15 分钟空闲）不会生效，
 *       而界面上仍标注「启用」。</li>
 *   <li><b>ROLE 档的胜出者不由本服务决定。</b>直接 for-each
 *       {@code AuthorizationQueryPort#roleCodesOf} 的返回值时，该方法的契约是 {@code Set<String>}，
 *       不承诺任何遍历顺序。</li>
 *   <li><b>APP/ROLE 档缺少排他性守卫。</b>同一个应用可以挂两条 ACTIVE 策略，
 *       {@code (tenant_id, scope_type, scope_id, status)} 既不唯一也无索引，
 *       生效策略退化为 id 最小的那条。</li>
 * </ol>
 */
class SessionPolicyServiceResolutionTest {

    private static final Long TENANT = 7L;
    private static final Long PLATFORM = TenantContext.PLATFORM_TENANT_ID;
    private static final Long APP_ID = 5L;
    private static final Long USER_ID = 42L;

    private SessionPolicyMapper policyMapper;
    private AuthorizationQueryPort authorizationQueryPort;
    private SessionPolicyService service;

    @BeforeEach
    void setUp() {
        policyMapper = mock(SessionPolicyMapper.class);
        authorizationQueryPort = mock(AuthorizationQueryPort.class);
        // SessionProperties 必须使用真实例：fromProperties 与 toEffective 的空列兜底都读取它，
        // mock 只会返回全 0，断言将退化为验证 Mockito 的默认返回值
        service = new SessionPolicyService(policyMapper, new SessionProperties(),
                mock(IdentityEventPublisher.class), Optional.of(authorizationQueryPort));
        setAuthentication(false);
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    // ============================== 生效策略的选取 ==============================

    @Test
    @DisplayName("同租户多条 ACTIVE：胜出的是被显式标为默认的那条，不是 id 最小的那条")
    void explicitlyMarkedDefaultWinsNotTheSmallestId() {
        // 该桩返回的正是按 id 最小值解析（ORDER BY id ASC LIMIT 1 于 TENANT 作用域的全部 ACTIVE 行）
        // 会选中的那一条。当前解析不查询 selectOne，因此一旦恢复按 id 取值，本用例立即失败
        when(policyMapper.selectOne(any())).thenReturn(policy(1L, TENANT, "默认会话策略", "TENANT", null, "ACTIVE", 0));
        when(policyMapper.selectDefault(TENANT))
                .thenReturn(policy(99L, TENANT, "高安全会话策略", "TENANT", null, "ACTIVE", 1));

        SessionPolicyService.EffectivePolicy winner = service.resolveEffective(TENANT, null, null);

        assertEquals(Long.valueOf(99L), winner.getPolicyId(),
                "生效策略必须由 is_default 决定。退回「id 最小的启用行」的话，种子里的「高安全会话策略」"
                        + "就是一条永久的死配置——它 id 更大，无论管理员怎么启用都不会生效，"
                        + "而界面上两条都写着「启用」");
        assertEquals("TENANT:" + TENANT, winner.getSource());
        verify(policyMapper, never()).selectOne(any());
    }

    @Test
    @DisplayName("租户默认优先于平台默认，且命中即止")
    void tenantDefaultBeatsPlatformDefault() {
        when(policyMapper.selectDefault(TENANT))
                .thenReturn(policy(11L, TENANT, "租户自己的", "TENANT", null, "ACTIVE", 1));
        when(policyMapper.selectDefault(PLATFORM))
                .thenReturn(policy(2L, PLATFORM, "平台下发的", "TENANT", null, "ACTIVE", 1));

        assertEquals(Long.valueOf(11L), service.resolveEffective(TENANT, null, null).getPolicyId());
        verify(policyMapper, never()).selectDefault(PLATFORM);
    }

    @Test
    @DisplayName("应用级策略优先于租户默认")
    void appTierWinsOverTheTenantDefault() {
        when(policyMapper.findActiveScoped(TENANT, "APP", APP_ID, null))
                .thenReturn(policy(31L, TENANT, "财务系统专用", "APP", APP_ID, "ACTIVE", 0));
        when(policyMapper.selectDefault(TENANT))
                .thenReturn(policy(11L, TENANT, "租户默认", "TENANT", null, "ACTIVE", 1));

        SessionPolicyService.EffectivePolicy winner = service.resolveEffective(TENANT, APP_ID, null);

        assertEquals(Long.valueOf(31L), winner.getPolicyId());
        assertEquals("APP:" + APP_ID, winner.getSource());
        verify(policyMapper, never()).selectDefault(anyLong());
    }

    @Test
    @DisplayName("平台上下文（租户为空回落成 0）解析出平台默认，且只查一次")
    void platformContextResolvesThePlatformDefault() {
        when(policyMapper.selectDefault(PLATFORM))
                .thenReturn(policy(2L, PLATFORM, "平台下发的", "TENANT", null, "ACTIVE", 1));

        SessionPolicyService.EffectivePolicy winner = service.resolveEffective(PLATFORM, null, null);

        assertEquals(Long.valueOf(2L), winner.getPolicyId(),
                "MfaPortImpl 与 SessionService 在 tenantId 为空时回落成 0，这条路径必须能解析出平台默认，"
                        + "否则平台侧会一路落到 nexusiam.session.* 的配置默认值");
        // 是 TENANT:0 而不是 PLATFORM：租户 0 走的是「自己那档默认」，
        // PLATFORM 标签留给业务租户向下回落到平台级的那一档。两者语义不同，不得当作笔误修改
        assertEquals("TENANT:0", winner.getSource());
        verify(policyMapper, times(1)).selectDefault(PLATFORM);
    }

    @Test
    @DisplayName("租户默认已停用：跳过它、回落到平台默认，不是把停用的策略拿去执行")
    void disabledTenantDefaultFallsThroughToThePlatformDefault() {
        when(policyMapper.selectDefault(TENANT))
                .thenReturn(policy(11L, TENANT, "租户默认但已停用", "TENANT", null, "DISABLED", 1));
        when(policyMapper.selectDefault(PLATFORM))
                .thenReturn(policy(2L, PLATFORM, "平台下发的", "TENANT", null, "ACTIVE", 1));

        SessionPolicyService.EffectivePolicy winner = service.resolveEffective(TENANT, null, null);

        assertEquals(Long.valueOf(2L), winner.getPolicyId(),
                "管理员已停用该策略，继续执行会使停用开关失去作用");
        assertEquals("PLATFORM", winner.getSource());
    }

    // ============================== ROLE 档的顺序 ==============================

    @Test
    @DisplayName("ROLE 档按角色编码排序后匹配：胜出者由本服务定义，不取决于对方返回的是哪种 Set")
    void roleTierMatchesInSortedOrder() {
        // 刻意按「排序后会被反转」的顺序装填：不排序时 ZEBRA 先匹配，胜出者为 id=21 那条
        LinkedHashSet<String> codes = new LinkedHashSet<>(List.of("ZEBRA", "ALPHA"));
        when(authorizationQueryPort.roleCodesOf(TENANT, "USER", USER_ID)).thenReturn(codes);
        when(authorizationQueryPort.findRoleId(TENANT, "ALPHA")).thenReturn(Optional.of(10L));
        when(authorizationQueryPort.findRoleId(TENANT, "ZEBRA")).thenReturn(Optional.of(20L));
        when(policyMapper.findActiveScoped(TENANT, "ROLE", 10L, null))
                .thenReturn(policy(41L, TENANT, "ALPHA 角色的策略", "ROLE", 10L, "ACTIVE", 0));
        when(policyMapper.findActiveScoped(TENANT, "ROLE", 20L, null))
                .thenReturn(policy(42L, TENANT, "ZEBRA 角色的策略", "ROLE", 20L, "ACTIVE", 0));

        SessionPolicyService.EffectivePolicy winner = service.resolveEffective(TENANT, null, USER_ID);

        assertEquals(Long.valueOf(41L), winner.getPolicyId(),
                "roleCodesOf 的契约是 Set<String>，不承诺遍历顺序。不排序的话，一个用户同时命中两条 "
                        + "ROLE 作用域策略时谁赢取决于另一个模块返回的是哪种 Set、以及它背后的查询顺序");
        assertEquals("ROLE:10", winner.getSource());
        InOrder ordered = inOrder(authorizationQueryPort);
        ordered.verify(authorizationQueryPort).findRoleId(TENANT, "ALPHA");
        ordered.verify(authorizationQueryPort).findRoleId(TENANT, "ZEBRA");
    }

    // ============================== APP/ROLE 作用域的排他性 ==============================

    @Test
    @DisplayName("同一个应用上已经有启用的策略：拒绝并指名冲突的那一条，不静默把旧的停用")
    void secondActivePolicyOnTheSameScopeIsRejectedNamingTheConflict() {
        when(policyMapper.findActiveScoped(TENANT, "APP", APP_ID, null))
                .thenReturn(policy(31L, TENANT, "已经挂着的那条", "APP", APP_ID, "ACTIVE", 0));

        BizException e = assertThrows(BizException.class,
                () -> service.create(TENANT, form("又一条应用级", "APP", APP_ID, "ACTIVE")));

        assertEquals(ErrorCode.CONFLICT, e.getErrorCode());
        assertTrue(e.getMessage().contains("已经挂着的那条"), e.getMessage());
        assertTrue(e.getMessage().contains("31"), "报错必须点出冲突行的 id，否则管理员还得自己去翻: " + e.getMessage());
        verify(policyMapper, never()).insert(any(SessionPolicyEntity.class));
    }

    @Test
    @DisplayName("更新时排除自己：改一条已启用的应用级策略不该和自己冲突")
    void updatingARowIsNotAConflictWithItself() {
        when(policyMapper.selectById(31L)).thenReturn(policy(31L, TENANT, "已经挂着的那条", "APP", APP_ID, "ACTIVE", 0));
        when(policyMapper.findActiveScoped(TENANT, "APP", APP_ID, 31L)).thenReturn(null);

        service.update(TENANT, 31L, form("改个名字", "APP", APP_ID, "ACTIVE"));

        verify(policyMapper).findActiveScoped(TENANT, "APP", APP_ID, 31L);
        verify(policyMapper).updateById(any(SessionPolicyEntity.class));
    }

    @Test
    @DisplayName("TENANT 作用域不受排他性守卫约束：它靠默认位决出唯一胜出者，本来就可以有多条")
    void tenantScopeIsNotSubjectToTheExclusivityGuard() {
        when(policyMapper.countDefault(TENANT)).thenReturn(1);

        service.create(TENANT, form("第二条租户级", "TENANT", null, "ACTIVE"));

        verify(policyMapper, never()).findActiveScoped(anyLong(), any(), anyLong(), any());
        verify(policyMapper).insert(any(SessionPolicyEntity.class));
    }

    // ============================== 可见范围 ==============================

    @Test
    @DisplayName("list 走含平台级的那条查询，与 page 同一口径")
    void listDelegatesToThePlatformInclusiveQuery() {
        when(policyMapper.selectVisible(TENANT)).thenReturn(List.of());

        service.list(TENANT);

        verify(policyMapper).selectVisible(TENANT);
    }

    @Test
    @DisplayName("平台级档位钉在 SQL 里：selectVisible 自带 tenant_id IN (0, 本租户)")
    void selectVisibleCarriesThePlatformTierInItsOwnSql() throws Exception {
        Method method = SessionPolicyMapper.class.getMethod("selectVisible", long.class);
        Select select = method.getAnnotation(Select.class);
        assertNotNull(select, "selectVisible 不再是注解式 SQL 了，本用例要换成能读到 SQL 文本的方式");
        String sql = String.join(" ", select.value());

        // mapper 是 mock 的，上面那个用例只能证明「调用了 selectVisible」，无法证明其查询范围
        assertTrue(sql.contains("tenant_id IN (0, #{tenantId})"),
                "page() 一直是「本租户 OR 平台」，list() 过去只查本租户。两个方法对同一批数据给出不同范围，"
                        + "本身就是缺陷——即便各自单看都说得通。实际 SQL=" + sql);
    }

    // ============================== 切换默认 ==============================

    @Test
    @DisplayName("切换默认按策略行自己的租户重置，不是按调用方的上下文租户")
    void markDefaultResetsByThePolicyRowsOwnTenant() {
        // 平台管理员的会话绑定在其归属租户 TENANT 上，而要改的是平台级策略（tenant_id = 0）
        setAuthentication(true);
        when(policyMapper.selectById(3L)).thenReturn(policy(3L, PLATFORM, "平台下发的", "TENANT", null, "ACTIVE", 0));
        when(policyMapper.markDefault(PLATFORM, 3L)).thenReturn(1);

        service.markDefault(TENANT, 3L);

        // 用调用方租户会清空归属租户的默认位，而平台级出现两条默认位并存——随后冲突 uk_session_default
        verify(policyMapper).clearDefault(PLATFORM);
        verify(policyMapper, never()).clearDefault(TENANT);
        verify(policyMapper).markDefault(PLATFORM, 3L);
    }

    @Test
    @DisplayName("APP/ROLE 作用域不能设为默认：那两档按 scopeId 精确命中，默认位对它们没有含义")
    void markDefaultRefusesNonTenantScope() {
        when(policyMapper.selectById(31L)).thenReturn(policy(31L, TENANT, "财务系统专用", "APP", APP_ID, "ACTIVE", 0));

        BizException e = assertThrows(BizException.class, () -> service.markDefault(TENANT, 31L));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, e.getErrorCode());
        assertTrue(e.getMessage().contains("TENANT"), e.getMessage());
        verify(policyMapper, never()).clearDefault(anyLong());
    }

    @Test
    @DisplayName("停用的策略不能设为默认：那会让租户停在「有默认、但谁都不生效」的状态")
    void markDefaultRefusesADisabledPolicy() {
        when(policyMapper.selectById(11L))
                .thenReturn(policy(11L, TENANT, "租户的", "TENANT", null, "DISABLED", 0));

        BizException e = assertThrows(BizException.class, () -> service.markDefault(TENANT, 11L));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, e.getErrorCode());
        assertTrue(e.getMessage().contains("先启用"), e.getMessage());
        verify(policyMapper, never()).clearDefault(anyLong());
        verify(policyMapper, never()).markDefault(anyLong(), anyLong());
    }

    // ============================== 新建、更新与删除 ==============================

    @Test
    @DisplayName("本租户一条默认都没有时，新建的 TENANT 作用域启用策略自动成为默认")
    void firstTenantScopePolicyBecomesTheDefault() {
        when(policyMapper.countDefault(TENANT)).thenReturn(0);

        service.create(TENANT, form("租户的第一条", "TENANT", null, "ACTIVE"));

        assertEquals(Integer.valueOf(1), capturedInsert().getIsDefault(),
                "否则新租户配完策略仍然「谁都不生效」，只是把「谁生效不明确」换成了一个更安静的空档");
    }

    @Test
    @DisplayName("APP 作用域的新策略永远不拿默认位，即便本租户一条默认都没有")
    void appScopePolicyNeverBecomesTheDefault() {
        when(policyMapper.countDefault(TENANT)).thenReturn(0);
        when(policyMapper.findActiveScoped(TENANT, "APP", APP_ID, null)).thenReturn(null);

        service.create(TENANT, form("财务系统专用", "APP", APP_ID, "ACTIVE"));

        assertEquals(Integer.valueOf(0), capturedInsert().getIsDefault(),
                "APP/ROLE 档按 scopeId 精确命中，给它一个默认位只会在界面上造出一个读不出来的状态");
    }

    @Test
    @DisplayName("更新是全量替换：默认位必须沿用原值，不能让请求体决定")
    void updateCarriesOverTheDefaultFlagInsteadOfTrustingTheRequest() {
        when(policyMapper.selectById(11L))
                .thenReturn(policy(11L, TENANT, "租户默认", "TENANT", null, "ACTIVE", 1));
        SessionPolicyEntity body = form("改个名字", "TENANT", null, "ACTIVE");
        // 请求体中的取值不参与判定：否则一次普通的 PUT 即可绕过 markDefault 产生第二条默认策略，
        // 或静默清空默认位
        body.setIsDefault(0);

        service.update(TENANT, 11L, body);

        ArgumentCaptor<SessionPolicyEntity> captor = ArgumentCaptor.forClass(SessionPolicyEntity.class);
        verify(policyMapper).updateById(captor.capture());
        assertEquals(Integer.valueOf(1), captor.getValue().getIsDefault(),
                "updateById 是全量替换，而 is_default 不是表单字段：不沿用原值就会被请求体覆盖");
    }

    @Test
    @DisplayName("默认策略不允许删除：删掉等于让整个租户静默回落到平台默认或配置文件默认值")
    void defaultPolicyCannotBeDeleted() {
        when(policyMapper.selectById(11L))
                .thenReturn(policy(11L, TENANT, "租户默认", "TENANT", null, "ACTIVE", 1));

        BizException e = assertThrows(BizException.class, () -> service.delete(TENANT, 11L));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, e.getErrorCode());
        assertTrue(e.getMessage().contains("切换默认"), e.getMessage());
        verify(policyMapper, never()).deleteById(anyLong());
    }

    @Test
    @DisplayName("状态词表在保存期就守住，小写归一成大写")
    void statusVocabularyIsGuardedAndNormalised() {
        BizException e = assertThrows(BizException.class,
                () -> service.create(TENANT, form("拼错状态", "TENANT", null, "ENABLED")));
        assertEquals(ErrorCode.VALIDATION_FAILED, e.getErrorCode());

        service.create(TENANT, form("小写状态", "TENANT", null, "active"));

        // 解析与 APP/ROLE 命中都只认字面量 ACTIVE："active" 会被判成不生效，而界面上仍显示为启用
        assertEquals("ACTIVE", capturedInsert().getStatus());
    }

    // ============================== 夹具 ==============================

    private static SessionPolicyEntity policy(long id, Long tenantId, String name, String scopeType,
                                              Long scopeId, String status, Integer isDefault) {
        SessionPolicyEntity entity = new SessionPolicyEntity();
        entity.setId(id);
        entity.setTenantId(tenantId);
        entity.setName(name);
        entity.setScopeType(scopeType);
        entity.setScopeId(scopeId);
        entity.setAbsoluteTimeoutMinutes(480);
        entity.setIdleTimeoutMinutes(30);
        entity.setMaxConcurrentSessions(5);
        entity.setStatus(status);
        entity.setIsDefault(isDefault);
        return entity;
    }

    private static SessionPolicyEntity form(String name, String scopeType, Long scopeId, String status) {
        SessionPolicyEntity entity = new SessionPolicyEntity();
        entity.setName(name);
        entity.setScopeType(scopeType);
        entity.setScopeId(scopeId);
        entity.setAbsoluteTimeoutMinutes(480);
        entity.setIdleTimeoutMinutes(30);
        entity.setMaxConcurrentSessions(5);
        entity.setStatus(status);
        return entity;
    }

    private SessionPolicyEntity capturedInsert() {
        ArgumentCaptor<SessionPolicyEntity> captor = ArgumentCaptor.forClass(SessionPolicyEntity.class);
        verify(policyMapper).insert(captor.capture());
        return captor.getValue();
    }

    private static void setAuthentication(boolean platformAdmin) {
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                UserPrincipal.builder()
                        .id(1L)
                        .tenantId(TENANT)
                        .username("policy-admin")
                        .principalType(UserPrincipal.TYPE_USER)
                        .platformAdmin(platformAdmin)
                        .tenantAdmin(true)
                        .build(),
                null, List.of()));
    }
}
