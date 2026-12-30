package com.nexusiam.mfa.impl;

import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.mfa.impl.entity.MfaPolicyEntity;
import com.nexusiam.mfa.impl.mapper.MfaPolicyMapper;
import org.apache.ibatis.annotations.Select;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.lang.reflect.Method;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * MFA 生效策略的解析规则（纯 Mockito，无 Spring 容器/DB；身份由 {@link #setAuthentication} 构造）。
 *
 * <p>覆盖两类缺陷：</p>
 * <ol>
 *   <li><b>存在多条启用策略时无法分辨哪一条生效。</b>在「租户默认」档按
 *       {@code ORDER BY id ASC LIMIT 1} 于全部 ACTIVE 行取值，结果取决于<b>插入顺序</b>。
 *       种子数据一次写入三条 {@code tenant_id = 0} 的 ACTIVE 策略，「自适应 MFA」恒定胜出，
 *       启用「强制 MFA」不产生效果，而界面上三条均显示「启用」。</li>
 *   <li><b>新增应用级策略后，仅登录平台也会触发应用级策略。</b>绑定关系只记在
 *       {@code nxi_app.mfa_policy_id} 这个反向指针上，策略行自身无法表达已被某个应用绑定，
 *       该档扫描无法将其排除。控制台登录传入的 {@code appId} 是 null，
 *       本应与任何应用绑定无关，却会被一条 id 最小的应用级策略接管。</li>
 * </ol>
 *
 * <p>两类缺陷同一根因：<b>反向指针无法表达排他性</b>。处理方式是把生效判定从推导改为显式标记
 * （{@code is_default}，同租户至多一条，由 {@code uk_mfa_default} 在库层保证），
 * 使「被某个应用绑定」与「是本租户默认」成为两个独立条件。</p>
 */
class MfaPolicyServiceResolutionTest {

    private static final Long TENANT = 7L;
    private static final Long PLATFORM = TenantContext.PLATFORM_TENANT_ID;
    private static final Long APP_ID = 5L;

    private MfaPolicyMapper policyMapper;
    private AppMetaReader appMetaReader;
    private MfaPolicyService service;

    @BeforeEach
    void setUp() {
        policyMapper = mock(MfaPolicyMapper.class);
        appMetaReader = mock(AppMetaReader.class);
        service = new MfaPolicyService(policyMapper, appMetaReader, mock(AuditService.class));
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
        // 该桩返回的正是按 ORDER BY id ASC LIMIT 1 于全部 ACTIVE 行取值时会选中的那一条。
        // 当前解析不查询它，因此一旦恢复按 id 取值，本用例立即失败
        when(policyMapper.selectOne(any())).thenReturn(policy(1L, TENANT, "自适应 MFA", "ACTIVE", 0));
        when(policyMapper.selectDefault(TENANT)).thenReturn(policy(99L, TENANT, "强制 MFA", "ACTIVE", 1));

        MfaPolicyEntity winner = service.resolveEffective(TENANT, null, null);

        assertId(99L, winner,
                "生效策略必须由 is_default 决定。退回「id 最小的启用行」的话，管理员启用「强制 MFA」"
                        + "不会有任何效果——种子里「自适应 MFA」的 id 更小，它永远赢，而界面上三条都显示「启用」");
        assertEquals("强制 MFA", winner.getName());
        verify(policyMapper, never()).selectOne(any());
    }

    @Test
    @DisplayName("只登录平台（appId 为空）：应用绑定的策略不会被当成租户默认")
    void appBoundPolicyDoesNotLeakIntoAPlatformOnlyLogin() {
        // 同一条对照桩：控制台登录传入的 appId 是 null，不应与任何应用绑定相关
        when(policyMapper.selectOne(any())).thenReturn(policy(1L, TENANT, "绑在财务系统上的强制 MFA", "ACTIVE", 0));
        when(policyMapper.selectDefault(TENANT)).thenReturn(null);
        when(policyMapper.selectDefault(PLATFORM)).thenReturn(null);

        MfaPolicyEntity winner = service.resolveEffective(TENANT, null, null);

        assertId(0L, winner,
                "没有任何显式默认时必须落到内置兜底（id=0），而不是随手捡一条 ACTIVE 行。"
                        + "旧解析在这里会把一条绑在某个应用上的策略当成租户默认，"
                        + "于是「只登录平台也触发了应用级策略」");
        // appId 为空时不得读取应用元数据：读取即表明该档仍在考察应用绑定
        verifyNoInteractions(appMetaReader);
        verify(policyMapper, never()).selectOne(any());
    }

    @Test
    @DisplayName("租户默认优先于平台默认，且命中即止")
    void tenantDefaultBeatsPlatformDefault() {
        when(policyMapper.selectDefault(TENANT)).thenReturn(policy(11L, TENANT, "租户自己的", "ACTIVE", 1));
        when(policyMapper.selectDefault(PLATFORM)).thenReturn(policy(2L, PLATFORM, "平台下发的", "ACTIVE", 1));

        assertId(11L, service.resolveEffective(TENANT, null, null), "租户有自己的默认时不该再去看平台级");
        verify(policyMapper, never()).selectDefault(PLATFORM);
    }

    @Test
    @DisplayName("平台上下文（租户为空回落成 0）解析出平台默认，且只查一次")
    void platformContextResolvesThePlatformDefault() {
        when(policyMapper.selectDefault(PLATFORM)).thenReturn(policy(2L, PLATFORM, "平台下发的", "ACTIVE", 1));

        assertId(2L, service.resolveEffective(PLATFORM, null, null),
                "MfaPortImpl 在 tenantId 为空时回落成 0，这条路径必须能解析出平台默认，"
                        + "否则平台侧登录会一路落到内置兜底");
        verify(policyMapper, times(1)).selectDefault(PLATFORM);
    }

    // ============================== 停用即不执行 ==============================

    @Test
    @DisplayName("应用绑定的策略已停用：跳过它，回落到租户默认")
    void disabledAppBindingIsSkipped() {
        when(appMetaReader.mfaPolicyIdOf(TENANT, APP_ID)).thenReturn(7L);
        when(policyMapper.selectOne(any())).thenReturn(policy(7L, TENANT, "已停用的应用策略", "DISABLED", 0));
        when(policyMapper.selectDefault(TENANT)).thenReturn(policy(11L, TENANT, "租户默认", "ACTIVE", 1));

        assertId(11L, service.resolveEffective(TENANT, APP_ID, null),
                "管理员已停用该策略，继续执行会使停用开关失去作用");
    }

    @Test
    @DisplayName("租户默认已停用：跳过它，回落到平台默认")
    void disabledTenantDefaultFallsThroughToThePlatformDefault() {
        when(policyMapper.selectDefault(TENANT)).thenReturn(policy(11L, TENANT, "租户默认但已停用", "DISABLED", 1));
        when(policyMapper.selectDefault(PLATFORM)).thenReturn(policy(2L, PLATFORM, "平台下发的", "ACTIVE", 1));

        assertId(2L, service.resolveEffective(TENANT, null, null),
                "默认那条被停用后必须继续向下解析，而不是把一条停用的策略拿去执行");
    }

    // ============================== 应用绑定下拉的可见范围 ==============================

    @Test
    @DisplayName("list 走含平台级的那条查询：否则「给应用绑平台默认策略」在下拉里根本选不到")
    void listDelegatesToThePlatformInclusiveQuery() {
        when(policyMapper.selectVisible(TENANT)).thenReturn(List.of());

        service.list(TENANT);

        verify(policyMapper).selectVisible(TENANT);
    }

    @Test
    @DisplayName("平台级档位钉在 SQL 里：selectVisible 自带 tenant_id IN (0, 本租户)")
    void selectVisibleCarriesThePlatformTierInItsOwnSql() throws Exception {
        Method method = MfaPolicyMapper.class.getMethod("selectVisible", long.class);
        Select select = method.getAnnotation(Select.class);
        assertNotNull(select, "selectVisible 不再是注解式 SQL 了，本用例要换成能读到 SQL 文本的方式");
        String sql = String.join(" ", select.value());

        // page() 的范围一直是「本租户 OR 平台」，list() 必须与之相同。两个方法对同一批数据给出不同范围即为缺陷，
        // 而 list() 支撑的正是 /all 那个「供应用绑定策略时使用」的下拉——排除平台级会使平台策略不可选。
        // mapper 是 mock 的，上面那个用例只能证明「调用了 selectVisible」，无法证明其查询范围
        assertTrue(sql.contains("tenant_id IN (0, #{tenantId})"),
                "少了平台级档位，种子下发的三条平台策略在应用绑定下拉里就不存在: " + sql);
    }

    // ============================== 切换默认 ==============================

    @Test
    @DisplayName("切换默认按策略行自己的租户重置，不是按调用方的上下文租户")
    void markDefaultResetsByThePolicyRowsOwnTenant() {
        // 平台管理员的会话绑定在其归属租户 TENANT 上，而要改的是平台级策略（tenant_id = 0）
        setAuthentication(true);
        when(policyMapper.selectOne(any())).thenReturn(policy(3L, PLATFORM, "平台下发的", "ACTIVE", 0));
        when(policyMapper.markDefault(PLATFORM, 3L)).thenReturn(1);
        when(policyMapper.selectById(3L)).thenReturn(policy(3L, PLATFORM, "平台下发的", "ACTIVE", 1));

        service.markDefault(TENANT, 3L);

        // 用调用方租户会清空归属租户的默认位，而平台级出现两条默认位并存——随后冲突 uk_mfa_default
        verify(policyMapper).clearDefault(PLATFORM);
        verify(policyMapper, never()).clearDefault(TENANT);
        verify(policyMapper).markDefault(PLATFORM, 3L);
    }

    @Test
    @DisplayName("停用的策略不能设为默认：那会让租户停在「有默认、但谁都不生效」的状态")
    void markDefaultRefusesADisabledPolicy() {
        when(policyMapper.selectOne(any())).thenReturn(policy(11L, TENANT, "租户的", "DISABLED", 0));

        BizException e = assertThrows(BizException.class, () -> service.markDefault(TENANT, 11L));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, e.getErrorCode());
        assertTrue(e.getMessage().contains("先启用"), e.getMessage());
        verify(policyMapper, never()).clearDefault(anyLong());
        verify(policyMapper, never()).markDefault(anyLong(), anyLong());
    }

    // ============================== 新建与删除 ==============================

    @Test
    @DisplayName("本租户一条默认都没有时，新建的启用策略自动成为默认")
    void firstActivePolicyInATenantBecomesTheDefault() {
        when(policyMapper.countDefault(TENANT)).thenReturn(0);

        service.create(TENANT, form("财务系统强制双因子", "ACTIVE"));

        assertEquals(Integer.valueOf(1), capturedInsert().getIsDefault(),
                "否则新租户配完策略仍然「谁都不生效」，只是把「谁生效不明确」换成了一个更安静的空档");
    }

    @Test
    @DisplayName("已有默认但那条是停用的：新建不抢默认位，否则两条 is_default=1 撞唯一索引")
    void disabledDefaultStillBlocksAutoDefault() {
        // countDefault 不看 status，selectDefault 看。此处构造的正是两者结果不同的库状态
        when(policyMapper.countDefault(TENANT)).thenReturn(1);
        when(policyMapper.selectDefault(TENANT)).thenReturn(null);

        service.create(TENANT, form("新策略", "ACTIVE"));

        assertEquals(Integer.valueOf(0), capturedInsert().getIsDefault(),
                "自动置默认的判定必须用 countDefault。用 selectDefault 会漏掉「默认那条已停用」，"
                        + "于是新策略也被置成默认，与停用的那条撞 uk_mfa_default，新建以一个 1062 收场");
        verify(policyMapper, never()).selectDefault(anyLong());
    }

    @Test
    @DisplayName("新建的停用策略不抢默认位")
    void disabledNewPolicyDoesNotBecomeTheDefault() {
        when(policyMapper.countDefault(TENANT)).thenReturn(0);

        service.create(TENANT, form("先建着待用", "DISABLED"));

        assertEquals(Integer.valueOf(0), capturedInsert().getIsDefault(),
                "停用的策略不可能生效，标成默认只会造出一个空档");
    }

    @Test
    @DisplayName("默认策略不允许删除：删掉等于让整个租户静默回落到平台默认或内置兜底")
    void defaultPolicyCannotBeDeleted() {
        when(policyMapper.selectOne(any())).thenReturn(policy(11L, TENANT, "租户默认", "ACTIVE", 1));

        BizException e = assertThrows(BizException.class, () -> service.delete(TENANT, 11L));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, e.getErrorCode());
        assertTrue(e.getMessage().contains("切换默认"), e.getMessage());
        verify(policyMapper, never()).deleteById(anyLong());
    }

    @Test
    @DisplayName("状态词表在保存期就守住，小写归一成大写")
    void statusVocabularyIsGuardedAndNormalised() {
        BizException e = assertThrows(BizException.class, () -> service.create(TENANT, form("拼错状态", "ENABLED")));
        assertEquals(ErrorCode.VALIDATION_FAILED, e.getErrorCode());

        service.create(TENANT, form("小写状态", "active"));

        // resolveEffective 只认字面量 ACTIVE："active" 会被判成不生效，而界面上仍显示为启用
        assertEquals("ACTIVE", capturedInsert().getStatus());
    }

    // ============================== 夹具 ==============================

    private static MfaPolicyEntity policy(long id, Long tenantId, String name, String status, Integer isDefault) {
        MfaPolicyEntity entity = new MfaPolicyEntity();
        entity.setId(id);
        entity.setTenantId(tenantId);
        entity.setName(name);
        entity.setMode(MfaPolicyService.MODE_ADAPTIVE);
        entity.setEnabledFactors("TOTP,EMAIL_OTP");
        entity.setStatus(status);
        entity.setIsDefault(isDefault);
        return entity;
    }

    private static MfaPolicyEntity form(String name, String status) {
        MfaPolicyEntity entity = new MfaPolicyEntity();
        entity.setName(name);
        entity.setMode(MfaPolicyService.MODE_ADAPTIVE);
        entity.setEnabledFactors("TOTP,EMAIL_OTP");
        entity.setStatus(status);
        return entity;
    }

    private MfaPolicyEntity capturedInsert() {
        ArgumentCaptor<MfaPolicyEntity> captor = ArgumentCaptor.forClass(MfaPolicyEntity.class);
        verify(policyMapper).insert(captor.capture());
        return captor.getValue();
    }

    /**
     * {@code assertEquals(long, Long)} 会同时匹配 {@code (long,long)} 与 {@code (Object,Object)}
     * 两个重载而报歧义，本工程里所有「字面量比实体主键」的断言统一走这里。
     */
    private static void assertId(long expected, MfaPolicyEntity actual, String message) {
        assertEquals(Long.valueOf(expected), actual.getId(), message);
    }

    private static void setAuthentication(boolean platformAdmin) {
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                UserPrincipal.builder()
                        .id(1L)
                        .tenantId(TENANT)
                        .username("policy-admin")
                        .principalType(UserPrincipal.TYPE_USER)
                        .platformAdmin(platformAdmin)
                        .build(),
                null, List.of()));
    }
}
