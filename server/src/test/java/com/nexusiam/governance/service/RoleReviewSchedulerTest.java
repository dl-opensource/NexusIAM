package com.nexusiam.governance.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.authz.service.AppGrantService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.governance.dto.AccessReviewSaveRequest;
import com.nexusiam.governance.dto.GovGrantSnapshot;
import com.nexusiam.governance.dto.GovRoleReviewCandidate;
import com.nexusiam.governance.entity.GovAccessReviewEntity;
import com.nexusiam.governance.entity.GovAccessReviewItemEntity;
import com.nexusiam.governance.mapper.GovAccessReviewItemMapper;
import com.nexusiam.governance.mapper.GovAccessReviewMapper;
import com.nexusiam.governance.mapper.GovDirectoryMapper;
import com.nexusiam.governance.support.GovAudit;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.session.impl.RedisLockSupport;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.scheduling.annotation.Scheduled;

import java.lang.reflect.Method;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 角色的「审查间隔（天）」必须真的到点发起访问审查（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>这条链路此前整个是空的：{@code selectRolesDueForReview} 与 {@code GovRoleReviewCandidate}
 * 没有任何调用方，管理员在角色页填了 90 天，库里存下数字之后再也不会发生任何事。
 * 因此这里钉两件事：一是调度真的把到期角色交给 {@code AccessReviewService#create}（而不是自己插一行空壳活动），
 * 二是「到期」与「不重复建」的判定口径——它们全在 SQL 里，mapper 是 mock 的，
 * 只验证「调了查询」证明不了它查得对，必须像 {@code GovDirectoryTest} 那样直接读 SQL 文本。</p>
 */
class RoleReviewSchedulerTest {

    private static final String EXPECTED_LOCK = "governance:access-review-role-schedule";
    private static final String OVERDUE_SWEEP_LOCK = "governance:access-review-overdue-sweep";
    private static final int DUE_ROLE_BATCH = 50;
    private static final Long TENANT = 7L;
    private static final Long OTHER_TENANT = 8L;
    private static final Long ROLE_ID = 41L;
    private static final Long OTHER_ROLE_ID = 42L;
    private static final Long REVIEW_ID = 500L;
    private static final Long BINDING_ID = 800L;
    private static final Long SUBJECT_ID = 9L;
    private static final String ROLE_NAME = "财务审批员";

    private GovDirectoryMapper directoryMapper;
    private AccessReviewService accessReviewService;
    private RedisLockSupport lockSupport;
    private RoleReviewScheduler scheduler;

    /** Lambda 条件构造器即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, GovAccessReviewEntity.class);
        TableInfoHelper.initTableInfo(assistant, GovAccessReviewItemEntity.class);
    }

    @BeforeEach
    void setUp() {
        directoryMapper = mock(GovDirectoryMapper.class);
        accessReviewService = mock(AccessReviewService.class);
        lockSupport = mock(RedisLockSupport.class);
        scheduler = new RoleReviewScheduler(directoryMapper, accessReviewService, lockSupport);
    }

    @AfterEach
    void clearTenantContext() {
        TenantContext.clear();
    }

    // ============================== 到期角色真的开出一场活动 ==============================

    @Test
    @DisplayName("到期角色：走 create 建一场 ROLE 范围的活动，审查人策略落在角色负责人上")
    void dueRoleOpensARoleScopedCampaign() {
        grantLock();
        stubDueRoles(candidate(TENANT, ROLE_ID));
        when(accessReviewService.create(any(), any(), anyString())).thenReturn(REVIEW_ID);

        scheduler.openDueRoleReviews();

        ArgumentCaptor<AccessReviewSaveRequest> request = ArgumentCaptor.forClass(AccessReviewSaveRequest.class);
        verify(accessReviewService).create(eq(TENANT), request.capture(), eq(GovConstants.SYSTEM_OPERATOR));
        AccessReviewSaveRequest saved = request.getValue();
        assertEquals(GovConstants.SCOPE_ROLE, saved.getScopeType());
        assertEquals(List.of(ROLE_ID), saved.getScopeIds(), "范围必须正好是这一个到期角色，不得扩大为全租户");
        assertEquals(GovConstants.REVIEWER_ROLE_OWNER, saved.getReviewerStrategy());
        assertTrue(saved.getName().contains(ROLE_NAME), "活动名要能看出审的是哪个角色：" + saved.getName());
        assertTrue(saved.getName().length() <= 128, "name 列宽 128，超长在 MySQL 严格模式下直接报错");
        assertNull(saved.getCode(), "编码留给 create 按 AR-yyyyMMdd-序号 生成，别自己拼一个撞唯一键");
        assertFalse(Boolean.FALSE.equals(saved.getStartImmediately()),
                "只建 DRAFT 空壳等于什么都没发起：审查人收不到待办，间隔依然是个不起作用的数字");
    }

    @Test
    @DisplayName("到期角色：活动真的落库——租户、范围、操作者与快照明细都对得上（真实 create 路径）")
    void dueRoleLandsARealCampaignRow() {
        GovAccessReviewMapper reviewMapper = mock(GovAccessReviewMapper.class);
        GovAccessReviewItemMapper itemMapper = mock(GovAccessReviewItemMapper.class);
        GovDirectory directory = mock(GovDirectory.class);
        AccessReviewService realService = new AccessReviewService(reviewMapper, itemMapper, directoryMapper,
                directory, mock(GovNotifier.class), mock(GovAudit.class), mock(RoleService.class),
                mock(SubjectRoleService.class), mock(AppGrantService.class), mock(RedisLockSupport.class),
                mock(IdentityEventPublisher.class));
        scheduler = new RoleReviewScheduler(directoryMapper, realService, lockSupport);
        grantLock();
        stubDueRoles(candidate(TENANT, ROLE_ID));
        when(directory.roleExists(TENANT, ROLE_ID)).thenReturn(true);
        AtomicReference<GovAccessReviewEntity> inserted = new AtomicReference<>();
        long[] tenantAtInsert = {0L};
        String[] statusAtInsert = {null};
        when(reviewMapper.insert(any(GovAccessReviewEntity.class))).thenAnswer(invocation -> {
            GovAccessReviewEntity entity = invocation.getArgument(0);
            entity.setId(REVIEW_ID);
            inserted.set(entity);
            tenantAtInsert[0] = TenantContext.effectiveTenantId();
            statusAtInsert[0] = entity.getStatus();
            return 1;
        });
        when(reviewMapper.selectOne(any())).thenAnswer(invocation -> inserted.get());
        when(directoryMapper.selectReviewableRoleBindings(eq(TENANT), eq(List.of(ROLE_ID)), isNull(), isNull(),
                isNull(), any(LocalDateTime.class), anyInt())).thenReturn(List.of(binding()));
        when(itemMapper.selectDecisionGroup(REVIEW_ID))
                .thenReturn(List.of(Map.of("decision", GovConstants.DECISION_PENDING, "cnt", 1L)));

        scheduler.openDueRoleReviews();

        GovAccessReviewEntity row = inserted.get();
        assertNotNull(row, "到期角色没有建出任何活动，审查间隔仍然是个不起作用的数字");
        assertEquals(TENANT, row.getTenantId());
        assertEquals(TENANT, tenantAtInsert[0], "落库那一刻的生效租户必须是角色自己的租户");
        assertEquals(GovConstants.SCOPE_ROLE, row.getScopeType());
        assertEquals(String.valueOf(ROLE_ID), row.getScopeIds());
        assertEquals(GovConstants.REVIEWER_ROLE_OWNER, row.getReviewerStrategy());
        assertEquals(GovConstants.SYSTEM_OPERATOR, row.getCreatedBy());
        assertTrue(row.getCode().startsWith("AR-"), "活动编码沿用既有约定：" + row.getCode());
        // 插入的是同一个对象引用，generateItems 随后原地改它的状态，因此只能在 insert 那一刻取快照
        assertEquals(GovConstants.REVIEW_DRAFT, statusAtInsert[0], "插入时是 DRAFT，随后由 generateItems 推进");

        ArgumentCaptor<GovAccessReviewItemEntity> item = ArgumentCaptor.forClass(GovAccessReviewItemEntity.class);
        verify(itemMapper).insert(item.capture());
        assertEquals(REVIEW_ID, item.getValue().getReviewId());
        assertEquals(TENANT, item.getValue().getTenantId());
        assertEquals(GovConstants.GRANT_ROLE, item.getValue().getGrantType());
        assertEquals(BINDING_ID, item.getValue().getGrantId());

        ArgumentCaptor<GovAccessReviewEntity> updated = ArgumentCaptor.forClass(GovAccessReviewEntity.class);
        verify(reviewMapper, times(2)).updateById(updated.capture());
        GovAccessReviewEntity launched = updated.getAllValues().get(1);
        assertEquals(GovConstants.REVIEW_IN_PROGRESS, launched.getStatus(), "活动必须真的开始，不能停在 DRAFT");
        assertNotNull(launched.getStartedAt(), "没有 startedAt 就算不出审查截止时刻，超期扫描也永远扫不到它");
        assertEquals(1, launched.getTotalItems());
    }

    @Test
    @DisplayName("没有到期角色：一场活动都不建")
    void emptyScanOpensNothing() {
        grantLock();
        when(directoryMapper.selectRolesDueForReview(any(LocalDateTime.class), anyInt())).thenReturn(List.of());

        scheduler.openDueRoleReviews();

        verifyNoInteractions(accessReviewService);
    }

    @Test
    @DisplayName("多个租户的到期角色：各建一场，且各自落在自己的租户上")
    void eachRoleGetsItsOwnCampaignInItsOwnTenant() {
        grantLock();
        stubDueRoles(candidate(TENANT, ROLE_ID), candidate(OTHER_TENANT, OTHER_ROLE_ID));
        List<Long> requestedTenants = new ArrayList<>();
        List<Long> contextTenants = new ArrayList<>();
        when(accessReviewService.create(any(), any(), anyString())).thenAnswer(invocation -> {
            requestedTenants.add(invocation.getArgument(0));
            contextTenants.add(TenantContext.effectiveTenantId());
            return REVIEW_ID;
        });

        scheduler.openDueRoleReviews();

        assertEquals(List.of(TENANT, OTHER_TENANT), requestedTenants);
        assertEquals(List.of(TENANT, OTHER_TENANT), contextTenants,
                "跨租户扫描后必须切到角色自己的租户再建活动，否则活动与明细会落进错误的租户");
    }

    @Test
    @DisplayName("一个角色建活动失败：其余角色照常建，不能让一颗脏数据停掉整轮")
    void oneRoleFailingDoesNotStopTheRest() {
        grantLock();
        stubDueRoles(candidate(TENANT, ROLE_ID), candidate(OTHER_TENANT, OTHER_ROLE_ID));
        when(accessReviewService.create(eq(TENANT), any(), anyString()))
                .thenThrow(new BizException(ErrorCode.CONFLICT, "审查活动编码已存在"));
        when(accessReviewService.create(eq(OTHER_TENANT), any(), anyString())).thenReturn(REVIEW_ID);

        assertDoesNotThrow(() -> scheduler.openDueRoleReviews());

        verify(accessReviewService).create(eq(OTHER_TENANT), any(), eq(GovConstants.SYSTEM_OPERATOR));
    }

    @Test
    @DisplayName("扫描本身失败：只记日志，异常不能穿透出去打断后续调度轮次")
    void scanFailureDoesNotBreakTheSchedule() {
        grantLock();
        when(directoryMapper.selectRolesDueForReview(any(LocalDateTime.class), anyInt()))
                .thenThrow(new IllegalStateException("db down"));

        assertDoesNotThrow(() -> scheduler.openDueRoleReviews());

        verifyNoInteractions(accessReviewService);
    }

    // ============================== 租户上下文 ==============================

    @Test
    @DisplayName("调度线程没有上下文：建活动前用 runAs 声明角色租户，并带上旁路与平台管理员身份")
    void tenantContextIsEstablishedForTheSchedulerThread() {
        grantLock();
        stubDueRoles(candidate(TENANT, ROLE_ID));
        long[] contextTenant = {0L};
        boolean[] bypass = {false};
        boolean[] platformAdmin = {false};
        when(accessReviewService.create(any(), any(), anyString())).thenAnswer(invocation -> {
            contextTenant[0] = TenantContext.effectiveTenantId();
            bypass[0] = TenantContext.isTenantBypass();
            platformAdmin[0] = TenantContext.isPlatformAdmin();
            return REVIEW_ID;
        });

        scheduler.openDueRoleReviews();

        assertEquals(TENANT, contextTenant[0],
                "TenantContext.effectiveTenantId() 在没有上下文时会抛异常，审计与自动填充都依赖它");
        assertTrue(bypass[0], "GovTenants.canMutate 靠旁路身份放行系统流程");
        assertTrue(platformAdmin[0], "服务层的权限校验会回落到本上下文，不显式声明会被自己拒绝");
        assertNull(TenantContext.get(), "runAs 结束后必须恢复原上下文，不能把租户身份留在调度线程上");
    }

    // ============================== 到期与幂等的判定口径（SQL 文本） ==============================

    @Test
    @DisplayName("「到期」= 一个审查间隔内没发起过活动；间隔为 0 的角色不参与")
    void dueMeansTheIntervalWindowHasElapsed() throws Exception {
        String sql = dueForReviewSql();

        assertTrue(sql.contains("r.review_interval_days > 0"),
                "间隔 0 表示不审查，纳入即等于为未配置周期的角色强制创建活动。实际 SQL=" + sql);
        assertTrue(sql.contains("v.created_at >= DATE_SUB(#{now}, INTERVAL r.review_interval_days DAY)"),
                "没有这条按角色间隔算的窗口比较，「90 天审一次」就无从判定。实际 SQL=" + sql);
        assertTrue(sql.contains("r.status = 'ACTIVE'"), "停用角色不该再发起审查。实际 SQL=" + sql);
    }

    @Test
    @DisplayName("已有在途活动的角色不再建第二场：状态守卫与时间窗口是「或」，不是「与」")
    void openCampaignBlocksASecondOneRegardlessOfItsAge() throws Exception {
        String sql = dueForReviewSql();

        assertTrue(sql.contains("v.status IN ('DRAFT', 'IN_PROGRESS')"),
                "只看 created_at 时，一场拖过整个周期的在途活动会让同一个角色再开一场，"
                        + "审查人收到两份重叠的待办。实际 SQL=" + sql);
        assertTrue(sql.contains("OR v.created_at >="),
                "两个条件必须是或：写成 AND 的话状态守卫只在窗口内生效，拖过周期的在途活动仍重复建。实际 SQL=" + sql);
    }

    @Test
    @DisplayName("幂等判定按角色逐个匹配、且只在角色自己的租户内比对，平台级角色不参与")
    void idempotencyIsPerRoleAndPerTenant() throws Exception {
        String sql = dueForReviewSql();

        assertTrue(sql.contains("FIND_IN_SET(r.id, REPLACE(v.scope_ids, ' ', ''))"),
                "必须匹配到这一个角色：只判「本租户有没有 ROLE 活动」会让一场活动压住所有角色。实际 SQL=" + sql);
        assertTrue(sql.contains("v.tenant_id = r.tenant_id"),
                "缺少租户关联会以其他租户的活动抑制本租户角色。实际 SQL=" + sql);
        assertTrue(sql.contains("r.tenant_id > 0"),
                "平台级角色是全局定义，审查其绑定没有租户上下文可落。实际 SQL=" + sql);
    }

    // ============================== 多节点互斥 ==============================

    @Test
    @DisplayName("没抢到锁：连扫描都不做，一场活动都不会建")
    void roundIsSkippedWhenAnotherNodeHoldsTheLock() {
        scheduler.openDueRoleReviews();

        verify(directoryMapper, never()).selectRolesDueForReview(any(LocalDateTime.class), anyInt());
        verifyNoInteractions(accessReviewService);
    }

    @Test
    @DisplayName("锁名固定且与超期扫描不共用，TTL 不短于一轮建活动 + 拍快照的耗时")
    void lockNameAndTtlAreTheIntendedOnes() {
        scheduler.openDueRoleReviews();

        ArgumentCaptor<String> name = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Duration> ttl = ArgumentCaptor.forClass(Duration.class);
        verify(lockSupport).runWithLock(name.capture(), ttl.capture(), any(Runnable.class));
        assertEquals(EXPECTED_LOCK, name.getValue());
        assertNotEquals(OVERDUE_SWEEP_LOCK, name.getValue(),
                "与超期扫描共用锁名会让其中一条链路在每个节点上都判定为「别人在跑」而静默空转");
        assertTrue(ttl.getValue().toMinutes() >= 15,
                "单轮最多 50 个角色，每个都要拍快照并同步发通知，TTL 太短会在建活动途中过期：" + ttl.getValue());
    }

    @Test
    @DisplayName("扫描间隔与首轮延迟都走 ${属性:默认值} 占位，运维改配置即可调频")
    void scheduleIsRetunableWithoutRebuild() throws Exception {
        Scheduled scheduled = RoleReviewScheduler.class.getDeclaredMethod("openDueRoleReviews")
                .getAnnotation(Scheduled.class);

        assertNotNull(scheduled);
        assertEquals("${nexusiam.governance.access-review.role-scan-ms:3600000}", scheduled.fixedDelayString());
        assertEquals("${nexusiam.governance.access-review.role-initial-delay-ms:180000}",
                scheduled.initialDelayString());
    }

    @Test
    @DisplayName("单轮扫描有批量上限，积压时不会一次拍下过多快照")
    void scanIsBatched() {
        grantLock();

        scheduler.openDueRoleReviews();

        verify(directoryMapper).selectRolesDueForReview(any(LocalDateTime.class), eq(DUE_ROLE_BATCH));
    }

    // ============================== 夹具 ==============================

    /** 让锁"抢到"：真的把 Runnable 跑掉，否则用例绿了也没证明这一轮扫描会执行。 */
    private void grantLock() {
        when(lockSupport.runWithLock(anyString(), any(Duration.class), any(Runnable.class)))
                .thenAnswer(invocation -> {
                    ((Runnable) invocation.getArgument(2)).run();
                    return true;
                });
    }

    private void stubDueRoles(GovRoleReviewCandidate... roles) {
        when(directoryMapper.selectRolesDueForReview(any(LocalDateTime.class), eq(DUE_ROLE_BATCH)))
                .thenReturn(List.of(roles));
    }

    private static GovRoleReviewCandidate candidate(Long tenantId, Long roleId) {
        GovRoleReviewCandidate role = new GovRoleReviewCandidate();
        role.setId(roleId);
        role.setTenantId(tenantId);
        role.setCode("ROLE_" + roleId);
        role.setName(ROLE_NAME);
        role.setRiskLevel(GovConstants.RISK_HIGH);
        role.setReviewIntervalDays(90);
        return role;
    }

    private static GovGrantSnapshot binding() {
        GovGrantSnapshot row = new GovGrantSnapshot();
        row.setId(BINDING_ID);
        row.setTenantId(TENANT);
        row.setSubjectType("USER");
        row.setSubjectId(SUBJECT_ID);
        row.setRoleId(ROLE_ID);
        row.setStatus(SubjectRoleService.STATUS_ACTIVE);
        return row;
    }

    private static String dueForReviewSql() throws NoSuchMethodException {
        Method method = GovDirectoryMapper.class.getMethod("selectRolesDueForReview", LocalDateTime.class, int.class);
        Select select = method.getAnnotation(Select.class);
        assertNotNull(select, "selectRolesDueForReview 不再是注解式 SQL 了，本用例要换成能读到 SQL 文本的方式");
        return String.join(" ", select.value());
    }
}