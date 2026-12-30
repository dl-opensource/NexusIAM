package com.nexusiam.sync.engine;

import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.spi.AuthorizationWritePort;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.identity.spi.UserWritePort;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.PullResult;
import com.nexusiam.sync.connector.SourceUser;
import com.nexusiam.sync.connector.SourceUserOrg;
import com.nexusiam.sync.entity.SyncLogEntity;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.SyncJobMapper;
import com.nexusiam.sync.mapper.SyncLogMapper;
import com.nexusiam.sync.mapper.UserLinkMapper;
import com.nexusiam.sync.mapping.FieldMapper;
import com.nexusiam.sync.mapping.MatchKeyResolver;
import com.nexusiam.sync.outbound.OutboundObjectAssembler;
import com.nexusiam.sync.outbound.OutboundUserAssembler;
import com.nexusiam.sync.outbound.OutboundUserSelector;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * {@code SyncEngine.mergeUserOrgRelations}：独立关系表读到的用户-组织关系如何并入本轮用户。
 *
 * <p>覆盖四个<b>静默改数据</b>的方向，都不抛异常，只改变组织归属：</p>
 * <ul>
 *   <li>一个组织都解析不出时用空列表覆盖过去，SOURCE_WINS 下等于把用户从所有部门里移除
 *       （{@link #userIsLeftAloneWhenNoneOfItsOrgsResolve}）；</li>
 *   <li>关系表按组织<b>编码</b>关联时翻译不出外部标识，整棵归属静默丢失
 *       （{@link #orgReferencedByCodeIsTranslated}）；</li>
 *   <li>{@code primaryFlag} 没有把主组织排到列表最前，于是 {@code applyUser} 拿 {@code get(0)}
 *       当主部门时会选错（{@link #primaryOrgMovesToFront}）；</li>
 *   <li>两个源用户命中同一个键时同一批关系行被并入两遍
 *       （{@link #collidingUsersMergeTheSameRowsOnlyOnce}）。</li>
 * </ul>
 *
 * <p>{@code SyncEngine} 的其余协作者在这里一律是未桩定的 mock：本测试只驱动归并这一条支路，
 * 唯一会被真调用到的是 {@code syncLogMapper}（汇总明细）。</p>
 */
class SyncEngineUserOrgMergeTest {

    private static final Long TENANT = 7L;
    private static final Long SOURCE_ID = 42L;
    private static final Long JOB_ID = 99L;

    private SyncLogMapper syncLogMapper;
    private SyncEngine engine;

    @BeforeEach
    void setUp() {
        syncLogMapper = mock(SyncLogMapper.class);
        engine = new SyncEngine(mock(IdSourceMapper.class), mock(SyncJobMapper.class), syncLogMapper,
                mock(UserLinkMapper.class), mock(com.nexusiam.sync.connector.ConnectorRegistry.class),
                mock(FieldMapper.class), mock(MatchKeyResolver.class), mock(UserWritePort.class),
                mock(AuthorizationWritePort.class), mock(UserDirectoryPort.class),
                mock(DataCryptoService.class), mock(SyncLock.class), mock(IdentityEventPublisher.class),
                mock(AuditService.class), mock(SyncJobRunner.class), mock(OutboundUserSelector.class),
                mock(OutboundUserAssembler.class), mock(OutboundObjectAssembler.class),
                mock(SyncPushRetryService.class));
    }

    // ============================== 归并粒度 ==============================

    @Test
    @DisplayName("没有关系行：一个用户都不许动，也不产生告警")
    void noRelationsLeavesEveryUserAlone() {
        SyncRunContext ctx = context(false, false, Map.of(), Map.of());
        SourceUser user = user("u1", "alice", "dept_on_user_row");

        List<String> warnings = engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user))
                .build());

        assertTrue(warnings.isEmpty());
        assertEquals(List.of("dept_on_user_row"), user.getOrgExternalIds());
        verify(syncLogMapper, never()).insert(any(SyncLogEntity.class));
    }

    @Test
    @DisplayName("关系表有这个用户的行：整体替换他行上的部门列，关系表是更细粒度的那一份")
    void relationRowsReplaceTheUsersOwnDepartmentColumn() {
        SyncRunContext ctx = context(false, false, Map.of("o1", 1L, "o2", 2L), Map.of());
        SourceUser user = user("u1", "alice", "dept_on_user_row");

        engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user))
                .userOrgs(List.of(relation("u1", null, "o1", null, false),
                        relation("u1", null, "o2", null, false)))
                .build());

        assertEquals(List.of("o1", "o2"), user.getOrgExternalIds(),
                "用户行上那个粗粒度的部门列不许留在结果里：三张表的库里它通常是空的，"
                        + "单表库里又没有关系表，真并存时拿粗的覆盖细的是反的");
    }

    @Test
    @DisplayName("关系表没有这个用户的行：保留他行上的部门，不能一律清空")
    void usersWithoutRelationRowsKeepTheirOwnDepartments() {
        SyncRunContext ctx = context(false, false, Map.of("o1", 1L), Map.of());
        SourceUser with = user("u1", "alice", "dept_a");
        SourceUser without = user("u2", "bob", "dept_b");

        List<String> warnings = engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(with, without))
                .userOrgs(List.of(relation("u1", null, "o1", null, false)))
                .build());

        assertEquals(List.of("o1"), with.getOrgExternalIds());
        assertEquals(List.of("dept_b"), without.getOrgExternalIds(),
                "增量轮次里关系表可能完全没读到该用户，清空等于使其失去全部部门");
        assertTrue(warnings.isEmpty(), "关系行数与并进去的行数相等，不该报「找不到用户」");
    }

    // ============================== 主组织 ==============================

    @Test
    @DisplayName("标了 primaryFlag 的组织排到列表最前：applyUser 拿 get(0) 当主部门")
    void primaryOrgMovesToFront() {
        SyncRunContext ctx = context(false, false, Map.of("o1", 1L, "o2", 2L, "o3", 3L), Map.of());
        SourceUser user = user("u1", "alice");

        engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user))
                .userOrgs(List.of(relation("u1", null, "o1", null, false),
                        relation("u1", null, "o2", null, true),
                        relation("u1", null, "o3", null, false)))
                .build());

        assertEquals(List.of("o2", "o1", "o3"), user.getOrgExternalIds());
    }

    @Test
    @DisplayName("一行都没标主组织：保持关系行的原始顺序，第一条即主组织")
    void withoutAnyPrimaryFlagTheOriginalOrderIsKept() {
        SyncRunContext ctx = context(false, false, Map.of("o1", 1L, "o2", 2L), Map.of());
        SourceUser user = user("u1", "alice");

        engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user))
                .userOrgs(List.of(relation("u1", null, "o2", null, false),
                        relation("u1", null, "o1", null, false)))
                .build());

        assertEquals(List.of("o2", "o1"), user.getOrgExternalIds(),
                "排序号在这里不参与：关系表的行序就是管理员在源库里看到的顺序");
    }

    @Test
    @DisplayName("同一个组织被关系表写了两行：只落一次，否则违反外部库的唯一约束")
    void duplicateOrgRowsCollapseIntoOne() {
        SyncRunContext ctx = context(false, false, Map.of("o1", 1L), Map.of());
        SourceUser user = user("u1", "alice");

        engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user))
                .userOrgs(List.of(relation("u1", null, "o1", null, false),
                        relation("u1", null, "o1", null, true)))
                .build());

        assertEquals(List.of("o1"), user.getOrgExternalIds());
    }

    // ============================== 组织侧解析 ==============================

    @Test
    @DisplayName("一个组织都解析不出：绝不用空列表覆盖，那是拿配置问题去改数据")
    void userIsLeftAloneWhenNoneOfItsOrgsResolve() {
        SyncRunContext ctx = context(false, false, Map.of(), Map.of());
        SourceUser user = user("u1", "alice", "dept_on_user_row");

        List<String> warnings = engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user))
                .userOrgs(List.of(relation("u1", null, "o404", null, true)))
                .build());

        assertEquals(List.of("dept_on_user_row"), user.getOrgExternalIds(),
                "SOURCE_WINS 下用空列表覆盖会把人从所有部门里摘出来");
        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains("1 行"), warnings.get(0));
        assertTrue(warnings.get(0).contains("组织侧对不上"), warnings.get(0));
    }

    @Test
    @DisplayName("关系表按组织编码关联：靠本轮落地的 code→externalId 翻译一次")
    void orgReferencedByCodeIsTranslated() {
        SyncRunContext ctx = context(false, false, Map.of("o1", 1L), Map.of("SALES", "o1"));
        SourceUser user = user("u1", "alice");

        List<String> warnings = engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user))
                .userOrgs(List.of(relation("u1", null, null, "SALES", false)))
                .build());

        assertEquals(List.of("o1"), user.getOrgExternalIds(),
                "SourceUser.orgExternalIds 与 orgIdOf 认的都是 externalId，关系行给编码时必须翻译");
        assertTrue(warnings.isEmpty(), warnings.toString());
    }

    @Test
    @DisplayName("编码翻译得出但那个组织本轮没落地：仍然算解析不出")
    void aTranslatedCodeStillHasToHaveLandedThisRound() {
        SyncRunContext ctx = context(false, false, Map.of(), Map.of("SALES", "o1"));
        SourceUser user = user("u1", "alice", "dept_on_user_row");

        List<String> warnings = engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user))
                .userOrgs(List.of(relation("u1", null, null, "SALES", false)))
                .build());

        assertEquals(List.of("dept_on_user_row"), user.getOrgExternalIds());
        assertEquals(1, warnings.size(),
                "返回一个 resolveOrgIds 解析不出的标识，等于把配置错误推迟到写入前才暴露");
    }

    @Test
    @DisplayName("一部分组织解析得出：只落解析得出的那些，解析不出的进汇总告警")
    void partiallyResolvedOrgsLandAndTheRestAreReported() {
        SyncRunContext ctx = context(false, false, Map.of("o1", 1L), Map.of());
        SourceUser user = user("u1", "alice");

        List<String> warnings = engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user))
                .userOrgs(List.of(relation("u1", null, "o1", null, false),
                        relation("u1", null, "o404", null, false)))
                .build());

        assertEquals(List.of("o1"), user.getOrgExternalIds());
        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains("1 行"), warnings.get(0));
    }

    // ============================== 用户侧解析 ==============================

    @Test
    @DisplayName("关系行按用户名关联、用户没有外部标识：仍认得出")
    void relationsCanBeKeyedByUsername() {
        SyncRunContext ctx = context(false, false, Map.of("o1", 1L), Map.of());
        SourceUser user = user(null, "alice");

        List<String> warnings = engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user))
                .userOrgs(List.of(relation(null, "alice", "o1", null, false)))
                .build());

        assertEquals(List.of("o1"), user.getOrgExternalIds());
        assertTrue(warnings.isEmpty(), warnings.toString());
    }

    @Test
    @DisplayName("外部标识与用户名都认得出时优先外部标识：两处候选必须与 SourceUserOrg.userKey 同一套")
    void externalIdWinsOverUsername() {
        SyncRunContext ctx = context(false, false, Map.of("o1", 1L, "o2", 2L), Map.of());
        SourceUser user = user("u1", "alice");

        engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user))
                .userOrgs(List.of(relation("u1", null, "o1", null, false),
                        relation(null, "alice", "o2", null, false)))
                .build());

        assertEquals(List.of("o1"), user.getOrgExternalIds(),
                "关系行按用户名存、用户按外部标识查的话两边都对不上，日志只会说「找不到用户」");
    }

    @Test
    @DisplayName("找不到本轮用户的关系行汇总成一条带计数的告警，不逐行记 FAIL")
    void unmatchedRowsAreSummarizedNotFailedRowByRow() {
        SyncRunContext ctx = context(false, false, Map.of("o1", 1L), Map.of());

        List<String> warnings = engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user("u1", "alice")))
                .userOrgs(List.of(relation("u1", null, "o1", null, false),
                        relation("u9", null, "o1", null, false),
                        relation("u8", null, "o1", null, false)))
                .build());

        assertEquals(1, warnings.size(), "两行对不上要汇总成一条，逐行记 FAIL 会把计数器刷成一片红");
        assertTrue(warnings.get(0).contains("2 行"), warnings.get(0));
        assertEquals(0, ctx.getCounters().getFailed());
    }

    @Test
    @DisplayName("增量轮次的「找不到用户」是常态：告警要点名「跑一次全量即可覆盖」")
    void incrementalRunsExplainWhyUnmatchedRowsAreNormal() {
        SyncRunContext ctx = context(false, true, Map.of("o1", 1L), Map.of());

        List<String> warnings = engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user("u1", "alice")))
                .userOrgs(List.of(relation("u9", null, "o1", null, false)))
                .build());

        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains("增量"), warnings.get(0));
        assertTrue(warnings.get(0).contains("全量"), warnings.get(0));

        SyncRunContext full = context(false, false, Map.of("o1", 1L), Map.of());
        List<String> fullWarnings = engine.mergeUserOrgRelations(full, PullResult.builder()
                .users(List.of(user("u1", "alice")))
                .userOrgs(List.of(relation("u9", null, "o1", null, false)))
                .build());
        assertTrue(fullWarnings.get(0).indexOf("增量") < 0,
                "全量轮次里对不上就是真对不上，不能拿增量的解释把配置问题盖过去: " + fullWarnings.get(0));
    }

    @Test
    @DisplayName("两个源用户撞同一个键：关系行只并一次，第二个用户保留自己的部门")
    void collidingUsersMergeTheSameRowsOnlyOnce() {
        SyncRunContext ctx = context(false, false, Map.of("o1", 1L), Map.of());
        SourceUser first = user("u1", "bob", "dept_first");
        SourceUser second = user("u2", "bob", "dept_second");

        List<String> warnings = engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(first, second))
                .userOrgs(List.of(relation(null, "bob", "o1", null, false)))
                .build());

        assertEquals(List.of("o1"), first.getOrgExternalIds());
        assertEquals(List.of("dept_second"), second.getOrgExternalIds(),
                "同一批关系行被并入两遍时，源里那条重复数据会为第二个用户额外生成部门归属");
        assertTrue(warnings.isEmpty(), warnings.toString());
    }

    // ============================== 明细 ==============================

    @Test
    @DisplayName("实跑且有告警：落一条汇总 SKIP 明细，否则运维在控制台上看不见")
    void realRunsWithWarningsWriteOneSummaryLogRow() {
        SyncRunContext ctx = context(false, false, Map.of("o1", 1L), Map.of());

        engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user("u1", "alice")))
                .userOrgs(List.of(relation("u9", null, "o1", null, false)))
                .build());

        ArgumentCaptor<SyncLogEntity> captor = ArgumentCaptor.forClass(SyncLogEntity.class);
        verify(syncLogMapper).insert(captor.capture());
        assertEquals(SyncConstants.OBJECT_USER_ORG, captor.getValue().getObjectType());
        assertEquals(SyncConstants.ACTION_SKIP, captor.getValue().getAction());
    }

    @Test
    @DisplayName("试跑不写明细：告警由 dryRun 收进报告")
    void dryRunsNeverWriteLogRows() {
        SyncRunContext ctx = context(true, false, Map.of("o1", 1L), Map.of());

        List<String> warnings = engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user("u1", "alice")))
                .userOrgs(List.of(relation("u9", null, "o1", null, false)))
                .build());

        assertEquals(1, warnings.size());
        verify(syncLogMapper, never()).insert(any(SyncLogEntity.class));
    }

    @Test
    @DisplayName("实跑但一条告警都没有：不写明细，明细表只留需要人工介入的记录")
    void realRunsWithoutWarningsWriteNothing() {
        SyncRunContext ctx = context(false, false, Map.of("o1", 1L), Map.of());

        List<String> warnings = engine.mergeUserOrgRelations(ctx, PullResult.builder()
                .users(List.of(user("u1", "alice")))
                .userOrgs(List.of(relation("u1", null, "o1", null, false)))
                .build());

        assertTrue(warnings.isEmpty());
        verify(syncLogMapper, never()).insert(any(SyncLogEntity.class));
    }

    // ============================== 夹具 ==============================

    private SyncRunContext context(boolean dryRun, boolean incremental,
                                   Map<String, Long> orgIds, Map<String, String> orgCodes) {
        return SyncRunContext.builder()
                .tenantId(TENANT)
                .sourceId(SOURCE_ID)
                .jobId(dryRun ? null : JOB_ID)
                .dryRun(dryRun)
                .incremental(incremental)
                .orgIdByExternalId(new ConcurrentHashMap<>(orgIds))
                .orgExternalIdByCode(new ConcurrentHashMap<>(orgCodes))
                .build();
    }

    private static SourceUser user(String externalId, String username, String... ownOrgExternalIds) {
        return SourceUser.builder()
                .externalId(externalId)
                .username(username)
                .orgExternalIds(new ArrayList<>(List.of(ownOrgExternalIds)))
                .build();
    }

    private static SourceUserOrg relation(String userExternalId, String username,
                                          String orgExternalId, String orgCode, boolean primary) {
        return SourceUserOrg.builder()
                .userExternalId(userExternalId)
                .username(username)
                .orgExternalId(orgExternalId)
                .orgCode(orgCode)
                .primary(primary)
                .build();
    }
}
