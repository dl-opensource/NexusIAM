package com.nexusiam.sync.engine;

import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.spi.AuthorizationWritePort;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.identity.spi.UserWritePort;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.ConnectorRegistry;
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

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 全量同步收尾的组织删除检测在引擎这一侧的三件事（纯 Mockito，无 Spring/DB）：
 * <b>读空不动</b>、<b>每条处置都要在 {@code nxi_sync_log} 里查得到</b>、
 * <b>这一步失败不能把一轮已经拉完的同步判成失败</b>。
 *
 * <p>组织侧此前完全没有删除检测：上游把部门删了，本地记录仍为 ACTIVE，仍出现在组织树与
 * 部门下拉里，人也会继续被挂进去（{@code OrgService.findIdByExternal} 只认 ACTIVE，
 * 而它一直就是 ACTIVE）。</p>
 */
class SyncEngineOrgDeletionTest {

    private static final Long TENANT = 7L;
    private static final Long SOURCE = 5L;
    private static final Long JOB = 9L;
    private static final Long LANDING_ORG = 30L;

    private UserWritePort userWritePort;
    private SyncLogMapper syncLogMapper;
    private SyncEngine engine;

    @BeforeEach
    void setUp() {
        userWritePort = mock(UserWritePort.class);
        syncLogMapper = mock(SyncLogMapper.class);
        engine = new SyncEngine(
                mock(IdSourceMapper.class), mock(SyncJobMapper.class), syncLogMapper,
                mock(UserLinkMapper.class), mock(ConnectorRegistry.class), mock(FieldMapper.class),
                mock(MatchKeyResolver.class), userWritePort, mock(AuthorizationWritePort.class),
                mock(UserDirectoryPort.class), mock(DataCryptoService.class), mock(SyncLock.class),
                mock(IdentityEventPublisher.class), mock(AuditService.class), mock(SyncJobRunner.class),
                mock(OutboundUserSelector.class), mock(OutboundUserAssembler.class),
                mock(OutboundObjectAssembler.class), mock(SyncPushRetryService.class));
    }

    @Test
    @DisplayName("本轮一条组织都没读到：跳过检测，只留一条 SKIP 明细，绝不当作「全部消失」")
    void anEmptyOrgPullIsNeverTreatedAsEverythingVanished() {
        SyncRunContext ctx = context();

        engine.handleOrgDeletions(ctx);

        verify(userWritePort, never()).sweepMissingOrgs(any(), any(), any(), any(), any());
        List<SyncLogEntity> logs = capturedLogs();
        assertEquals(1, logs.size(), "跳过这件事本身要留下痕迹，否则运维只会看到「这一轮什么都没停用」");
        assertEquals(SyncConstants.ACTION_SKIP, logs.get(0).getAction());
        assertEquals(SyncConstants.OBJECT_ORG, logs.get(0).getObjectType());
        assertTrue(logs.get(0).getReason().contains("未读到任何组织"), logs.get(0).getReason());
        assertEquals(0, ctx.getCounters().getSkipped(),
                "读空是配置异常，不是「跳过了 N 个组织」，计数列不该被它污染");
    }

    @Test
    @DisplayName("每条处置各落一条明细：停用的落 DISABLE，被挡住的落 SKIP，计数分开记")
    void eachOutcomeBecomesAVisibleSyncLogRow() {
        SyncRunContext ctx = context();
        ctx.setTargetOrgId(LANDING_ORG);
        ctx.markOrgSeen("D-1");
        when(userWritePort.sweepMissingOrgs(eq(TENANT), eq(SOURCE), eq(Set.of("D-1")), eq(LANDING_ORG), eq("tester")))
                .thenReturn(List.of(
                        new UserWritePort.OrgMissingOutcome(20L, "D-20", "研发二组", true, 0, 0,
                                "源侧已不存在，已标记并停用"),
                        new UserWritePort.OrgMissingOutcome(21L, "D-21", "研发一组", false, 2, 5,
                                "源侧已不存在，但仍有 2 个在用下级组织、5 个在职成员，保留启用；请先调整人或子组织")));

        engine.handleOrgDeletions(ctx);

        List<SyncLogEntity> logs = capturedLogs();
        assertEquals(2, logs.size(), "同步结果页的「明细」就是这张表；一条不落就等于这些组织停得无声无息");
        SyncLogEntity disabled = logs.get(0);
        assertEquals(SyncConstants.ACTION_DISABLE, disabled.getAction());
        assertEquals(SyncConstants.OBJECT_ORG, disabled.getObjectType());
        assertEquals(20L, disabled.getObjectId());
        assertEquals("D-20", disabled.getExternalId());
        assertEquals("研发二组", disabled.getObjectName());
        SyncLogEntity skipped = logs.get(1);
        assertEquals(SyncConstants.ACTION_SKIP, skipped.getAction(),
                "被在职成员/子组织挡住的必须出现在明细里：它是「等人收尾」的那一栏，藏起来就没人收尾");
        assertTrue(skipped.getReason().contains("在职成员"), skipped.getReason());
        assertEquals(1, ctx.getCounters().getDisabled());
        assertEquals(1, ctx.getCounters().getSkipped());
    }

    @Test
    @DisplayName("检测本身抛异常：不让整轮同步失败，但必须留一条 FAIL 明细")
    void aSweepFailureDoesNotFailTheSync() {
        SyncRunContext ctx = context();
        ctx.markOrgSeen("D-1");
        when(userWritePort.sweepMissingOrgs(any(), any(), any(), isNull(), any()))
                .thenThrow(new IllegalStateException("Unknown column 'path' in 'field list'"));

        assertDoesNotThrow(() -> engine.handleOrgDeletions(ctx),
                "数据都已经拉完写完了，收尾清理失败只该重跑这一步，不该把一整轮同步判成 FAILED");

        assertEquals(1, ctx.getCounters().getFailed());
        List<SyncLogEntity> logs = capturedLogs();
        assertEquals(1, logs.size());
        assertEquals(SyncConstants.ACTION_FAIL, logs.get(0).getAction());
        assertEquals(SyncConstants.OBJECT_ORG, logs.get(0).getObjectType());
        assertTrue(logs.get(0).getReason().contains("Unknown column"), logs.get(0).getReason());
    }

    // ============================== 桩与断言辅助 ==============================

    private static SyncRunContext context() {
        return SyncRunContext.builder()
                .tenantId(TENANT)
                .sourceId(SOURCE)
                .jobId(JOB)
                .operator("tester")
                .build();
    }

    private List<SyncLogEntity> capturedLogs() {
        ArgumentCaptor<SyncLogEntity> captor = ArgumentCaptor.forClass(SyncLogEntity.class);
        verify(syncLogMapper, atLeast(0)).insert(captor.capture());
        return captor.getAllValues();
    }
}
