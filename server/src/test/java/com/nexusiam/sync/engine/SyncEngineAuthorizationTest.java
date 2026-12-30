package com.nexusiam.sync.engine;

import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.spi.AuthorizationWritePort;
import com.nexusiam.authz.spi.AuthorizationWritePort.PermissionUpsertRequest;
import com.nexusiam.authz.spi.AuthorizationWritePort.RoleUpsertRequest;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.identity.spi.UserWritePort;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.ConnectorRegistry;
import com.nexusiam.sync.connector.PullResult;
import com.nexusiam.sync.connector.SourcePermission;
import com.nexusiam.sync.connector.SourceRole;
import com.nexusiam.sync.connector.SourceRolePermission;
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

import java.util.Collection;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * {@code SyncEngine.applyAuthorizations}：角色、权限点与角色权限关系的落地规则。
 *
 * <p>这一组测试覆盖的都是<b>静默失败</b>方向的行为——授权数据同步错误不会被当场发现，
 * 只会在数月后以「某人仍持有早该被收回的权限」的形式出现：</p>
 * <ul>
 *   <li>没配关系查询时把全部已同步角色清空成零权限（{@link #unconfiguredRelationQueryNeverTouchesBindings}）；</li>
 *   <li>配了关系查询、上游把某角色的权限全收回时，旧绑定留在 IAM 侧
 *       （{@link #relationQueryWithNoRowsStillClearsEveryLandedRole}）；</li>
 *   <li>DENY 关系被落成一条可见却永不生效的绑定（{@link #denyRelationsAreNotLanded}）。</li>
 * </ul>
 *
 * <p>{@code SyncEngine} 的其余 16 个协作者在这里一律是未桩定的 mock：本测试只驱动授权这一条支路，
 * 任何走到别的协作者上的调用都会返回 Mockito 的默认值而不是抛错，因此不需要为它们编排桩。</p>
 */
class SyncEngineAuthorizationTest {

    private static final Long TENANT = 7L;
    private static final Long SOURCE_ID = 42L;
    private static final Long JOB_ID = 99L;
    private static final Long APP_ID = 300L;
    private static final Long ROLE_ID = 5001L;
    private static final Long PERMISSION_ID = 6001L;

    /** {@code nxi_role.name} / {@code nxi_permission.name} 的列宽。 */
    private static final int NAME_MAX = 128;

    private AuthorizationWritePort port;
    private SyncLogMapper syncLogMapper;
    private SyncEngine engine;

    @BeforeEach
    void setUp() {
        port = mock(AuthorizationWritePort.class);
        syncLogMapper = mock(SyncLogMapper.class);
        engine = new SyncEngine(mock(IdSourceMapper.class), mock(SyncJobMapper.class), syncLogMapper,
                mock(UserLinkMapper.class), mock(ConnectorRegistry.class), mock(FieldMapper.class),
                mock(MatchKeyResolver.class), mock(UserWritePort.class), port,
                mock(UserDirectoryPort.class), mock(DataCryptoService.class), mock(SyncLock.class),
                mock(IdentityEventPublisher.class), mock(AuditService.class), mock(SyncJobRunner.class),
                mock(OutboundUserSelector.class), mock(OutboundUserAssembler.class),
                mock(OutboundObjectAssembler.class), mock(SyncPushRetryService.class));
        when(port.upsertRole(any())).thenReturn(ROLE_ID);
        when(port.upsertPermission(any())).thenReturn(PERMISSION_ID);
    }

    // ============================== 关系查询没配 vs 配了但一行都没有 ==============================

    @Test
    @DisplayName("没配关系查询：一个绑定都不许动，否则全部已同步角色会被清空成零权限")
    void unconfiguredRelationQueryNeverTouchesBindings() {
        SyncRunContext ctx = context(false, null);

        engine.applyAuthorizations(ctx, PullResult.builder()
                .roles(List.of(role("r1", "AUDITOR")))
                .rolePermissionsRead(false)
                .build());

        verify(port).upsertRole(any());
        verify(port, never()).replaceRolePermissions(anyLong(), anyLong(), any());
    }

    @Test
    @DisplayName("配了关系查询、上游一行关系都没有：本轮落地的每个角色都要被替换成空集")
    void relationQueryWithNoRowsStillClearsEveryLandedRole() {
        SyncRunContext ctx = context(false, null);

        engine.applyAuthorizations(ctx, PullResult.builder()
                .roles(List.of(role("r1", "AUDITOR"), role("r2", "OPERATOR")))
                .rolePermissionsRead(true)
                .build());

        // 两个角色都被 upsert 成同一个 ROLE_ID（桩返回值），所以只有一组绑定要替换
        ArgumentCaptor<Collection<Long>> captor = bindingsCaptor();
        verify(port).replaceRolePermissions(eq(TENANT), eq(ROLE_ID), captor.capture());
        assertTrue(captor.getValue().isEmpty(),
                "上游收回了全部权限，IAM 侧必须跟着清空，留住已收回的权限比漏发权限更糟");
    }

    @Test
    @DisplayName("三类数据都为空且没配关系查询：整段直接返回，一次都不落库")
    void nothingToApplyShortCircuits() {
        SyncRunContext ctx = context(false, null);

        List<String> warnings = engine.applyAuthorizations(ctx, PullResult.builder()
                .rolePermissionsRead(false)
                .build());

        assertTrue(warnings.isEmpty());
        verifyNoInteractions(port);
    }

    // ============================== 关系的取值规则 ==============================

    @Test
    @DisplayName("两端都解析得出的 ALLOW 关系：按角色整组替换")
    void allowRelationsAreGroupedPerRole() {
        SyncRunContext ctx = context(false, null);

        engine.applyAuthorizations(ctx, PullResult.builder()
                .permissions(List.of(permission("p1", "user:read")))
                .roles(List.of(role("r1", "AUDITOR")))
                .rolePermissions(List.of(relation("r1", "p1", SyncConstants.EFFECT_ALLOW)))
                .rolePermissionsRead(true)
                .build());

        ArgumentCaptor<Collection<Long>> captor = bindingsCaptor();
        verify(port).replaceRolePermissions(eq(TENANT), eq(ROLE_ID), captor.capture());
        assertEquals(List.of(PERMISSION_ID), List.copyOf(captor.getValue()));
    }

    @Test
    @DisplayName("DENY 关系不许落库：IAM 的权限码展开只取 ALLOW，落下去就是一条永不生效的假绑定")
    void denyRelationsAreNotLanded() {
        SyncRunContext ctx = context(false, null);

        List<String> warnings = engine.applyAuthorizations(ctx, PullResult.builder()
                .permissions(List.of(permission("p1", "user:read")))
                .roles(List.of(role("r1", "AUDITOR")))
                .rolePermissions(List.of(relation("r1", "p1", SyncConstants.EFFECT_DENY)))
                .rolePermissionsRead(true)
                .build());

        ArgumentCaptor<Collection<Long>> captor = bindingsCaptor();
        verify(port).replaceRolePermissions(eq(TENANT), eq(ROLE_ID), captor.capture());
        assertTrue(captor.getValue().isEmpty(), "DENY 关系被跳过之后这个角色就没有任何权限了");
        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains("DENY"), "告警必须点名 DENY，否则运维看不出为什么少了绑定");
        assertEquals(0, ctx.getCounters().getFailed(), "跳过 DENY 是规则，不是失败");
    }

    @Test
    @DisplayName("关系的一端解析不出主键：计入告警并跳过，不算失败也不中断本轮")
    void unresolvedRelationEndsAreReportedNotFailed() {
        SyncRunContext ctx = context(false, JOB_ID);

        List<String> warnings = engine.applyAuthorizations(ctx, PullResult.builder()
                .roles(List.of(role("r1", "AUDITOR")))
                // 权限点 p404 本轮没有被任何 permissionQuery 读出来
                .rolePermissions(List.of(relation("r1", "p404", SyncConstants.EFFECT_ALLOW)))
                .rolePermissionsRead(true)
                .build());

        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains("1 条"), "告警要带上条数: " + warnings.get(0));
        assertEquals(0, ctx.getCounters().getFailed());
        assertEquals(0, ctx.getCounters().getSkipped(), "解析不出的关系不进 skipped，它不是源数据缺字段");
        // 汇总明细必须落库，否则「读得出来但落不下去」只留在应用日志里，控制台上看不见
        ArgumentCaptor<SyncLogEntity> logCaptor = ArgumentCaptor.forClass(SyncLogEntity.class);
        verify(syncLogMapper).insert(logCaptor.capture());
        assertEquals(SyncConstants.OBJECT_ROLE_PERMISSION, logCaptor.getValue().getObjectType());
        assertEquals(SyncConstants.ACTION_SKIP, logCaptor.getValue().getAction());
    }

    // ============================== 落地请求的取值 ==============================

    @Test
    @DisplayName("身份源没配落地应用：appId 必须原样是 null，不能被提前折成 0")
    void upsertCarriesNullAppIdWhenSourceHasNoLandingApp() {
        SyncRunContext ctx = context(false, null);

        engine.applyAuthorizations(ctx, PullResult.builder()
                .permissions(List.of(permission("p1", "user:read")))
                .roles(List.of(role("r1", "AUDITOR")))
                .rolePermissionsRead(false)
                .build());

        // 断言原始值而不是 AppScopes.namespaceOf(...) 之后的值：那个归一化正是本测试要覆盖的行为
        assertNull(capturedRole().getAppId(), "null 与 0 的区分权在落库侧，同步引擎不该替它做决定");
        assertNull(capturedPermission().getAppId());
    }

    @Test
    @DisplayName("身份源配了落地应用：角色与权限点都带着那个应用 ID 落库")
    void upsertCarriesTheConfiguredLandingApp() {
        SyncRunContext ctx = context(false, APP_ID);

        engine.applyAuthorizations(ctx, PullResult.builder()
                .permissions(List.of(permission("p1", "user:read")))
                .roles(List.of(role("r1", "AUDITOR")))
                .rolePermissionsRead(false)
                .build());

        assertEquals(APP_ID, capturedRole().getAppId());
        assertEquals(APP_ID, capturedPermission().getAppId());
    }

    @Test
    @DisplayName("编码超长绝不截断，名字超长必须截断到列宽")
    void codeIsNeverTruncatedButNameIs() {
        SyncRunContext ctx = context(false, null);
        String overLong = "x".repeat(300);

        // 不走 role() 夹具：它的 code 是从 externalId 派生出来的，永远短，
        // 用夹具就等于拿一个 7 字符的编码去断言「300 字符没被截断」
        engine.applyAuthorizations(ctx, PullResult.builder()
                .roles(List.of(SourceRole.builder()
                        .externalId("r1")
                        .code(overLong)
                        .name(overLong)
                        .build()))
                .rolePermissionsRead(false)
                .build());

        RoleUpsertRequest request = capturedRole();
        assertEquals(300, request.getCode().length(),
                "编码是角色的全部身份，截短等于伪造出另一个角色；超长由落库侧的正则显式拒绝");
        assertEquals(NAME_MAX, request.getName().length(), "名字超过 nxi_role.name 列宽会在写库时炸掉整行");
    }

    @Test
    @DisplayName("缺少外部标识的角色计入 skipped 并落一条明细，不拿去 upsert")
    void roleWithoutExternalIdIsSkipped() {
        SyncRunContext ctx = context(false, JOB_ID);

        engine.applyAuthorizations(ctx, PullResult.builder()
                .roles(List.of(role(null, "AUDITOR")))
                .rolePermissionsRead(false)
                .build());

        assertEquals(1, ctx.getCounters().getSkipped());
        verify(port, never()).upsertRole(any());
    }

    // ============================== 试跑 ==============================

    @Test
    @DisplayName("试跑：用负数占位 ID 走完整条解析链，但一次都不写库")
    void dryRunResolvesWithPlaceholderIdsAndNeverWrites() {
        SyncRunContext ctx = context(true, null);

        List<String> warnings = engine.applyAuthorizations(ctx, PullResult.builder()
                .permissions(List.of(permission("p1", "user:read")))
                .roles(List.of(role("r1", "AUDITOR")))
                .rolePermissions(List.of(relation("r1", "p1", SyncConstants.EFFECT_ALLOW)))
                .rolePermissionsRead(true)
                .build());

        assertTrue(warnings.isEmpty(), "两端都靠占位 ID 解析成功了，试跑不该报「解析不出」");
        assertEquals(Long.valueOf(-1L), ctx.roleIdOf("r1"));
        assertEquals(Long.valueOf(-1L), ctx.permissionIdOf("p1"));
        verifyNoInteractions(port);
    }

    // ============================== 桩与断言辅助 ==============================

    private SyncRunContext context(boolean dryRun, Long targetAppId) {
        return SyncRunContext.builder()
                .tenantId(TENANT)
                .sourceId(SOURCE_ID)
                .jobId(dryRun ? null : JOB_ID)
                .dryRun(dryRun)
                .targetAppId(targetAppId)
                .build();
    }

    private static SourceRole role(String externalId, String name) {
        return SourceRole.builder()
                .externalId(externalId)
                .code(externalId == null ? "NO_ID" : "ROLE_" + externalId.toUpperCase())
                .name(name)
                .build();
    }

    private static SourcePermission permission(String externalId, String code) {
        return SourcePermission.builder()
                .externalId(externalId)
                .code(code)
                .build();
    }

    private static SourceRolePermission relation(String roleExternalId, String permissionExternalId,
                                                String effect) {
        return SourceRolePermission.builder()
                .roleExternalId(roleExternalId)
                .permissionExternalId(permissionExternalId)
                .effect(effect)
                .build();
    }

    @SuppressWarnings("unchecked")
    private ArgumentCaptor<Collection<Long>> bindingsCaptor() {
        return ArgumentCaptor.forClass(Collection.class);
    }

    private RoleUpsertRequest capturedRole() {
        ArgumentCaptor<RoleUpsertRequest> captor = ArgumentCaptor.forClass(RoleUpsertRequest.class);
        verify(port).upsertRole(captor.capture());
        return captor.getValue();
    }

    private PermissionUpsertRequest capturedPermission() {
        ArgumentCaptor<PermissionUpsertRequest> captor = ArgumentCaptor.forClass(PermissionUpsertRequest.class);
        verify(port).upsertPermission(captor.capture());
        return captor.getValue();
    }
}
