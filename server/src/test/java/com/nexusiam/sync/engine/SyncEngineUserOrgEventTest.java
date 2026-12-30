package com.nexusiam.sync.engine;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.spi.AuthorizationWritePort;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.identity.spi.UserWritePort;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.ConnectorCapabilities;
import com.nexusiam.sync.connector.ConnectorRegistry;
import com.nexusiam.sync.connector.IdentitySourceConnector;
import com.nexusiam.sync.connector.PullResult;
import com.nexusiam.sync.connector.SourceOrg;
import com.nexusiam.sync.connector.SourceUser;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.entity.SyncJobEntity;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.SyncJobMapper;
import com.nexusiam.sync.mapper.SyncLogMapper;
import com.nexusiam.sync.mapper.UserLinkMapper;
import com.nexusiam.sync.mapping.FieldMapper;
import com.nexusiam.sync.mapping.MappedUser;
import com.nexusiam.sync.mapping.MatchKeyResolver;
import com.nexusiam.sync.outbound.OutboundObjectAssembler;
import com.nexusiam.sync.outbound.OutboundUserAssembler;
import com.nexusiam.sync.outbound.OutboundUserSelector;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 只勾 USER_ORG 的那一档窄写入是否发变更事件（纯 Mockito，从公开入口 {@code executeJob} 驱动真实入站阶段）。
 *
 * <p>这一档不调 {@code upsertFromSource}，所以身份模块那条 {@code user.updated} 不会发；
 * 而组织也是授权主体，更换部门等于更换一组有效角色，下游（Webhook / SCIM 出站 / 应用开通）必须获知。
 * 事件由引擎自行补发，判据是 {@code bindOrgs} 的返回值。</p>
 *
 * <p>另一件必须固定的事：事件要发在 {@code SyncContext} 窗口<b>之内</b>。
 * {@code OutboundPushService} 靠这个线程内标记做回声抑制，窗口外发布等于把刚从源里拉进来的归属
 * 又推回同一个源系统，形成 A→B→A。</p>
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SyncEngineUserOrgEventTest {

    private static final Long TENANT = 1L;
    private static final Long SOURCE_ID = 100L;
    private static final Long JOB_ID = 7L;
    private static final Long USER_ID = 500L;
    private static final Long ORG_ID = 30L;
    private static final String ORG_EXTERNAL_ID = "D-1";

    @Mock
    private IdSourceMapper idSourceMapper;
    @Mock
    private SyncJobMapper syncJobMapper;
    @Mock
    private SyncLogMapper syncLogMapper;
    @Mock
    private UserLinkMapper userLinkMapper;
    @Mock
    private ConnectorRegistry connectorRegistry;
    @Mock
    private FieldMapper fieldMapper;
    @Mock
    private MatchKeyResolver matchKeyResolver;
    @Mock
    private UserWritePort userWritePort;
    @Mock
    private AuthorizationWritePort authorizationWritePort;
    @Mock
    private UserDirectoryPort userDirectoryPort;
    @Mock
    private DataCryptoService dataCryptoService;
    @Mock
    private SyncLock syncLock;
    @Mock
    private IdentityEventPublisher eventPublisher;
    @Mock
    private AuditService auditService;
    @Mock
    private SyncJobRunner syncJobRunner;
    @Mock
    private OutboundUserSelector outboundUserSelector;
    @Mock
    private OutboundUserAssembler outboundUserAssembler;
    @Mock
    private OutboundObjectAssembler outboundObjectAssembler;
    @Mock
    private SyncPushRetryService syncPushRetryService;
    @Mock
    private IdentitySourceConnector connector;

    private SyncEngine engine;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, SyncJobEntity.class);
        TableInfoHelper.initTableInfo(assistant, IdSourceEntity.class);
    }

    @BeforeEach
    void setUp() {
        engine = new SyncEngine(idSourceMapper, syncJobMapper, syncLogMapper, userLinkMapper,
                connectorRegistry, fieldMapper, matchKeyResolver, userWritePort, authorizationWritePort,
                userDirectoryPort, dataCryptoService, syncLock, eventPublisher, auditService, syncJobRunner,
                outboundUserSelector, outboundUserAssembler, outboundObjectAssembler, syncPushRetryService);
        lenient().when(syncJobMapper.selectById(JOB_ID)).thenReturn(job());
        lenient().when(idSourceMapper.selectOne(any())).thenReturn(source());
        lenient().when(connectorRegistry.require(anyString())).thenReturn(connector);
        lenient().when(connector.capabilities())
                .thenReturn(new ConnectorCapabilities(true, false, true, false, false, false, true));
        lenient().when(connector.pullFull(any(), any())).thenReturn(PullResult.builder()
                .orgs(List.of(SourceOrg.builder()
                        .externalId(ORG_EXTERNAL_ID).code("d1").name("研发中心").build()))
                .users(List.of(SourceUser.builder()
                        .externalId("u-1").username("alice").displayName("爱丽丝")
                        .orgExternalIds(List.of(ORG_EXTERNAL_ID)).build()))
                .readCount(2)
                .hasMore(false)
                .build());
        lenient().when(userWritePort.createOrUpdateOrg(any())).thenReturn(ORG_ID);
        lenient().when(fieldMapper.map(any(), any())).thenReturn(MappedUser.builder()
                .externalId("u-1").username("alice").displayName("爱丽丝")
                .orgExternalIds(List.of(ORG_EXTERNAL_ID)).build());
        lenient().when(matchKeyResolver.resolve(any(), any(), any(), any(), anyList()))
                .thenReturn(MatchKeyResolver.MatchResult.builder().userId(USER_ID).matchedBy("externalId").build());
        lenient().when(syncJobMapper.update(any(), any())).thenReturn(1);
    }

    @Test
    @DisplayName("归属真的变了：补发 user.updated，且发布时仍在 SyncContext 窗口内（回声抑制生效）")
    void aRealMembershipChangePublishesInsideTheEchoSuppressionWindow() {
        when(userWritePort.bindOrgs(eq(TENANT), eq(USER_ID), eq(List.of(ORG_ID)), eq(ORG_ID),
                eq(UserWritePort.originOfSource(SOURCE_ID)))).thenReturn(true);
        AtomicBoolean insideSyncWindow = new AtomicBoolean(false);
        AtomicBoolean sourceMatches = new AtomicBoolean(false);
        doAnswer(invocation -> {
            IdentityEvent event = invocation.getArgument(0);
            if (IdentityEvents.USER_UPDATED.equals(event.getEventType())) {
                insideSyncWindow.set(SyncContext.inSync());
                sourceMatches.set(SOURCE_ID.equals(SyncContext.sourceId()));
            }
            return null;
        }).when(eventPublisher).publish(any(IdentityEvent.class));

        engine.executeJob(JOB_ID, SOURCE_ID, "token", false);

        IdentityEvent event = userUpdatedEvent();
        assertEquals(USER_ID, event.getPayload().get("userId"));
        assertEquals(List.of(ORG_ID), event.getPayload().get("orgIds"));
        assertEquals("sync", event.getPayload().get("source"));
        assertTrue(insideSyncWindow.get(),
                "窗口外发布会绕过 OutboundPushService 的回声抑制，把刚拉进来的归属又推回同一个源");
        assertTrue(sourceMatches.get(), "回声抑制按身份源比对，标记里的 sourceId 必须是本源");
        // 窄写入的边界：只改归属，不建号也不改资料
        verify(userWritePort, never()).createOrUpdateUser(any());
    }

    @Test
    @DisplayName("归属本来就没变：不发事件 —— 这一档每轮遍历全员，无条件发等于每轮给下游推一遍全量")
    void anUnchangedMembershipPublishesNothing() {
        when(userWritePort.bindOrgs(any(), any(), any(), any(), any())).thenReturn(false);

        engine.executeJob(JOB_ID, SOURCE_ID, "token", false);

        assertEquals(0, userUpdatedEvents().size());
        // 归属写入本身仍执行：判据只决定发不发事件，不决定写不写
        verify(userWritePort).bindOrgs(eq(TENANT), eq(USER_ID), eq(List.of(ORG_ID)), eq(ORG_ID),
                eq(UserWritePort.originOfSource(SOURCE_ID)));
    }

    @Test
    @DisplayName("未匹配到已存在用户：记 SKIP，不建号也不发事件")
    void anUnmatchedUserIsSkippedWithoutAnyEvent() {
        when(matchKeyResolver.resolve(any(), any(), any(), any(), anyList()))
                .thenReturn(MatchKeyResolver.MatchResult.builder().build());

        engine.executeJob(JOB_ID, SOURCE_ID, "token", false);

        verify(userWritePort, never()).bindOrgs(any(), any(), any(), any(), any());
        verify(userWritePort, never()).createOrUpdateUser(any());
        assertEquals(0, userUpdatedEvents().size());
    }

    // ============================== 夹具与断言辅助 ==============================

    private IdentityEvent userUpdatedEvent() {
        List<IdentityEvent> events = userUpdatedEvents();
        assertEquals(1, events.size(), "一次归属改动只该给下游推一条");
        return events.get(0);
    }

    /** 收尾还会发一条 sync.* 事件，所以按类型筛而不是直接 verify 一次 publish。 */
    private List<IdentityEvent> userUpdatedEvents() {
        ArgumentCaptor<IdentityEvent> captor = ArgumentCaptor.forClass(IdentityEvent.class);
        verify(eventPublisher, org.mockito.Mockito.atLeast(0)).publish(captor.capture());
        return captor.getAllValues().stream()
                .filter(e -> IdentityEvents.USER_UPDATED.equals(e.getEventType()))
                .toList();
    }

    private static SyncJobEntity job() {
        return SyncJobEntity.builder()
                .id(JOB_ID)
                .tenantId(TENANT)
                .idSourceId(SOURCE_ID)
                .direction(SyncConstants.DIRECTION_INBOUND)
                .mode(SyncConstants.MODE_FULL)
                .triggerType(SyncConstants.TRIGGER_MANUAL)
                .status(SyncConstants.JOB_RUNNING)
                .build();
    }

    private static IdSourceEntity source() {
        return IdSourceEntity.builder()
                .id(SOURCE_ID)
                .tenantId(TENANT)
                .code("hr")
                .name("HR 库")
                .type("DATABASE")
                .direction(SyncConstants.DIRECTION_INBOUND)
                .status(SyncConstants.SOURCE_ACTIVE)
                // 只勾 ORG + USER_ORG：不勾 USER 才会走到窄写入这一档；
                // 不勾 ORG 则本轮不落地组织，归属解析不出来直接 SKIP
                .dataTypes(SyncConstants.OBJECT_ORG + "," + SyncConstants.OBJECT_USER_ORG)
                .build();
    }
}