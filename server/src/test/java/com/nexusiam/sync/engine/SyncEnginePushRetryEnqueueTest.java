package com.nexusiam.sync.engine;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.spi.AuthorizationWritePort;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.identity.spi.UserWritePort;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.ConnectorCapabilities;
import com.nexusiam.sync.connector.ConnectorException;
import com.nexusiam.sync.connector.ConnectorRegistry;
import com.nexusiam.sync.connector.IdentitySourceConnector;
import com.nexusiam.sync.connector.OutboundUser;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.entity.SyncJobEntity;
import com.nexusiam.sync.entity.SyncLogEntity;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.SyncJobMapper;
import com.nexusiam.sync.mapper.SyncLogMapper;
import com.nexusiam.sync.mapper.UserLinkMapper;
import com.nexusiam.sync.mapping.FieldMapper;
import com.nexusiam.sync.mapping.MatchKeyResolver;
import com.nexusiam.sync.outbound.OutboundObject;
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
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 出站推送失败进重试台账的<b>入口判据</b>：只有单行级失败入队，致命错误一律不入。
 *
 * <p>这条区分不是靠调用点写一个 {@code if (fatal)}，而是结构性的：SPI 对 fatal 的
 * {@code ConnectorException} 直接重抛，整批在 {@code pushUsers} 调用点就中断了，
 * 落明细与入队的那两个方法不会执行。本测试从公开入口 {@code executeJob} 驱动真实的出站阶段，
 * 固定这个结构：连不上目标库时任务落 FAILED 且台账一行都不建，
 * 否则调度器会按定时器反复请求同一个失效端点。</p>
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SyncEnginePushRetryEnqueueTest {

    private static final Long TENANT = 1L;
    private static final Long SOURCE_ID = 100L;
    private static final Long JOB_ID = 7L;
    private static final Long USER_ID = 500L;
    private static final Long OTHER_USER_ID = 501L;
    private static final String REASON = "对端拒绝这一行";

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
    private SyncJobEntity job;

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
        job = SyncJobEntity.builder()
                .id(JOB_ID)
                .tenantId(TENANT)
                .idSourceId(SOURCE_ID)
                .direction(SyncConstants.DIRECTION_OUTBOUND)
                .mode(SyncConstants.MODE_FULL)
                .triggerType(SyncConstants.TRIGGER_MANUAL)
                .status(SyncConstants.JOB_RUNNING)
                .build();
        lenient().when(syncJobMapper.selectById(JOB_ID)).thenReturn(job);
        lenient().when(idSourceMapper.selectOne(any())).thenReturn(source());
        lenient().when(connectorRegistry.require(anyString())).thenReturn(connector);
        lenient().when(connector.capabilities())
                .thenReturn(new ConnectorCapabilities(true, false, true, false, true, false, true));
        lenient().when(outboundUserSelector.select(any(), any()))
                .thenReturn(new OutboundUserSelector.Selection("LINKED", List.of(USER_ID), false));
        lenient().when(outboundUserAssembler.assemble(any(), anyList())).thenReturn(List.of(user(USER_ID)));
        // 收尾的条件更新命中一行：任务不是被取消的，状态按本轮结果定稿
        lenient().when(syncJobMapper.update(any(), any())).thenReturn(1);
    }

    // ============================== 用户阶段 ==============================

    @Test
    @DisplayName("单行推送失败：落 FAIL 明细并入重试台账，任务收在 PARTIAL")
    void perRowUserFailureIsEnqueued() {
        pushable(SyncConstants.OBJECT_USER);
        when(connector.pushUsers(any(), anyList())).thenReturn(Map.of(USER_ID, REASON));

        engine.executeJob(JOB_ID, SOURCE_ID, "token", false);

        verify(syncPushRetryService).enqueueUser(any(SyncRunContext.class), eq(user(USER_ID)), eq(REASON));
        assertEquals(SyncConstants.JOB_PARTIAL, job.getStatus());
        ArgumentCaptor<SyncLogEntity> captor = ArgumentCaptor.forClass(SyncLogEntity.class);
        verify(syncLogMapper).insert(captor.capture());
        assertEquals(SyncConstants.ACTION_FAIL, captor.getValue().getAction());
        assertEquals(REASON, captor.getValue().getReason());
    }

    @Test
    @DisplayName("致命错误（连不上目标库）：任务 FAILED，台账一行都不建")
    void fatalUserPushIsNeverEnqueued() {
        pushable(SyncConstants.OBJECT_USER);
        when(connector.pushUsers(any(), anyList()))
                .thenThrow(new ConnectorException(ErrorCode.ID_SOURCE_CONNECT_FAILED, "连不上目标库"));

        engine.executeJob(JOB_ID, SOURCE_ID, "token", false);

        verify(syncPushRetryService, never()).enqueueUser(any(), any(), any());
        assertEquals(SyncConstants.JOB_FAILED, job.getStatus());
    }

    @Test
    @DisplayName("整批成功：不入台账，任务 SUCCESS")
    void successfulPushEnqueuesNothing() {
        pushable(SyncConstants.OBJECT_USER);
        when(connector.pushUsers(any(), anyList())).thenReturn(Map.of());

        engine.executeJob(JOB_ID, SOURCE_ID, "token", false);

        verify(syncPushRetryService, never()).enqueueUser(any(), any(), any());
        assertEquals(SyncConstants.JOB_SUCCESS, job.getStatus());
    }

    @Test
    @DisplayName("一批里只入队失败的那一行：成功的行不该被再推一遍")
    void onlyTheFailedRowOfABatchIsEnqueued() {
        pushable(SyncConstants.OBJECT_USER);
        when(outboundUserSelector.select(any(), any()))
                .thenReturn(new OutboundUserSelector.Selection("LINKED", List.of(USER_ID, OTHER_USER_ID), false));
        when(outboundUserAssembler.assemble(any(), anyList()))
                .thenReturn(List.of(user(USER_ID), user(OTHER_USER_ID)));
        when(connector.pushUsers(any(), anyList())).thenReturn(Map.of(OTHER_USER_ID, REASON));

        engine.executeJob(JOB_ID, SOURCE_ID, "token", false);

        verify(syncPushRetryService).enqueueUser(any(SyncRunContext.class), eq(user(OTHER_USER_ID)), eq(REASON));
        verify(syncPushRetryService, never()).enqueueUser(any(), eq(user(USER_ID)), any());
        assertEquals(SyncConstants.JOB_PARTIAL, job.getStatus());
    }

    // ============================== 非用户对象阶段 ==============================

    @Test
    @DisplayName("组织单行推送失败：按对象类型入台账（失败表键是批次下标）")
    void perRowObjectFailureIsEnqueued() {
        pushable(SyncConstants.OBJECT_ORG);
        OutboundObject org = new OutboundObject(SyncConstants.OBJECT_ORG,
                Map.of("externalId", "ext-1", "name", "研发中心"));
        when(outboundObjectAssembler.assemble(any(), any(), eq(SyncConstants.OBJECT_ORG), any()))
                .thenReturn(new OutboundObjectAssembler.Assembled(SyncConstants.OBJECT_ORG, List.of(org), false, 0));
        when(connector.pushObjects(any(), eq(SyncConstants.OBJECT_ORG), anyList()))
                .thenReturn(Map.of(0, REASON));

        engine.executeJob(JOB_ID, SOURCE_ID, "token", false);

        verify(syncPushRetryService).enqueueObject(any(SyncRunContext.class),
                eq(SyncConstants.OBJECT_ORG), eq(org), eq(REASON));
        assertEquals(SyncConstants.JOB_PARTIAL, job.getStatus());
    }

    @Test
    @DisplayName("对象阶段致命错误（不支持该类型）：任务 FAILED，台账一行都不建")
    void fatalObjectPushIsNeverEnqueued() {
        pushable(SyncConstants.OBJECT_ORG);
        OutboundObject org = new OutboundObject(SyncConstants.OBJECT_ORG, Map.of("name", "研发中心"));
        when(outboundObjectAssembler.assemble(any(), any(), eq(SyncConstants.OBJECT_ORG), any()))
                .thenReturn(new OutboundObjectAssembler.Assembled(SyncConstants.OBJECT_ORG, List.of(org), false, 0));
        when(connector.pushObjects(any(), anyString(), anyList()))
                .thenThrow(new ConnectorException(ErrorCode.UNSUPPORTED, "DATABASE 连接器不支持推送 ORG"));

        engine.executeJob(JOB_ID, SOURCE_ID, "token", false);

        verify(syncPushRetryService, never()).enqueueObject(any(), any(), any(), any());
        assertEquals(SyncConstants.JOB_FAILED, job.getStatus());
    }

    // ============================== 夹具 ==============================

    private void pushable(String objectType) {
        when(connector.pushableObjectTypes(any())).thenReturn(Set.of(objectType));
    }

    private static IdSourceEntity source() {
        return IdSourceEntity.builder()
                .id(SOURCE_ID)
                .tenantId(TENANT)
                .code("hr")
                .name("HR 库")
                .type("DATABASE")
                .direction(SyncConstants.DIRECTION_OUTBOUND)
                .status(SyncConstants.SOURCE_ACTIVE)
                .reversePushEnabled(1)
                .build();
    }

    private static OutboundUser user(Long userId) {
        return OutboundUser.builder()
                .userId(userId)
                .externalId("ext-" + userId)
                .username("user" + userId)
                .displayName("用户" + userId)
                .build();
    }
}