package com.nexusiam.sync.engine;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.ConnectorException;
import com.nexusiam.sync.connector.ConnectorRegistry;
import com.nexusiam.sync.connector.IdentitySourceConnector;
import com.nexusiam.sync.connector.OutboundUser;
import com.nexusiam.sync.connector.SourceConfig;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.entity.SyncPushDeliveryEntity;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.SyncPushDeliveryMapper;
import com.nexusiam.sync.outbound.OutboundObject;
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
import org.springframework.beans.factory.ObjectProvider;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 出站推送重试台账的核心不变量：<b>失败按次数退避直到放弃</b>、<b>不可恢复的行只记账不出站</b>、
 * <b>重推的载荷与入队那一刻完全一致</b>。
 *
 * <p>断言落在台账行最终写入的字段上，而不是「方法被调过了」：用尽次数的那条必须真的落成 DEAD
 * 且清空 {@code next_retry_at}，否则调度器会一直扫到它；被跳过的那条必须真的落成 SKIPPED，
 * 否则一次「身份源已停用」会在台账里表现成还在重试。</p>
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SyncPushRetryServiceTest {

    private static final Long TENANT = 1L;
    private static final Long SOURCE_ID = 100L;
    private static final Long USER_ID = 500L;
    private static final Long DELIVERY_ID = 9L;

    /** {@code getSqlSet()} 的形态：{@code next_retry_at=#{ew.paramNameValuePairs.MPGENVAL5}}。 */
    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    @Mock
    private SyncPushDeliveryMapper deliveryMapper;
    @Mock
    private IdSourceMapper idSourceMapper;
    @Mock
    private ConnectorRegistry connectorRegistry;
    @Mock
    private IdentitySourceConnector connector;
    @Mock
    private SyncEngine syncEngine;
    @Mock
    private ObjectProvider<SyncEngine> syncEngineProvider;

    private SyncPushRetryProperties properties;
    private SyncPushRetryService service;

    /** LambdaQueryWrapper / LambdaUpdateWrapper 立即解析列名，脱离 Spring 时需要手工初始化表元数据。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, SyncPushDeliveryEntity.class);
        TableInfoHelper.initTableInfo(assistant, IdSourceEntity.class);
    }

    @BeforeEach
    void setUp() {
        properties = new SyncPushRetryProperties();
        properties.setMaxAttempts(3);
        properties.setBackoffSeconds(30);
        service = new SyncPushRetryService(deliveryMapper, properties, idSourceMapper,
                connectorRegistry, syncEngineProvider);
        lenient().when(syncEngineProvider.getObject()).thenReturn(syncEngine);
        lenient().when(syncEngine.toSourceConfig(any())).thenReturn(config());
        lenient().when(connectorRegistry.require(anyString())).thenReturn(connector);
        lenient().when(idSourceMapper.selectOne(any()))
                .thenReturn(source(SyncConstants.SOURCE_ACTIVE, 1));
    }

    // ============================== 认领 ==============================

    @Test
    @DisplayName("认领失败（租约仍被别的节点持有）时返回 false，不投递")
    void claimReturnsFalseWhenLeaseHeld() {
        when(deliveryMapper.update(any(), any())).thenReturn(0);
        assertFalse(service.claim(delivery(SyncConstants.OBJECT_USER, 0, JsonUtils.toJson(user()))));
    }

    @Test
    @DisplayName("认领成功（从未领过或租约已到期）时返回 true")
    void claimReturnsTrueWhenLeaseAcquired() {
        when(deliveryMapper.update(any(), any())).thenReturn(1);
        assertTrue(service.claim(delivery(SyncConstants.OBJECT_USER, 0, JsonUtils.toJson(user()))));
    }

    @Test
    @DisplayName("没有主键的行不认领：条件更新会退化成按状态全表改写")
    void claimWithoutIdIsRejected() {
        SyncPushDeliveryEntity delivery = delivery(SyncConstants.OBJECT_USER, 0, null);
        delivery.setId(null);

        assertFalse(service.claim(delivery));
        verify(deliveryMapper, never()).update(any(), any());
    }

    // ============================== 退避与终态 ==============================

    @Test
    @DisplayName("退避按 2 的幂增长，并在 1 小时封顶")
    void backoffGrowsExponentiallyAndCaps() {
        assertEquals(30, service.backoffSeconds(1));
        assertEquals(60, service.backoffSeconds(2));
        assertEquals(120, service.backoffSeconds(3));
        // 30 * 2^10 = 30720 秒，远超上界
        assertEquals(3600, service.backoffSeconds(11));
        assertEquals(3600, service.backoffSeconds(64));
    }

    @Test
    @DisplayName("单行失败：累加 attempts、落 FAILED、排下一次退避，并释放租约")
    void failureSchedulesBackoffAndReleasesLease() {
        when(connector.pushUsers(any(), anyList())).thenReturn(Map.of(USER_ID, "对端拒绝这一行"));

        service.attempt(delivery(SyncConstants.OBJECT_USER, 0, JsonUtils.toJson(user())));

        Map<String, Object> sets = capturedSets();
        assertEquals(SyncPushRetryService.STATUS_FAILED, sets.get("status"));
        assertEquals(1, sets.get("attempts"));
        assertEquals("对端拒绝这一行", sets.get("error_message"));
        assertNull(sets.get("locked_until"), "记账后必须释放租约，否则这一行要等租约到期才能再被领");
        Object next = sets.get("next_retry_at");
        assertNotNull(next, "失败必须排下一次重试，否则这一行再也不会被扫到");
        assertTrue(((LocalDateTime) next).isAfter(LocalDateTime.now()), "下次重试时间必须在未来");
    }

    @Test
    @DisplayName("用尽尝试次数：落 DEAD 并清空重试时间，等人工处理")
    void attemptMarksDeadAfterMaxAttempts() {
        when(connector.pushUsers(any(), anyList())).thenReturn(Map.of(USER_ID, "对端仍然拒绝"));

        // 已经失败 2 次，maxAttempts=3 → 本次之后放弃
        service.attempt(delivery(SyncConstants.OBJECT_USER, 2, JsonUtils.toJson(user())));

        Map<String, Object> sets = capturedSets();
        assertEquals(SyncPushRetryService.STATUS_DEAD, sets.get("status"));
        assertEquals(3, sets.get("attempts"));
        assertNull(sets.get("next_retry_at"), "DEAD 还留着到期时间，调度器就会一直把它扫出来");
    }

    @Test
    @DisplayName("重推成功：落 SUCCESS，清空重试时间与上一次的失败原因")
    void successClearsScheduleAndError() {
        when(connector.pushUsers(any(), anyList())).thenReturn(Map.of());

        service.attempt(delivery(SyncConstants.OBJECT_USER, 1, JsonUtils.toJson(user())));

        Map<String, Object> sets = capturedSets();
        assertEquals(SyncPushRetryService.STATUS_SUCCESS, sets.get("status"));
        assertEquals(2, sets.get("attempts"));
        assertNull(sets.get("next_retry_at"));
        assertNull(sets.get("error_message"), "成功后还挂着上一次的报错，台账读起来像仍在失败");
        assertNull(sets.get("locked_until"));
    }

    @Test
    @DisplayName("重推途中抛致命异常也要记一次尝试：否则 attempts 不涨，租约到期后无限重领")
    void fatalExceptionDuringRetryStillCountsAnAttempt() {
        when(connector.pushUsers(any(), anyList()))
                .thenThrow(new ConnectorException(ErrorCode.ID_SOURCE_CONNECT_FAILED, "连不上目标库"));

        service.attempt(delivery(SyncConstants.OBJECT_USER, 0, JsonUtils.toJson(user())));

        Map<String, Object> sets = capturedSets();
        assertEquals(1, sets.get("attempts"));
        assertEquals(SyncPushRetryService.STATUS_FAILED, sets.get("status"));
        assertNotNull(sets.get("next_retry_at"));
    }

    @Test
    @DisplayName("出站前的配置装配失败也要记一次尝试：否则租约到期后这一行被无限重领")
    void configAssemblyFailureStillCountsAnAttempt() {
        when(syncEngine.toSourceConfig(any()))
                .thenThrow(new BizException(ErrorCode.ID_SOURCE_CONNECT_FAILED, "身份源凭据解密失败，请重新保存凭据"));

        service.attempt(delivery(SyncConstants.OBJECT_USER, 0, JsonUtils.toJson(user())));

        Map<String, Object> sets = capturedSets();
        assertEquals(1, sets.get("attempts"));
        assertEquals(SyncPushRetryService.STATUS_FAILED, sets.get("status"));
        verify(connector, never()).pushUsers(any(), anyList());
    }

    // ============================== 永久跳过：只记账，不出站 ==============================

    @Test
    @DisplayName("身份源已不存在（含逻辑删除）：落 SKIPPED，绝不推送")
    void missingSourceIsSkippedWithoutPushing() {
        when(idSourceMapper.selectOne(any())).thenReturn(null);

        service.attempt(delivery(SyncConstants.OBJECT_USER, 0, JsonUtils.toJson(user())));

        assertSkipped();
        verify(connector, never()).pushUsers(any(), anyList());
        verify(connector, never()).pushObjects(any(), anyString(), anyList());
    }

    @Test
    @DisplayName("身份源已停用：落 SKIPPED，绝不推送")
    void disabledSourceIsSkippedWithoutPushing() {
        when(idSourceMapper.selectOne(any())).thenReturn(source(SyncConstants.SOURCE_DISABLED, 1));

        service.attempt(delivery(SyncConstants.OBJECT_USER, 0, JsonUtils.toJson(user())));

        assertSkipped();
        verify(connector, never()).pushUsers(any(), anyList());
    }

    @Test
    @DisplayName("入队后管理员关掉了反向推送：落 SKIPPED，绝不推送")
    void reversePushDisabledIsSkippedWithoutPushing() {
        when(idSourceMapper.selectOne(any())).thenReturn(source(SyncConstants.SOURCE_ACTIVE, 0));

        service.attempt(delivery(SyncConstants.OBJECT_USER, 0, JsonUtils.toJson(user())));

        assertSkipped();
        verify(connector, never()).pushUsers(any(), anyList());
    }

    @Test
    @DisplayName("身份源按租户 + id 双条件查：跨租户的投递行连源都读不到")
    void sourceLookupIsScopedByTenantAndId() {
        service.attempt(delivery(SyncConstants.OBJECT_USER, 0, JsonUtils.toJson(user())));

        @SuppressWarnings("unchecked")
        ArgumentCaptor<LambdaQueryWrapper<IdSourceEntity>> captor =
                ArgumentCaptor.forClass(LambdaQueryWrapper.class);
        verify(idSourceMapper).selectOne(captor.capture());
        LambdaQueryWrapper<IdSourceEntity> wrapper = captor.getValue();
        String sql = wrapper.getSqlSegment();
        assertTrue(sql.contains("tenant_id"), "只按主键查身份源就是跨租户推送的入口：" + sql);
        assertTrue(wrapper.getParamNameValuePairs().containsValue(TENANT), sql);
        assertTrue(wrapper.getParamNameValuePairs().containsValue(SOURCE_ID), sql);
    }

    @Test
    @DisplayName("载荷快照无法解析：落 SKIPPED，不用一份空载荷清除对端资料")
    void unparseableSnapshotIsSkipped() {
        service.attempt(delivery(SyncConstants.OBJECT_USER, 0, "这不是 JSON"));

        assertSkipped();
        verify(connector, never()).pushUsers(any(), anyList());
    }

    // ============================== 重推的载荷与批次形状 ==============================

    @Test
    @DisplayName("用户重推：单元素批次，载荷逐字段等于入队时的快照")
    void retryPushesExactlyOneRowRebuiltFromSnapshot() {
        OutboundUser snapshot = user();
        when(connector.pushUsers(any(), anyList())).thenReturn(Map.of());

        service.attempt(delivery(SyncConstants.OBJECT_USER, 1, JsonUtils.toJson(snapshot)));

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<OutboundUser>> captor = ArgumentCaptor.forClass(List.class);
        verify(connector).pushUsers(any(), captor.capture());
        List<OutboundUser> batch = captor.getValue();
        assertEquals(1, batch.size(), "一次只重推一行：同批的其他行当时已经成功，不该再推一遍");
        OutboundUser pushed = batch.get(0);
        assertEquals(USER_ID, pushed.getUserId());
        assertEquals("uuid-1", pushed.getUuid());
        assertEquals("ext-1", pushed.getExternalId());
        assertEquals("zhangsan", pushed.getUsername());
        assertEquals("张三", pushed.getDisplayName());
        assertEquals("zhangsan@example.com", pushed.getEmail());
        assertEquals(List.of("dept-1"), pushed.getOrgExternalIds());
        assertEquals("CC-1", pushed.safeAttributes().get("costCenter"));
    }

    @Test
    @DisplayName("非用户对象重推：单元素批次，失败表按 SPI 契约取批次下标 0")
    void objectRetryUsesIndexZeroOfSingleElementBatch() {
        OutboundObject snapshot = new OutboundObject(SyncConstants.OBJECT_ORG,
                Map.of("externalId", "ext-1", "name", "研发中心", "sortNo", 3));
        when(connector.pushObjects(any(), anyString(), anyList())).thenReturn(Map.of(0, "目标表缺少列"));

        service.attempt(delivery(SyncConstants.OBJECT_ORG, 0, JsonUtils.toJson(snapshot)));

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<OutboundObject>> captor = ArgumentCaptor.forClass(List.class);
        verify(connector).pushObjects(any(), eq(SyncConstants.OBJECT_ORG), captor.capture());
        List<OutboundObject> batch = captor.getValue();
        assertEquals(1, batch.size());
        assertEquals("研发中心", batch.get(0).value("name"));
        assertEquals(3, batch.get(0).value("sortNo"));
        Map<String, Object> sets = capturedSets();
        assertEquals(SyncPushRetryService.STATUS_FAILED, sets.get("status"));
        assertEquals("目标表缺少列", sets.get("error_message"));
    }

    // ============================== 入队 ==============================

    @Test
    @DisplayName("用户失败入队：PENDING、attempts=0、立即到期，并留下可复现的载荷快照")
    void enqueueUserWritesPendingRowWithSnapshot() {
        service.enqueueUser(context(), user(), "对端拒绝这一行");

        SyncPushDeliveryEntity written = capturedInsert();
        assertEquals(TENANT, written.getTenantId());
        assertEquals(SOURCE_ID, written.getIdSourceId());
        assertEquals(SyncConstants.OBJECT_USER, written.getObjectType());
        assertEquals(USER_ID, written.getObjectId());
        assertEquals("ext-1", written.getExternalId());
        assertEquals("张三", written.getObjectName());
        assertEquals(SyncPushRetryService.STATUS_PENDING, written.getStatus());
        assertEquals(0, written.getAttempts());
        assertEquals("对端拒绝这一行", written.getErrorMessage());
        assertNotNull(written.getNextRetryAt(), "入队即到期：首次重推不该先等一段退避");
        assertNull(written.getLockedUntil());
        OutboundUser restored = JsonUtils.parse(written.getRequestBody(), OutboundUser.class);
        assertNotNull(restored, "快照必须能反序列化回来，否则每一条重试都会被判成无法解析");
        assertEquals("zhangsan", restored.getUsername());
        assertEquals("zhangsan@example.com", restored.getEmail());
    }

    @Test
    @DisplayName("非用户对象入队：保留对象类型与展示名，objectId 与同步明细同口径留空")
    void enqueueObjectKeepsTypeAndDisplayName() {
        OutboundObject object = new OutboundObject(SyncConstants.OBJECT_ORG,
                Map.of("externalId", "ext-1", "name", "研发中心"));

        service.enqueueObject(context(), SyncConstants.OBJECT_ORG, object, "目标表缺少列");

        SyncPushDeliveryEntity written = capturedInsert();
        assertEquals(SyncConstants.OBJECT_ORG, written.getObjectType());
        assertNull(written.getObjectId());
        assertEquals("ext-1", written.getExternalId());
        assertEquals("研发中心", written.getObjectName());
        assertEquals(SyncPushRetryService.STATUS_PENDING, written.getStatus());
        OutboundObject restored = JsonUtils.parse(written.getRequestBody(), OutboundObject.class);
        assertNotNull(restored);
        assertEquals(SyncConstants.OBJECT_ORG, restored.objectType());
        assertEquals("研发中心", restored.value("name"));
    }

    @Test
    @DisplayName("超长失败原因按列宽截断：一次 INSERT 不该因为对端回了长报错而整条失败")
    void enqueueTruncatesOverlongReason() {
        service.enqueueUser(context(), user(), "x".repeat(2000));

        assertEquals(1000, capturedInsert().getErrorMessage().length());
    }

    @Test
    @DisplayName("台账写失败只告警：不能把一轮 PARTIAL 升级成 FAILED，连累后面本来能成功的行")
    void enqueueSurvivesLedgerWriteFailure() {
        when(deliveryMapper.insert(any(SyncPushDeliveryEntity.class)))
                .thenThrow(new IllegalStateException("台账表不可写"));

        assertDoesNotThrow(() -> service.enqueueUser(context(), user(), "对端拒绝这一行"));
    }

    @Test
    @DisplayName("试跑不入队：台账行会在稍后被调度器真的推出去")
    void dryRunNeverEnqueues() {
        SyncRunContext ctx = context();
        ctx.setDryRun(true);

        service.enqueueUser(ctx, user(), "对端拒绝这一行");
        service.enqueueObject(ctx, SyncConstants.OBJECT_ORG,
                new OutboundObject(SyncConstants.OBJECT_ORG, Map.of("name", "研发中心")), "对端拒绝这一行");

        verify(deliveryMapper, never()).insert(any(SyncPushDeliveryEntity.class));
    }

    // ============================== 夹具 ==============================

    private static SourceConfig config() {
        return SourceConfig.builder()
                .sourceId(SOURCE_ID)
                .tenantId(TENANT)
                .type("DATABASE")
                .direction(SyncConstants.DIRECTION_OUTBOUND)
                .reversePushEnabled(true)
                .config(Map.of())
                .reversePushConfig(Map.of())
                .build();
    }

    private static IdSourceEntity source(String status, int reversePushEnabled) {
        return IdSourceEntity.builder()
                .id(SOURCE_ID)
                .tenantId(TENANT)
                .code("hr")
                .name("HR 库")
                .type("DATABASE")
                .direction(SyncConstants.DIRECTION_OUTBOUND)
                .status(status)
                .reversePushEnabled(reversePushEnabled)
                .build();
    }

    private static SyncRunContext context() {
        return SyncRunContext.builder()
                .tenantId(TENANT)
                .sourceId(SOURCE_ID)
                .jobId(7L)
                .sourceType("DATABASE")
                .build();
    }

    private static OutboundUser user() {
        return OutboundUser.builder()
                .userId(USER_ID)
                .uuid("uuid-1")
                .externalId("ext-1")
                .username("zhangsan")
                .displayName("张三")
                .email("zhangsan@example.com")
                .status("ACTIVE")
                .orgExternalIds(List.of("dept-1"))
                .attributes(Map.of("costCenter", "CC-1"))
                .build();
    }

    private static SyncPushDeliveryEntity delivery(String objectType, int attempts, String payload) {
        return SyncPushDeliveryEntity.builder()
                .id(DELIVERY_ID)
                .tenantId(TENANT)
                .idSourceId(SOURCE_ID)
                .objectType(objectType)
                .objectId(SyncConstants.OBJECT_USER.equals(objectType) ? USER_ID : null)
                .externalId("ext-1")
                .objectName("张三")
                .requestBody(payload)
                .status(SyncPushRetryService.STATUS_FAILED)
                .attempts(attempts)
                .nextRetryAt(LocalDateTime.now().minusSeconds(1))
                .build();
    }

    private SyncPushDeliveryEntity capturedInsert() {
        ArgumentCaptor<SyncPushDeliveryEntity> captor = ArgumentCaptor.forClass(SyncPushDeliveryEntity.class);
        verify(deliveryMapper, atLeastOnce()).insert(captor.capture());
        return captor.getValue();
    }

    /** 被跳过的那条必须真的落成 SKIPPED 且不再到期，不能静默消失。 */
    private void assertSkipped() {
        Map<String, Object> sets = capturedSets();
        assertEquals(SyncPushRetryService.STATUS_SKIPPED, sets.get("status"));
        assertNull(sets.get("next_retry_at"));
        assertNull(sets.get("locked_until"));
        assertNotNull(sets.get("error_message"), "跳过必须留下原因，否则运维只看到一行不再动的记录");
    }

    /**
     * 最后一次 UPDATE 的「列名 → 实参」。
     *
     * <p>直接比对 SQL 片段太脆（占位符顺序会变），而这里关心的恰好是「这一列被改成了什么」，
     * 尤其是 {@code set(column, null)} 这种清空——只看值列表分不出清的是哪一列。</p>
     */
    private Map<String, Object> capturedSets() {
        @SuppressWarnings("unchecked")
        ArgumentCaptor<LambdaUpdateWrapper<SyncPushDeliveryEntity>> captor =
                ArgumentCaptor.forClass(LambdaUpdateWrapper.class);
        verify(deliveryMapper, atLeastOnce()).update(any(), captor.capture());
        LambdaUpdateWrapper<SyncPushDeliveryEntity> wrapper = captor.getValue();
        // WHERE 里的赋值项是渲染时才落进 paramNameValuePairs 的 lambda，不先渲染就去看参数会取到空
        String where = wrapper.getSqlSegment();
        String sqlSet = wrapper.getSqlSet();
        Map<String, Object> params = wrapper.getParamNameValuePairs();
        Map<String, Object> result = new LinkedHashMap<>();
        for (Matcher matcher = ASSIGNMENT.matcher(sqlSet); matcher.find(); ) {
            result.put(matcher.group(1), params.get(matcher.group(2)));
        }
        assertFalse(result.isEmpty(), "UPDATE 没有显式 SET 任何列：" + sqlSet);
        // 租户条件必须与主键一起带上：只按主键写台账是跨租户改写他人记录的唯一可能路径
        assertTrue(params.containsValue(TENANT), "台账更新缺少租户条件：" + where);
        return result;
    }
}