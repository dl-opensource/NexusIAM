package com.nexusiam.app.provisioning;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.provisioning.entity.AppProvisioningDeliveryEntity;
import com.nexusiam.app.provisioning.mapper.AppProvisioningDeliveryMapper;
import com.nexusiam.app.service.AppService;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.support.UserStatusFlow;
import com.nexusiam.sync.service.SourceConfigSecrets;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.ArgumentMatchers;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 应用级 SCIM 开通的两个核心不变量：<b>只推自己租户的应用与用户</b>、<b>失败按次数退避直到放弃</b>。
 *
 * <p>这两条都不是「功能对不对」的问题，而是「会不会把 A 租户的账号推到 B 租户的应用上」以及
 * 「一次下游故障会不会变成无限重试并阻塞队列」。所以断言落在**投递行最终写入的字段**上，
 * 而不是「方法被调用过」：被租户断言拦下的那条必须落成 SKIPPED，而不是静默消失。</p>
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class AppProvisioningServiceTest {

    private static final Long TENANT = 1L;
    private static final Long OTHER_TENANT = 2L;
    private static final Long APP_ID = 100L;
    private static final Long USER_ID = 500L;

    @Mock
    private AppProvisioningDeliveryMapper deliveryMapper;
    @Mock
    private AppMapper appMapper;
    @Mock
    private AppService appService;
    @Mock
    private UserMapper userMapper;
    @Mock
    private SourceConfigSecrets configSecrets;
    @Mock
    private ScimProvisioningClient client;
    @Mock
    private AuditService auditService;

    private AppProvisioningProperties properties;
    private AppProvisioningService service;

    /** LambdaQueryWrapper / LambdaUpdateWrapper 立即解析列名，脱离 Spring 时需要手工初始化表元数据。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, AppProvisioningDeliveryEntity.class);
        TableInfoHelper.initTableInfo(assistant, AppEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
    }

    @BeforeEach
    void setUp() {
        properties = new AppProvisioningProperties();
        properties.setMaxAttempts(3);
        properties.setBackoffSeconds(30);
        properties.setMaxUsersPerSync(5);
        service = new AppProvisioningService(deliveryMapper, properties, appMapper, appService,
                userMapper, configSecrets, client, auditService);
        // 开通参数解密：默认给一份「只有 endpoint」的最小配置，需要别的形状的用例自己改
        lenient().when(configSecrets.decryptTree(any())).thenReturn(provisioningConfig(
                ProvisioningConfig.MATCH_ATTRIBUTE_EXTERNAL_ID, true, false));
    }

    // ============================== 入队：租户与动作分派 ==============================

    @Test
    @DisplayName("入队只为事件所属租户的应用建行：其他租户的应用被拦截")
    void enqueueIgnoresAppsOfAnotherTenant() {
        UserEntity user = user(TENANT);
        when(userMapper.selectById(USER_ID)).thenReturn(user);
        when(appMapper.selectList(any())).thenReturn(List.of(
                app(TENANT, 1, true), app(OTHER_TENANT, 1, true)));

        service.enqueue(IdentityEvent.of(IdentityEvents.USER_CREATED, TENANT).with("userId", USER_ID));

        AppProvisioningDeliveryEntity written = capturedInsert();
        assertEquals(TENANT, written.getTenantId(), "投递行的租户必须是事件租户，不能取自应用");
        assertEquals(APP_ID, written.getAppId());
        verify(deliveryMapper, never()).insert(ArgumentMatchers.<AppProvisioningDeliveryEntity>argThat(
                entity -> OTHER_TENANT.equals(entity.getTenantId())));
    }

    @Test
    @DisplayName("事件的租户与用户归属不一致时不入队：漏推优于把其他租户的账号投递出去")
    void enqueueDropsEventWhenUserBelongsToAnotherTenant() {
        when(userMapper.selectById(USER_ID)).thenReturn(user(OTHER_TENANT));

        service.enqueue(IdentityEvent.of(IdentityEvents.USER_UPDATED, TENANT).with("userId", USER_ID));

        verify(deliveryMapper, never()).insert(any(AppProvisioningDeliveryEntity.class));
        verify(appMapper, never()).selectList(any());
    }

    @Test
    @DisplayName("配置关掉「停用即禁用」时，停用事件不产生任何投递")
    void suspendProducesNothingWhenDeactivateDisabled() {
        when(configSecrets.decryptTree(any())).thenReturn(provisioningConfig(
                ProvisioningConfig.MATCH_ATTRIBUTE_EXTERNAL_ID, false, false));
        when(userMapper.selectById(USER_ID)).thenReturn(user(TENANT));
        when(appMapper.selectList(any())).thenReturn(List.of(app(TENANT, 1, true)));

        service.enqueue(IdentityEvent.of(IdentityEvents.USER_SUSPENDED, TENANT).with("userId", USER_ID));

        verify(deliveryMapper, never()).insert(any(AppProvisioningDeliveryEntity.class));
    }

    @Test
    @DisplayName("删除用户且配置为「停用而不删」时，复用历史载荷把 active 压成 false")
    void deleteKeepsAccountByReusingLastPayload() {
        when(configSecrets.decryptTree(any())).thenReturn(provisioningConfig(
                ProvisioningConfig.MATCH_ATTRIBUTE_USER_NAME, true, false));
        // 用户行已逻辑删除：selectById 返回 null
        when(userMapper.selectById(USER_ID)).thenReturn(null);
        when(appMapper.selectList(any())).thenReturn(List.of(app(TENANT, 1, true)));
        when(deliveryMapper.selectLatestRequestBody(TENANT, APP_ID, USER_ID))
                .thenReturn("{\"externalId\":\"uuid-1\",\"userName\":\"gone.user\",\"displayName\":\"张三\",\"active\":true}");

        service.enqueue(IdentityEvent.of(IdentityEvents.USER_DELETED, TENANT)
                .with("userId", USER_ID).with("username", "gone.user").with("uuid", "uuid-1"));

        AppProvisioningDeliveryEntity written = capturedInsert();
        assertEquals(ProvisioningOperation.DEACTIVATE.name(), written.getOperation());
        assertEquals("gone.user", written.getMatchValue());
        // PUT 是全量替换：必须保留姓名，否则停用会把下游资料一起抹掉
        assertTrue(written.getRequestBody().contains("\"displayName\":\"张三\""),
                "停用载荷丢了 displayName，说明没有复用历史载荷");
        assertTrue(written.getRequestBody().contains("\"active\":false"));
    }

    @Test
    @DisplayName("登录锁定不下发停用：匿名连续输错口令不得导致其他主体的下游账号被停用")
    void lockDoesNotDeactivateDownstream() {
        when(userMapper.selectById(USER_ID)).thenReturn(user(TENANT));
        when(appMapper.selectList(any())).thenReturn(List.of(app(TENANT, 1, true)));

        service.enqueue(IdentityEvent.of(IdentityEvents.USER_LOCKED, TENANT).with("userId", USER_ID));

        // 锁定是登录期的临时风控（默认 30 分钟自动到期），不是离职；改动下游持久状态没有依据，
        // 而且触发者是匿名的。锁定期该账号不能访问已由 AccountDisposalListener 终止会话覆盖。
        verify(deliveryMapper, never()).insert(any(AppProvisioningDeliveryEntity.class));
    }

    @Test
    @DisplayName("入队时作废同一账号的旧意图：陈旧建号不能在删除之后把账号重新建出来")
    void enqueueSupersedesOlderIntents() {
        when(userMapper.selectById(USER_ID)).thenReturn(user(TENANT));
        when(appMapper.selectList(any())).thenReturn(List.of(app(TENANT, 1, true)));

        service.enqueue(IdentityEvent.of(IdentityEvents.USER_UPDATED, TENANT).with("userId", USER_ID));

        @SuppressWarnings("unchecked")
        ArgumentCaptor<LambdaUpdateWrapper<AppProvisioningDeliveryEntity>> captor =
                ArgumentCaptor.forClass(LambdaUpdateWrapper.class);
        verify(deliveryMapper).update(any(), captor.capture());
        LambdaUpdateWrapper<AppProvisioningDeliveryEntity> wrapper = captor.getValue();
        // eq() 的实参是惰性登记的：先渲染 WHERE，参数表里才会有租户/应用/用户三个条件
        String where = wrapper.getTargetSql();
        List<Object> values = new ArrayList<>(wrapper.getParamNameValuePairs().values());

        assertTrue(where.contains("tenant_id"), "作废必须按租户收窄，不得跨租户修改其他租户的台账：" + where);
        assertTrue(values.contains(TENANT));
        assertTrue(values.contains(APP_ID));
        assertTrue(values.contains(USER_ID));
        assertTrue(values.contains(AppProvisioningService.STATUS_SKIPPED),
                "旧行必须落 SKIPPED，否则它会在退避结束后再执行一次旧意图");
        capturedInsert();
    }

    @Test
    @DisplayName("删除用户且配置为「删号」时不带请求体，查重值取事件里的 uuid")
    void deleteRemovesAccountWithoutPayload() {
        when(configSecrets.decryptTree(any())).thenReturn(provisioningConfig(
                ProvisioningConfig.MATCH_ATTRIBUTE_EXTERNAL_ID, true, true));
        when(userMapper.selectById(USER_ID)).thenReturn(null);
        when(appMapper.selectList(any())).thenReturn(List.of(app(TENANT, 1, true)));

        service.enqueue(IdentityEvent.of(IdentityEvents.USER_DELETED, TENANT)
                .with("userId", USER_ID).with("username", "gone.user").with("uuid", "uuid-1"));

        AppProvisioningDeliveryEntity written = capturedInsert();
        assertEquals(ProvisioningOperation.DELETE.name(), written.getOperation());
        assertEquals("uuid-1", written.getMatchValue());
        assertNull(written.getRequestBody());
    }

    @Test
    @DisplayName("只给启用状态的应用投递：停用与归档的应用不能再收到新账号")
    void enqueueOnlyTargetsActiveApplications() {
        when(userMapper.selectById(USER_ID)).thenReturn(user(TENANT));
        when(appMapper.selectList(any())).thenReturn(List.of(app(TENANT, 1, true)));

        service.enqueue(IdentityEvent.of(IdentityEvents.USER_CREATED, TENANT).with("userId", USER_ID));

        // 过滤条件写在 SQL 里，可断言的只有「查询条件里有这一项」：
        // 少一个状态条件，停用应用的下游会在无人察觉时继续新增账号
        @SuppressWarnings("rawtypes")
        ArgumentCaptor<LambdaQueryWrapper> captor = ArgumentCaptor.forClass(LambdaQueryWrapper.class);
        verify(appMapper).selectList(captor.capture());
        LambdaQueryWrapper<?> query = captor.getValue();
        // eq(column, value) 的实参是惰性登记的：只有求值过 SQL 片段，参数表里才会有它。
        // 先 getTargetSql() 再读参数表，否则这条断言会假失败（与功能无关）
        assertTrue(query.getTargetSql().contains("status"), "查询必须带 status 条件");
        assertTrue(query.getParamNameValuePairs().containsValue(AppService.STATUS_ACTIVE),
                "查询必须把应用状态收窄到 ACTIVE");
        assertTrue(query.getParamNameValuePairs().containsValue(TENANT),
                "查询必须按租户收窄：缺少该条件会把其他租户的应用一并入队");
    }

    // ============================== 出站：租户三闸 ==============================

    @Test
    @DisplayName("投递行与应用不同租户时拒绝出站，只落 SKIPPED")
    void attemptRefusesCrossTenantApplication() {
        when(appService.findById(APP_ID)).thenReturn(app(OTHER_TENANT, 1, true));

        service.attempt(delivery(TENANT, ProvisioningOperation.UPSERT.name(), 0, null));

        assertTrue(capturedUpdateValues().contains(AppProvisioningService.STATUS_SKIPPED),
                "跨租户的应用必须落 SKIPPED，而不是留在队列里反复重试");
        verify(client, never()).upsert(any(), anyString(), anyString(), anyString(), any());
    }

    @Test
    @DisplayName("用户已删除但队列里还留着建号：丢弃，不能按快照把下游账号重建出来")
    void attemptDropsUpsertForDeletedUser() {
        when(appService.findById(APP_ID)).thenReturn(app(TENANT, 1, true));
        when(userMapper.selectById(USER_ID)).thenReturn(null);

        AppProvisioningDeliveryEntity delivery = delivery(TENANT, ProvisioningOperation.UPSERT.name(), 0, null);
        delivery.setRequestBody("{\"externalId\":\"uuid-1\",\"active\":true}");
        service.attempt(delivery);

        assertTrue(capturedUpdateValues().contains(AppProvisioningService.STATUS_SKIPPED));
        verify(client, never()).upsert(any(), anyString(), anyString(), anyString(), any());
    }

    @Test
    @DisplayName("同一账号已有更新的投递行时，陈旧的那条不再出站")
    void attemptDropsSupersededIntent() {
        when(appService.findById(APP_ID)).thenReturn(app(TENANT, 1, true));
        when(userMapper.selectById(USER_ID)).thenReturn(user(TENANT));
        when(deliveryMapper.countNewer(TENANT, APP_ID, USER_ID, 1L)).thenReturn(1);

        service.attempt(delivery(TENANT, ProvisioningOperation.DEACTIVATE.name(), 0, null));

        assertTrue(capturedUpdateValues().contains(AppProvisioningService.STATUS_SKIPPED));
        verify(client, never()).deactivate(any(), anyString(), anyString(), anyString(), any());
    }

    @Test
    @DisplayName("投递行的用户不属于该租户时拒绝出站，只落 SKIPPED")
    void attemptRefusesCrossTenantUser() {
        when(appService.findById(APP_ID)).thenReturn(app(TENANT, 1, true));
        when(userMapper.selectById(USER_ID)).thenReturn(user(OTHER_TENANT));

        service.attempt(delivery(TENANT, ProvisioningOperation.UPSERT.name(), 0, null));

        assertTrue(capturedUpdateValues().contains(AppProvisioningService.STATUS_SKIPPED));
        verify(client, never()).upsert(any(), anyString(), anyString(), anyString(), any());
    }

    @Test
    @DisplayName("应用关闭账号同步后，队列里的旧记录被跳过而不是继续投递")
    void attemptSkipsWhenApplicationDisabled() {
        when(appService.findById(APP_ID)).thenReturn(app(TENANT, 0, true));

        service.attempt(delivery(TENANT, ProvisioningOperation.UPSERT.name(), 0, null));

        assertTrue(capturedUpdateValues().contains(AppProvisioningService.STATUS_SKIPPED));
        verify(client, never()).upsert(any(), anyString(), anyString(), anyString(), any());
    }

    @Test
    @DisplayName("应用在入队后停用：队列里的旧记录落 SKIPPED，不发任何请求")
    void attemptSkipsWhenApplicationNotActive() {
        AppEntity disabled = app(TENANT, 1, true);
        disabled.setStatus(AppService.STATUS_DISABLED);
        when(appService.findById(APP_ID)).thenReturn(disabled);
        when(userMapper.selectById(USER_ID)).thenReturn(user(TENANT));

        service.attempt(delivery(TENANT, ProvisioningOperation.UPSERT.name(), 0, null));

        assertTrue(capturedUpdateValues().contains(AppProvisioningService.STATUS_SKIPPED));
        verify(client, never()).upsert(any(), anyString(), anyString(), anyString(), any());
    }

    // ============================== 出站：成功与重试 ==============================

    @Test
    @DisplayName("投递成功：落 SUCCESS、记下游 id、清空下次重试时间")
    void attemptRecordsSuccess() {
        when(appService.findById(APP_ID)).thenReturn(app(TENANT, 1, true));
        when(userMapper.selectById(USER_ID)).thenReturn(user(TENANT));
        when(client.upsert(any(), anyString(), anyString(), anyString(), any()))
                .thenReturn(new ScimProvisioningClient.Outcome(true, 201, "POST", "remote-9", "{}", null));

        service.attempt(delivery(TENANT, ProvisioningOperation.UPSERT.name(), 0, null));

        List<Object> values = capturedUpdateValues();
        assertTrue(values.contains(AppProvisioningService.STATUS_SUCCESS));
        assertTrue(values.contains("remote-9"), "成功时必须把下游 resource id 记下来，重试才能直接 PUT");
        assertTrue(values.contains(null), "成功要清空 next_retry_at");
    }

    @Test
    @DisplayName("失败但未用尽次数：落 FAILED，并写入下一次重试时间")
    void attemptSchedulesRetryOnFailure() {
        when(appService.findById(APP_ID)).thenReturn(app(TENANT, 1, true));
        when(userMapper.selectById(USER_ID)).thenReturn(user(TENANT));
        when(client.upsert(any(), anyString(), anyString(), anyString(), any()))
                .thenReturn(new ScimProvisioningClient.Outcome(false, 502, "PUT", null, "bad", "下游服务故障"));

        service.attempt(delivery(TENANT, ProvisioningOperation.UPSERT.name(), 0, null));

        List<Object> values = capturedUpdateValues();
        assertTrue(values.contains(AppProvisioningService.STATUS_FAILED));
        assertFalse(values.contains(AppProvisioningService.STATUS_DEAD));
        assertTrue(values.stream().anyMatch(value -> value instanceof LocalDateTime),
                "FAILED 必须写出 next_retry_at，否则这条记录不会再被扫描到");
    }

    @Test
    @DisplayName("用尽尝试次数：落 DEAD 并清空重试时间，等待人工重新投递")
    void attemptMarksDeadAfterMaxAttempts() {
        when(appService.findById(APP_ID)).thenReturn(app(TENANT, 1, true));
        when(userMapper.selectById(USER_ID)).thenReturn(user(TENANT));
        when(client.upsert(any(), anyString(), anyString(), anyString(), any()))
                .thenReturn(new ScimProvisioningClient.Outcome(false, 401, "PUT", null, "no", "凭据无效"));

        // 已经是第 2 次失败，maxAttempts=3 → 本次之后放弃
        service.attempt(delivery(TENANT, ProvisioningOperation.UPSERT.name(), 2, null));

        List<Object> values = capturedUpdateValues();
        assertTrue(values.contains(AppProvisioningService.STATUS_DEAD));
    }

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
    @DisplayName("认领失败（已被其他节点认领）时不投递")
    void claimReturnsFalseWhenLeaseHeld() {
        when(deliveryMapper.update(any(), any())).thenReturn(0);
        assertFalse(service.claim(delivery(TENANT, ProvisioningOperation.UPSERT.name(), 0, null)));
    }

    @Test
    @DisplayName("认领成功（租约到期或从未认领）时返回 true")
    void claimReturnsTrueWhenLeaseAcquired() {
        when(deliveryMapper.update(any(), any())).thenReturn(1);
        assertTrue(service.claim(delivery(TENANT, ProvisioningOperation.UPSERT.name(), 0, null)));
    }

    // ============================== 全量同步 ==============================

    @Test
    @DisplayName("全量同步超过单次上限时直接报错，不静默截断")
    void syncAllRejectsOversizedTenant() {
        when(appService.require(APP_ID)).thenReturn(app(TENANT, 1, true));
        when(userMapper.countByTenant(TENANT)).thenReturn(6L);

        BizException error = assertThrows(BizException.class, () -> service.syncAll(APP_ID));
        assertTrue(error.getMessage().contains("上限"), "报错必须说清楚是超了上限：" + error.getMessage());
        verify(deliveryMapper, never()).insert(any(AppProvisioningDeliveryEntity.class));
    }

    @Test
    @DisplayName("全量同步只为本租户用户入队，且每条都是 UPSERT")
    void syncAllEnqueuesTenantUsersOnly() {
        when(appService.require(APP_ID)).thenReturn(app(TENANT, 1, true));
        when(userMapper.countByTenant(TENANT)).thenReturn(2L);
        UserEntity first = user(TENANT);
        UserEntity second = user(TENANT);
        second.setId(USER_ID + 1);
        second.setUsername("two");
        when(userMapper.selectList(any())).thenReturn(List.of(first, second));

        AppProvisioningService.SyncResult result = service.syncAll(APP_ID);

        assertEquals(2, result.queued());
        ArgumentCaptor<AppProvisioningDeliveryEntity> captor =
                ArgumentCaptor.forClass(AppProvisioningDeliveryEntity.class);
        verify(deliveryMapper, atLeastOnce()).insert(captor.capture());
        for (AppProvisioningDeliveryEntity written : captor.getAllValues()) {
            assertEquals(TENANT, written.getTenantId());
            assertEquals(APP_ID, written.getAppId());
            assertEquals(ProvisioningOperation.UPSERT.name(), written.getOperation());
            assertNull(written.getEventType(), "手工同步没有触发事件，event_type 必须是 NULL");
        }
    }

    // ============================== 夹具 ==============================

    private static Map<String, Object> provisioningConfig(String matchAttribute,
                                                          boolean deactivateOnSuspend,
                                                          boolean deleteOnRemove) {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put(ProvisioningConfig.ENDPOINT, "https://crm.example.com/scim/v2");
        config.put(ProvisioningConfig.MATCH_ATTRIBUTE, matchAttribute);
        config.put(ProvisioningConfig.DEACTIVATE_ON_SUSPEND, deactivateOnSuspend);
        config.put(ProvisioningConfig.DELETE_ON_REMOVE, deleteOnRemove);
        return config;
    }

    private static AppEntity app(Long tenantId, int provisioningEnabled, boolean withConfig) {
        return AppEntity.builder()
                .id(APP_ID)
                .tenantId(tenantId)
                .code("crm")
                .name("CRM")
                .status(AppService.STATUS_ACTIVE)
                .provisioningEnabled(provisioningEnabled)
                .provisioningConfig(withConfig ? "{\"endpoint\":\"https://crm.example.com/scim/v2\"}" : null)
                .build();
    }

    private static UserEntity user(Long tenantId) {
        UserEntity user = new UserEntity();
        user.setId(USER_ID);
        user.setTenantId(tenantId);
        user.setUuid("uuid-1");
        user.setUsername("zhangsan");
        user.setDisplayName("张三");
        user.setEmail("zhangsan@example.com");
        user.setStatus(UserStatusFlow.ACTIVE);
        return user;
    }

    private static AppProvisioningDeliveryEntity delivery(Long tenantId, String operation,
                                                          int attempts, String remoteId) {
        AppProvisioningDeliveryEntity delivery = new AppProvisioningDeliveryEntity();
        delivery.setId(1L);
        delivery.setTenantId(tenantId);
        delivery.setAppId(APP_ID);
        delivery.setUserId(USER_ID);
        delivery.setUsername("zhangsan");
        delivery.setOperation(operation);
        delivery.setMatchAttribute(ProvisioningConfig.MATCH_ATTRIBUTE_EXTERNAL_ID);
        delivery.setMatchValue("uuid-1");
        delivery.setStatus(AppProvisioningService.STATUS_FAILED);
        delivery.setAttempts(attempts);
        delivery.setRemoteId(remoteId);
        return delivery;
    }

    private AppProvisioningDeliveryEntity capturedInsert() {
        ArgumentCaptor<AppProvisioningDeliveryEntity> captor =
                ArgumentCaptor.forClass(AppProvisioningDeliveryEntity.class);
        verify(deliveryMapper, atLeastOnce()).insert(captor.capture());
        return captor.getValue();
    }

    /**
     * 最后一次 UPDATE 要写入的值。
     *
     * <p>直接比对 SQL 片段不稳定（列名、占位符顺序都会变），而 {@code set(column, value)} 的实参
     * 就是「这一列被改成了什么」，也是本辅助方法唯一关注的内容。</p>
     */
    @SuppressWarnings("unchecked")
    private List<Object> capturedUpdateValues() {
        ArgumentCaptor<LambdaUpdateWrapper<AppProvisioningDeliveryEntity>> captor =
                ArgumentCaptor.forClass(LambdaUpdateWrapper.class);
        verify(deliveryMapper, atLeastOnce()).update(any(), captor.capture());
        // 不能用 List.copyOf：set(field, null)（如清空 next_retry_at）会把 null 放进来
        return new ArrayList<>(captor.getValue().getParamNameValuePairs().values());
    }
}
