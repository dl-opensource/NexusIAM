package com.nexusiam.webhook;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.webhook.entity.WebhookDeliveryEntity;
import com.nexusiam.webhook.entity.WebhookEntity;
import com.nexusiam.webhook.mapper.WebhookDeliveryMapper;
import com.nexusiam.webhook.mapper.WebhookMapper;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 测试事件与真实投递的隔离（纯 Mockito，无 Spring 上下文/DB/网络）。
 *
 * <p>模板中心的「测试发送」复用 {@code sendTestEvent}，其副作用范围因此是平台级：
 * 一次手工测试失败若累加 failure_count，会将尚差一次达到阈值的订阅置为 auto_disabled，
 * 使一次测试操作导致订阅停用；若写入 next_retry_at，调度器还会按指数退避
 * 将该测试事件反复重放给对端。本类同时固定正反两面：测试事件三项均不执行，真实投递三项均执行。</p>
 */
class WebhookDispatcherTestEventIsolationTest {

    private static final Long TENANT = 7L;
    private static final Long WEBHOOK_ID = 42L;

    private WebhookMapper webhookMapper;
    private WebhookDeliveryMapper deliveryMapper;
    private WebhookService webhookService;
    private WebhookDispatcher dispatcher;

    /** LambdaUpdateWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, WebhookEntity.class);
    }

    @BeforeEach
    void setUp() {
        webhookMapper = mock(WebhookMapper.class);
        deliveryMapper = mock(WebhookDeliveryMapper.class);
        webhookService = mock(WebhookService.class);
        // 使用真实 POJO 而非 mock：maxRetries/userAgent 的默认值即 yml 未配置该项时的行为，
        // mock 得到 maxRetries=0 时重试排期分支不会执行，用例通过也不构成证明
        dispatcher = new WebhookDispatcher(webhookMapper, deliveryMapper, webhookService,
                new WebhookProperties(), mock(StringRedisTemplate.class),
                new TransactionTemplate(mock(PlatformTransactionManager.class)));
        when(webhookService.require(TENANT, WEBHOOK_ID)).thenReturn(brokenWebhook());
    }

    // ============================== 测试事件：三样都不做 ==============================

    @Test
    @DisplayName("测试事件失败不排期重试：否则调度器会把一次手工点击反复重放给对端")
    void failedTestEventIsNeverQueuedForRetry() {
        WebhookDeliveryEntity delivery = dispatcher.sendTestEvent(TENANT, WEBHOOK_ID, Map.of("testSend", true));

        assertEquals("FAILED", delivery.getStatus());
        assertNull(delivery.getNextRetryAt());
        // 落库那一行才是 WebhookRetryScheduler 的扫描对象：它一旦带上 next_retry_at，
        // 这条手工测试就会被按指数退避反复重放给对端
        assertNull(capturedInsert().getNextRetryAt(), "测试事件被排进了重试队列");
    }

    @Test
    @DisplayName("测试事件失败不回写订阅状态：点一下测试不该把订阅推成自动停用")
    void failedTestEventDoesNotTouchSubscriptionState() {
        dispatcher.sendTestEvent(TENANT, WEBHOOK_ID, Map.of("testSend", true));

        verify(webhookMapper, never()).update(any(), any());
    }

    @Test
    @DisplayName("测试事件仍落一条投递记录，管理员能在投递历史里看到这次手工测试")
    void testEventIsStillRecorded() {
        dispatcher.sendTestEvent(TENANT, WEBHOOK_ID, Map.of("testSend", true));

        WebhookDeliveryEntity row = capturedInsert();
        assertEquals(TENANT, row.getTenantId());
        assertEquals(WEBHOOK_ID, row.getWebhookId());
        assertEquals("webhook.test", row.getEventType());
        assertEquals(Integer.valueOf(1), row.getDeliveryNo());
        assertNotNull(row.getErrorMessage());
        assertTrue(row.getRequestPayload().contains("testSend"));
    }

    // ============================== 真实投递：三样照做 ==============================

    @Test
    @DisplayName("同一次失败若是真实投递：照常排期重试并累加失败计数，隔离不是「什么都不做」")
    void realDeliveryStillRetriesAndCountsFailures() {
        WebhookDeliveryEntity delivery = dispatcher.deliver(brokenWebhook(), "evt-1", "user.created",
                Map.of("userId", 42L));

        assertEquals("FAILED", delivery.getStatus());
        assertNotNull(delivery.getNextRetryAt(), "真实投递失败必须能被调度器捡起来重放");
        ArgumentCaptor<LambdaUpdateWrapper<WebhookEntity>> captor = updateWrapperCaptor();
        verify(webhookMapper).update(any(), captor.capture());
        String set = captor.getValue().getSqlSet();
        assertTrue(set.contains("failure_count"), set);
        assertTrue(set.contains("auto_disabled"), "第 5 次失败已到阈值，自动停用必须生效");
    }

    // ============================== 夹具 ==============================

    /**
     * 一个必然投递失败的订阅：contentType 非法，{@code MediaType.parseMediaType} 在
     * {@code execute} 中、打开任何 socket 之前抛出异常，用例因此完全离线，不会连接 127.0.0.1。
     * failureCount 预置为 4、retryMax=5，即尚差一次达到阈值，用于检验测试事件是否将其置为停用。
     */
    private static WebhookEntity brokenWebhook() {
        WebhookEntity webhook = new WebhookEntity();
        webhook.setId(WEBHOOK_ID);
        webhook.setTenantId(TENANT);
        webhook.setName("下游工单系统");
        webhook.setUrl("http://127.0.0.1:1/hook");
        webhook.setEvents("*");
        webhook.setContentType("###");
        webhook.setIncludeDetail(1);
        webhook.setTimeoutMs(1000);
        webhook.setRetryMax(5);
        webhook.setRetryBackoffSeconds(30);
        webhook.setEnabled(1);
        webhook.setFailureCount(4);
        return webhook;
    }

    private WebhookDeliveryEntity capturedInsert() {
        ArgumentCaptor<WebhookDeliveryEntity> captor = ArgumentCaptor.forClass(WebhookDeliveryEntity.class);
        verify(deliveryMapper).insert(captor.capture());
        String error = captor.getValue().getErrorMessage();
        // 断言错误来自媒体类型解析而不是连接失败，等于自证「这一趟没有出网」
        assertFalse(error != null && error.contains("Connection refused"), error);
        return captor.getValue();
    }

    @SuppressWarnings("unchecked")
    private ArgumentCaptor<LambdaUpdateWrapper<WebhookEntity>> updateWrapperCaptor() {
        return ArgumentCaptor.forClass(LambdaUpdateWrapper.class);
    }
}
