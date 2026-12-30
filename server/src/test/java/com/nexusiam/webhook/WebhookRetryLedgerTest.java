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
import org.mockito.InOrder;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 重试台账的三条口径（纯 Mockito，无 Spring 上下文/DB/网络）：作废与落库原子、用尽即 DEAD、退避封顶。
 *
 * <p>认领采用租约后，原记录在租约到期时会重新可见。因此「插入新行」与「作废旧行」之间
 * 存在重复投递窗口：只插入而不作废，同一份 payload 会被发送第二次。本类固定这一对
 * 写库动作由同一个事务包裹。</p>
 */
class WebhookRetryLedgerTest {

    private static final Long TENANT = 7L;
    private static final Long WEBHOOK_ID = 42L;
    private static final Long ORIGIN_ID = 9001L;

    private WebhookMapper webhookMapper;
    private WebhookDeliveryMapper deliveryMapper;
    private WebhookService webhookService;
    private PlatformTransactionManager transactionManager;
    private WebhookDispatcher dispatcher;

    /** LambdaUpdateWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, WebhookEntity.class);
        TableInfoHelper.initTableInfo(assistant, WebhookDeliveryEntity.class);
    }

    @BeforeEach
    void setUp() {
        webhookMapper = mock(WebhookMapper.class);
        deliveryMapper = mock(WebhookDeliveryMapper.class);
        webhookService = mock(WebhookService.class);
        transactionManager = mock(PlatformTransactionManager.class);
        // 使用真实 TransactionTemplate：回调会被执行，因此两条写库均位于事务边界之内是可验证的。
        // 换成 mock(TransactionTemplate.class) 时回调不会执行，用例通过也不构成证明。
        dispatcher = new WebhookDispatcher(webhookMapper, deliveryMapper, webhookService,
                new WebhookProperties(), mock(StringRedisTemplate.class),
                new TransactionTemplate(transactionManager));
    }

    @Test
    @DisplayName("调度器重试：作废原记录与插入新记录在同一个事务中，否则租约到期会重复投递")
    void retryRetiresOriginInTheSameTransactionAsTheNewRow() {
        stubWebhook(5, 30);
        when(deliveryMapper.maxDeliveryNo(anyLong(), anyString())).thenReturn(1);

        dispatcher.retry(origin());

        InOrder order = inOrder(transactionManager, deliveryMapper);
        order.verify(transactionManager).getTransaction(any());
        order.verify(deliveryMapper).insert(any(WebhookDeliveryEntity.class));
        order.verify(deliveryMapper).update(any(), any());
        order.verify(transactionManager).commit(any());

        String set = capturedRetire().getSqlSet();
        assertTrue(set.contains("next_retry_at"), "未清除 next_retry_at，该行仍会被扫描到：" + set);
        assertTrue(set.contains("locked_until"), "未清除租约，该行在租约内仍表现为正在投递：" + set);
    }

    @Test
    @DisplayName("控制台人工重推：只追加一条新记录，原记录不变，且不开启事务")
    void manualReplayAppendsWithoutRetiringTheOrigin() {
        stubWebhook(5, 30);
        when(deliveryMapper.maxDeliveryNo(anyLong(), anyString())).thenReturn(1);

        dispatcher.replay(origin());

        verify(deliveryMapper).insert(any(WebhookDeliveryEntity.class));
        verify(deliveryMapper, never()).update(any(), any());
        verify(transactionManager, never()).getTransaction(any());
    }

    @Test
    @DisplayName("用尽重试次数：明确置 DEAD 而不是留在 FAILED，运维才分得清哪条已放弃")
    void exhaustedAttemptsAreMarkedDead() {
        stubWebhook(5, 30);
        when(deliveryMapper.maxDeliveryNo(anyLong(), anyString())).thenReturn(5);

        WebhookDeliveryEntity attempt = dispatcher.retry(origin());

        assertEquals("DEAD", attempt.getStatus());
        assertEquals(Integer.valueOf(6), attempt.getDeliveryNo());
        assertNull(attempt.getNextRetryAt(), "DEAD 行不该再带重试排期");
    }

    @Test
    @DisplayName("退避 1 小时封顶：第 9 次的 30×2^8=7680 秒会被压到 3600，而不是把订阅晾两天")
    void backoffIsCappedAtOneHour() {
        stubWebhook(20, 30);
        when(deliveryMapper.maxDeliveryNo(anyLong(), anyString())).thenReturn(8);
        LocalDateTime before = LocalDateTime.now();

        WebhookDeliveryEntity attempt = dispatcher.retry(origin());

        assertEquals("FAILED", attempt.getStatus());
        assertNotNull(attempt.getNextRetryAt());
        assertTrue(attempt.getNextRetryAt().isBefore(before.plusSeconds(3601)),
                "退避没有封顶：" + attempt.getNextRetryAt());
        assertTrue(attempt.getNextRetryAt().isAfter(before.plusSeconds(3500)),
                "封顶不该把这一轮的退避缩短：" + attempt.getNextRetryAt());
    }

    // ============================== 夹具 ==============================

    /**
     * contentType 非法 → {@code MediaType.parseMediaType} 在 {@code execute} 中、打开任何 socket
     * 之前抛出异常，用例因此完全离线。
     */
    private void stubWebhook(int retryMax, int backoffSeconds) {
        WebhookEntity webhook = new WebhookEntity();
        webhook.setId(WEBHOOK_ID);
        webhook.setTenantId(TENANT);
        webhook.setName("下游工单系统");
        webhook.setUrl("http://127.0.0.1:1/hook");
        webhook.setEvents("*");
        webhook.setContentType("###");
        webhook.setIncludeDetail(1);
        webhook.setTimeoutMs(1000);
        webhook.setRetryMax(retryMax);
        webhook.setRetryBackoffSeconds(backoffSeconds);
        webhook.setEnabled(1);
        webhook.setFailureCount(0);
        when(webhookMapper.selectById(WEBHOOK_ID)).thenReturn(webhook);
    }

    private static WebhookDeliveryEntity origin() {
        WebhookDeliveryEntity delivery = new WebhookDeliveryEntity();
        delivery.setId(ORIGIN_ID);
        delivery.setTenantId(TENANT);
        delivery.setWebhookId(WEBHOOK_ID);
        delivery.setEventId("evt-1");
        delivery.setEventType("user.created");
        delivery.setDeliveryNo(1);
        delivery.setStatus("FAILED");
        delivery.setRequestPayload("{\"eventId\":\"evt-1\",\"userId\":42}");
        delivery.setNextRetryAt(LocalDateTime.now().minusMinutes(1));
        delivery.setLockedUntil(LocalDateTime.now().plusMinutes(2));
        return delivery;
    }

    @SuppressWarnings("unchecked")
    private LambdaUpdateWrapper<WebhookDeliveryEntity> capturedRetire() {
        ArgumentCaptor<LambdaUpdateWrapper<WebhookDeliveryEntity>> captor =
                ArgumentCaptor.forClass(LambdaUpdateWrapper.class);
        verify(deliveryMapper).update(any(), captor.capture());
        return captor.getValue();
    }
}