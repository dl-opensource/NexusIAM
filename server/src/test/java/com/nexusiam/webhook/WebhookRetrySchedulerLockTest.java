package com.nexusiam.webhook;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.session.impl.RedisLockSupport;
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
import org.springframework.scheduling.annotation.Scheduled;

import java.lang.reflect.Method;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 失败投递重放的多节点互斥，以及仅靠锁不足、还需一条认领用的条件更新（纯 Mockito，无 Spring 上下文/DB/网络）。
 *
 * <p>锁只保证同一时刻只有一个节点进入本轮扫描，无法阻止<b>锁过期之后</b>的重叠：
 * 单轮最多 50 条，每条出站的最坏耗时是 connectTimeout + readTimeout（默认各 10 秒），
 * 整轮全部超时即超过 16 分钟，任何合理的 TTL 都会被越过。越过后第二个节点会读到同一批
 * 仍然可见的记录，将同一事件再次发送给对端，
 * 并使 {@code failure_count} 多加一次、提前将订阅置为 auto_disabled。</p>
 *
 * <p>因此本类固定的是认领这一层：出站之前先执行一条带 {@code status='FAILED'}、
 * {@code next_retry_at IS NOT NULL} 与租约可见性的条件更新，将 {@code locked_until} 推到未来；
 * 命中 0 行表示该行已被其它节点领取。</p>
 */
class WebhookRetrySchedulerLockTest {

    private static final String EXPECTED_LOCK = "webhook:retry-dispatch";
    private static final Long DELIVERY_ID = 9001L;
    private static final Long WEBHOOK_ID = 42L;

    private WebhookDispatcher webhookDispatcher;
    private WebhookMapper webhookMapper;
    private WebhookDeliveryMapper deliveryMapper;
    private RedisLockSupport lockSupport;
    private WebhookRetryScheduler scheduler;

    /** LambdaUpdateWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, WebhookDeliveryEntity.class);
    }

    @BeforeEach
    void setUp() {
        webhookDispatcher = mock(WebhookDispatcher.class);
        webhookMapper = mock(WebhookMapper.class);
        deliveryMapper = mock(WebhookDeliveryMapper.class);
        lockSupport = mock(RedisLockSupport.class);
        scheduler = new WebhookRetryScheduler(webhookDispatcher, webhookMapper, deliveryMapper,
                new WebhookProperties(), lockSupport);
    }

    // ============================== 锁 ==============================

    @Test
    @DisplayName("取得锁：照常扫描并重放")
    void retryRunsWhenLockIsAcquired() {
        grantLock();
        stubOneRetryableDelivery();
        when(deliveryMapper.update(any(), any())).thenReturn(1);
        when(webhookMapper.selectById(any(Long.class))).thenReturn(enabledWebhook());

        scheduler.retryFailed();

        verify(webhookDispatcher).retryable(50);
        verify(webhookDispatcher).retry(any(WebhookDeliveryEntity.class));
    }

    @Test
    @DisplayName("未取得锁：不执行扫描，一条也不发送给对端")
    void retryIsSkippedWhenAnotherNodeHoldsTheLock() {
        scheduler.retryFailed();

        verify(webhookDispatcher, never()).retryable(anyInt());
        verify(webhookDispatcher, never()).retry(any(WebhookDeliveryEntity.class));
        verify(deliveryMapper, never()).update(any(), any());
    }

    @Test
    @DisplayName("锁名固定为 webhook:retry-dispatch，TTL 不短于一轮重放的常见耗时")
    void lockNameAndTtlAreTheIntendedOnes() {
        scheduler.retryFailed();

        ArgumentCaptor<String> name = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Duration> ttl = ArgumentCaptor.forClass(Duration.class);
        verify(lockSupport).runWithLock(name.capture(), ttl.capture(), any(Runnable.class));
        assertEquals(EXPECTED_LOCK, name.getValue());
        assertTrue(ttl.getValue().toMinutes() >= 10,
                "50 条 × 默认 10 秒出站超时，TTL 太短会让锁在重放途中就过期：" + ttl.getValue());
    }

    @Test
    @DisplayName("扫描间隔走 ${属性:默认值} 占位，运维改配置即可调频，不用重新构建")
    void scheduleIsRetunableWithoutRebuild() throws Exception {
        Method method = WebhookRetryScheduler.class.getDeclaredMethod("retryFailed");
        Scheduled scheduled = method.getAnnotation(Scheduled.class);

        assertEquals("${nexusiam.webhook.retry-scan-ms:30000}", scheduled.fixedDelayString());
        assertEquals("${nexusiam.webhook.retry-initial-delay-ms:30000}", scheduled.initialDelayString());
    }

    // ============================== 领取：锁无法覆盖的一层 ==============================

    @Test
    @DisplayName("领取必须发生在出站之前：否则锁过期后两个节点会将同一行都发给对端")
    void claimPrecedesOutboundReplay() {
        grantLock();
        stubOneRetryableDelivery();
        when(deliveryMapper.update(any(), any())).thenReturn(1);
        when(webhookMapper.selectById(any(Long.class))).thenReturn(enabledWebhook());

        scheduler.retryFailed();

        InOrder order = inOrder(deliveryMapper, webhookDispatcher);
        order.verify(deliveryMapper).update(any(), any());
        order.verify(webhookDispatcher).retry(any(WebhookDeliveryEntity.class));
    }

    @Test
    @DisplayName("领取命中 0 行（已被别的节点领走）：这一行绝不再重放")
    void rowIsNotReplayedWhenTheClaimMatchesZeroRows() {
        grantLock();
        stubOneRetryableDelivery();
        when(deliveryMapper.update(any(), any())).thenReturn(0);

        scheduler.retryFailed();

        verify(webhookDispatcher, never()).retry(any(WebhookDeliveryEntity.class));
        verify(webhookMapper, never()).selectById(any(Long.class));
    }

    @Test
    @DisplayName("认领是条件更新：WHERE 带 status、next_retry_at IS NOT NULL 与租约可见性，SET 只推 locked_until")
    void claimIsAConditionalUpdateNotABlindOne() {
        grantLock();
        stubOneRetryableDelivery();
        when(deliveryMapper.update(any(), any())).thenReturn(1);
        when(webhookMapper.selectById(any(Long.class))).thenReturn(enabledWebhook());

        scheduler.retryFailed();

        LambdaUpdateWrapper<WebhookDeliveryEntity> claim = capturedUpdate();
        String where = claim.getSqlSegment();
        assertTrue(where.contains("status"), "缺少 status 条件，人工重放过的记录会被再次领走：" + where);
        assertTrue(where.contains("IS NOT NULL"), "缺少 next_retry_at IS NOT NULL，已作废的记录会被再次领取：" + where);
        assertTrue(where.contains("locked_until"), "缺少租约可见性条件，其它节点正在发送的行会被再次领取：" + where);
        String set = claim.getSqlSet();
        assertTrue(set.contains("locked_until"), "认领就是把租约推到未来，SET 里没有它就什么都没领：" + set);
        assertFalse(set.contains("next_retry_at"),
                "认领阶段不能清 next_retry_at：清了之后进程被杀，这一行的重试就永久消失：" + set);
        assertFalse(set.contains("status"), "认领阶段不该动 status，否则这一行会提前从投递历史里改掉状态：" + set);
    }

    @Test
    @DisplayName("订阅已停用时仍标记 SKIPPED：加锁与领取不影响该既有行为")
    void disabledSubscriptionIsStillMarkedSkipped() {
        grantLock();
        stubOneRetryableDelivery();
        when(deliveryMapper.update(any(), any())).thenReturn(1);
        WebhookEntity disabled = enabledWebhook();
        disabled.setEnabled(0);
        when(webhookMapper.selectById(any(Long.class))).thenReturn(disabled);

        scheduler.retryFailed();

        verify(webhookDispatcher, never()).retry(any(WebhookDeliveryEntity.class));
        ArgumentCaptor<LambdaUpdateWrapper<WebhookDeliveryEntity>> captor = updateCaptor();
        verify(deliveryMapper, times(2)).update(any(), captor.capture());
        String skipped = captor.getAllValues().get(1).getSqlSet();
        assertTrue(skipped.contains("status"), "第二条更新才是标记 SKIPPED 的那条：" + skipped);
        assertTrue(skipped.contains("error_message"), skipped);
    }

    // ============================== 夹具 ==============================

    /** 使锁获取成功：实际执行 Runnable，否则用例通过也不能证明本轮扫描会执行。 */
    private void grantLock() {
        when(lockSupport.runWithLock(anyString(), any(Duration.class), any(Runnable.class)))
                .thenAnswer(invocation -> {
                    ((Runnable) invocation.getArgument(2)).run();
                    return true;
                });
    }

    private void stubOneRetryableDelivery() {
        when(webhookDispatcher.retryable(anyInt())).thenReturn(List.of(retryableDelivery()));
    }

    private static WebhookDeliveryEntity retryableDelivery() {
        WebhookDeliveryEntity delivery = new WebhookDeliveryEntity();
        delivery.setId(DELIVERY_ID);
        delivery.setTenantId(7L);
        delivery.setWebhookId(WEBHOOK_ID);
        delivery.setEventId("evt-1");
        delivery.setEventType("user.created");
        delivery.setDeliveryNo(1);
        delivery.setStatus("FAILED");
        delivery.setNextRetryAt(LocalDateTime.now().minusMinutes(1));
        return delivery;
    }

    private static WebhookEntity enabledWebhook() {
        WebhookEntity webhook = new WebhookEntity();
        webhook.setId(WEBHOOK_ID);
        webhook.setTenantId(7L);
        webhook.setEnabled(1);
        return webhook;
    }

    private LambdaUpdateWrapper<WebhookDeliveryEntity> capturedUpdate() {
        ArgumentCaptor<LambdaUpdateWrapper<WebhookDeliveryEntity>> captor = updateCaptor();
        verify(deliveryMapper).update(any(), captor.capture());
        return captor.getValue();
    }

    @SuppressWarnings("unchecked")
    private static ArgumentCaptor<LambdaUpdateWrapper<WebhookDeliveryEntity>> updateCaptor() {
        return ArgumentCaptor.forClass(LambdaUpdateWrapper.class);
    }
}
