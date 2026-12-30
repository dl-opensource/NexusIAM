package com.nexusiam.webhook;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.common.event.IdentityEvent;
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
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Webhook 自身的两道限制：每分钟投递上限、目标出网白名单。
 *
 * <p>这两个字段在控制台可填、在库中有值，必须被实际读取：限流须拒绝超限投递，白名单须拒绝内网地址。
 * 白名单尤其关键：Webhook 的 URL 由租户自填，不设限等同于将服务端出网能力交给一段配置文本，
 * 指向 169.254.169.254 即可访问云元数据。</p>
 */
class WebhookDispatcherGuardTest {

    private static final Long TENANT = 7L;
    private static final Long WEBHOOK_ID = 42L;

    private WebhookMapper webhookMapper;
    private WebhookDeliveryMapper deliveryMapper;
    private WebhookService webhookService;
    private StringRedisTemplate redisTemplate;
    private ValueOperations<String, String> valueOperations;
    private WebhookDispatcher dispatcher;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, WebhookEntity.class);
        TableInfoHelper.initTableInfo(assistant, WebhookDeliveryEntity.class);
    }

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        webhookMapper = mock(WebhookMapper.class);
        deliveryMapper = mock(WebhookDeliveryMapper.class);
        webhookService = mock(WebhookService.class);
        redisTemplate = mock(StringRedisTemplate.class);
        valueOperations = mock(ValueOperations.class);
        when(redisTemplate.opsForValue()).thenReturn(valueOperations);
        dispatcher = new WebhookDispatcher(webhookMapper, deliveryMapper, webhookService,
                new WebhookProperties(), redisTemplate,
                new TransactionTemplate(mock(PlatformTransactionManager.class)));
    }

    // ============================== 每分钟投递上限 ==============================

    @Test
    @DisplayName("超过每分钟上限的投递被拦下：留一条 SKIPPED 记录，不出网")
    void deliveryOverPerMinuteLimitIsSkipped() {
        when(valueOperations.increment(any())).thenReturn(3L);
        when(webhookService.findSubscribers(TENANT, "user.created"))
                .thenReturn(List.of(webhook(2, null)));

        dispatcher.dispatch(event());

        ArgumentCaptor<WebhookDeliveryEntity> captor = ArgumentCaptor.forClass(WebhookDeliveryEntity.class);
        verify(deliveryMapper).insert(captor.capture());
        assertEquals("SKIPPED", captor.getValue().getStatus());
        assertNotNull(captor.getValue().getErrorMessage());
        assertTrue(captor.getValue().getErrorMessage().contains("每分钟投递上限"),
                captor.getValue().getErrorMessage());
        // 出网这一步根本不该发生：限流拦下就是拦下，不是「先发出去再记一笔」
        verify(webhookService, never()).decryptSecret(any());
    }

    @Test
    @DisplayName("没超上限时正常投递")
    void deliveryUnderLimitGoesThrough() {
        when(valueOperations.increment(any())).thenReturn(1L);
        when(webhookService.findSubscribers(TENANT, "user.created"))
                .thenReturn(List.of(webhook(60, null)));

        dispatcher.dispatch(event());

        ArgumentCaptor<WebhookDeliveryEntity> captor = ArgumentCaptor.forClass(WebhookDeliveryEntity.class);
        verify(deliveryMapper).insert(captor.capture());
        assertEquals("FAILED", captor.getValue().getStatus());
    }

    @Test
    @DisplayName("上限为 0 表示不限流：连计数器都不打")
    void zeroLimitMeansUnlimited() {
        when(webhookService.findSubscribers(TENANT, "user.created"))
                .thenReturn(List.of(webhook(0, null)));

        dispatcher.dispatch(event());

        verify(valueOperations, never()).increment(any());
    }

    @Test
    @DisplayName("Redis 挂掉时限流放行：Webhook 是尽力而为的集成通道，不该被 Redis 抖停")
    void redisFailureFailsOpen() {
        when(valueOperations.increment(any())).thenThrow(new IllegalStateException("redis down"));
        when(webhookService.findSubscribers(TENANT, "user.created"))
                .thenReturn(List.of(webhook(1, null)));

        dispatcher.dispatch(event());

        ArgumentCaptor<WebhookDeliveryEntity> captor = ArgumentCaptor.forClass(WebhookDeliveryEntity.class);
        verify(deliveryMapper).insert(captor.capture());
        assertEquals("FAILED", captor.getValue().getStatus());
    }

    // ============================== 出网白名单 ==============================

    @Test
    @DisplayName("目标 IP 不在白名单里：投递被拒并落一条失败记录")
    void targetOutsideAllowListIsRejected() {
        WebhookEntity webhook = webhook(0, "10.0.0.0/8");
        webhook.setUrl("http://127.0.0.1:1/hook");

        dispatcher.deliver(webhook, "evt-1", "user.created", Map.of("userId", 1L));

        ArgumentCaptor<WebhookDeliveryEntity> captor = ArgumentCaptor.forClass(WebhookDeliveryEntity.class);
        verify(deliveryMapper).insert(captor.capture());
        assertEquals("FAILED", captor.getValue().getStatus());
        assertTrue(captor.getValue().getErrorMessage().contains("白名单"),
                captor.getValue().getErrorMessage());
    }

    @Test
    @DisplayName("目标 IP 命中白名单：照常投递")
    void targetInsideAllowListIsAllowed() {
        WebhookEntity webhook = webhook(0, "127.0.0.1/32");
        webhook.setUrl("http://127.0.0.1:1/hook");

        dispatcher.deliver(webhook, "evt-1", "user.created", Map.of("userId", 1L));

        ArgumentCaptor<WebhookDeliveryEntity> captor = ArgumentCaptor.forClass(WebhookDeliveryEntity.class);
        verify(deliveryMapper).insert(captor.capture());
        // 白名单放行之后失败原因就不再是白名单
        String error = captor.getValue().getErrorMessage();
        assertTrue(error == null || !error.contains("白名单"), error);
    }

    @Test
    @DisplayName("白名单留空表示不限制")
    void blankAllowListMeansNoRestriction() {
        WebhookEntity webhook = webhook(0, "  ");
        webhook.setUrl("http://127.0.0.1:1/hook");

        dispatcher.deliver(webhook, "evt-1", "user.created", Map.of("userId", 1L));

        ArgumentCaptor<WebhookDeliveryEntity> captor = ArgumentCaptor.forClass(WebhookDeliveryEntity.class);
        verify(deliveryMapper).insert(captor.capture());
        String error = captor.getValue().getErrorMessage();
        assertTrue(error == null || !error.contains("白名单"), error);
    }

    // ============================== 夹具 ==============================

    /**
     * contentType 非法：{@code MediaType.parseMediaType} 在打开任何 socket 之前抛出异常，
     * 用例因此完全离线，不会连接 127.0.0.1。
     */
    private static WebhookEntity webhook(int rateLimitPerMinute, String ipAllowList) {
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
        webhook.setFailureCount(0);
        webhook.setRateLimitPerMinute(rateLimitPerMinute);
        webhook.setIpAllowList(ipAllowList);
        return webhook;
    }

    private static IdentityEvent event() {
        return IdentityEvent.of("user.created", TENANT);
    }
}
