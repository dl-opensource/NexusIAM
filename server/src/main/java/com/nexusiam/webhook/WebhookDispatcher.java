package com.nexusiam.webhook;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.retry.OutboundRetryPolicy;
import com.nexusiam.common.security.NoRedirectClientHttpRequestFactory;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sync.connector.OutboundRedirectRequestFactory;
import com.nexusiam.webhook.entity.WebhookDeliveryEntity;
import com.nexusiam.webhook.entity.WebhookEntity;
import com.nexusiam.webhook.mapper.WebhookDeliveryMapper;
import com.nexusiam.webhook.mapper.WebhookMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.client.RestClient;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Webhook 投递器：仅使用 Spring RestClient，投递记录落库，失败按指数退避重试，
 * 连续失败达到阈值自动停用订阅。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class WebhookDispatcher {

    public static final String HEADER_EVENT = "X-NexusIAM-Event";
    public static final String HEADER_DELIVERY = "X-NexusIAM-Delivery";
    public static final String HEADER_TIMESTAMP = "X-NexusIAM-Timestamp";

    private final WebhookMapper webhookMapper;
    private final WebhookDeliveryMapper deliveryMapper;
    private final WebhookService webhookService;
    private final WebhookProperties properties;
    private final StringRedisTemplate redisTemplate;
    private final TransactionTemplate transactionTemplate;

    /** 事件入口：找到所有订阅方并逐个投递。 */
    public void dispatch(IdentityEvent event) {
        Map<String, Object> body = event.toWebhookBody();
        List<WebhookEntity> subscribers = webhookService.findSubscribers(event.getTenantId(), event.getEventType());
        for (WebhookEntity webhook : subscribers) {
            if (!webhookService.matchesFilter(webhook.getFilterExpression(), body)) {
                recordSkipped(webhook, event.getEventId(), event.getEventType(), body, "过滤表达式未命中");
                continue;
            }
            if (overRateLimit(webhook)) {
                recordSkipped(webhook, event.getEventId(), event.getEventType(), body,
                        "超过每分钟投递上限（" + webhook.getRateLimitPerMinute() + "）");
                continue;
            }
            try {
                deliver(webhook, event.getEventId(), event.getEventType(), body);
            } catch (Exception e) {
                log.warn("webhook {} 投递异常: {}", webhook.getId(), e.getMessage());
            }
        }
    }

    /** 单次投递（首次投递 deliveryNo=1），返回投递记录。 */
    public WebhookDeliveryEntity deliver(WebhookEntity webhook, String eventId, String eventType,
                                         Map<String, Object> body) {
        int deliveryNo = deliveryMapper.maxDeliveryNo(webhook.getId(), eventId) + 1;
        return send(webhook, eventId, eventType, body, deliveryNo, null);
    }

    /** 重放已有投递记录：复用原始 payload 重新发送。控制台人工重推走该路径，原记录不变。 */
    public WebhookDeliveryEntity replay(WebhookDeliveryEntity origin) {
        return sendAgain(origin, null);
    }

    /**
     * 调度器重试：重放，并作废原记录（清空 {@code next_retry_at} 与 {@code locked_until}）。
     *
     * <p>作废必须与新记录落库<b>原子</b>完成，见 {@link #record}。认领采用租约而不是
     * 清空 next_retry_at，因此原记录在租约到期后会重新可见：只插入新行而不作废旧行，
     * 同一份 payload 会被发送第二次。</p>
     */
    public WebhookDeliveryEntity retry(WebhookDeliveryEntity origin) {
        return sendAgain(origin, origin);
    }

    private WebhookDeliveryEntity sendAgain(WebhookDeliveryEntity origin, WebhookDeliveryEntity superseded) {
        WebhookEntity webhook = webhookMapper.selectById(origin.getWebhookId());
        if (webhook == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "Webhook 订阅不存在");
        }
        Map<String, Object> body = JsonUtils.toMap(origin.getRequestPayload());
        int deliveryNo = deliveryMapper.maxDeliveryNo(webhook.getId(), origin.getEventId()) + 1;
        return send(webhook, origin.getEventId(), origin.getEventType(),
                body == null ? new LinkedHashMap<>() : body, deliveryNo, superseded);
    }

    /**
     * 测试事件投递，不影响订阅的失败计数与自动停用，也不进重试队列。
     *
     * <p>这三件事必须一起排除：一次手工测试失败若累加 failure_count，就能把本来还差一次到阈值的
     * 订阅直接推成 auto_disabled —— 「点一下测试」变成了停服操作；若写下 next_retry_at，
     * 调度器还会把这条测试事件按指数退避反复重放给对端。</p>
     */
    public WebhookDeliveryEntity sendTestEvent(Long tenantId, Long webhookId, Map<String, Object> data) {
        WebhookEntity webhook = webhookService.require(tenantId, webhookId);
        String eventId = CodecUtils.uuid();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("eventId", eventId);
        body.put("eventType", "webhook.test");
        body.put("tenantId", tenantId);
        body.put("occurredAt", LocalDateTime.now().toString());
        body.put("data", data == null ? Map.of("message", "这是一条来自 NexusIAM 的 Webhook 测试事件") : data);
        String payload = payloadOf(webhook, body);
        String timestamp = String.valueOf(Instant.now().toEpochMilli());
        String deliveryId = CodecUtils.uuid();
        Map<String, String> headers = headersOf(webhook, payload, "webhook.test", deliveryId, timestamp);
        long start = System.currentTimeMillis();
        try {
            ResponseResult result = execute(webhook, payload, headers);
            return record(webhook, eventId, "webhook.test", 1, payload, headers, result, start, null, false, null);
        } catch (Exception e) {
            return record(webhook, eventId, "webhook.test", 1, payload, headers, null, start, e.getMessage(), false, null);
        }
    }

    // ============================== 内部实现 ==============================

    private WebhookDeliveryEntity send(WebhookEntity webhook, String eventId, String eventType,
                                       Map<String, Object> body, int deliveryNo,
                                       WebhookDeliveryEntity superseded) {
        String payload = payloadOf(webhook, body);
        String timestamp = String.valueOf(Instant.now().toEpochMilli());
        String deliveryId = CodecUtils.uuid();
        Map<String, String> headers = headersOf(webhook, payload, eventType, deliveryId, timestamp);
        long start = System.currentTimeMillis();
        try {
            ResponseResult result = execute(webhook, payload, headers);
            return record(webhook, eventId, eventType, deliveryNo, payload, headers, result, start, null, true, superseded);
        } catch (Exception e) {
            return record(webhook, eventId, eventType, deliveryNo, payload, headers, null, start, e.getMessage(), true, superseded);
        }
    }

    private ResponseResult execute(WebhookEntity webhook, String payload, Map<String, String> headers) {
        assertEgressAllowed(webhook, webhook.getUrl());
        NoRedirectClientHttpRequestFactory factory = new NoRedirectClientHttpRequestFactory();
        int timeout = webhook.getTimeoutMs() == null ? properties.getTimeoutMs() : webhook.getTimeoutMs();
        factory.setConnectTimeout(Duration.ofMillis(Math.min(timeout, 10000)));
        factory.setReadTimeout(Duration.ofMillis(timeout));
        // 请求体先缓冲住，重定向时才能原样重放到下一跳（307/308 要求带着同一个 body）
        factory.setOutputStreaming(false);
        // 关掉 JDK 自动跳转后自己逐跳跟随，每一跳都重跑出网白名单：上游回一条指向内网 / 云元数据的
        // Location 时，那一跳和入口过同一道闸，跨源还会剥掉凭据头。与同步链路复用同一份跳转规则。
        ClientHttpRequestFactory transport = new OutboundRedirectRequestFactory(factory,
                url -> assertEgressAllowed(webhook, url));
        RestClient client = RestClient.builder().requestFactory(transport).build();
        String method = webhook.getHttpMethod() == null ? "POST" : webhook.getHttpMethod().toUpperCase();
        RestClient.RequestBodySpec spec = client.method(org.springframework.http.HttpMethod.valueOf(method))
                .uri(webhook.getUrl())
                .contentType(MediaType.parseMediaType(
                        webhook.getContentType() == null ? "application/json" : webhook.getContentType()));
        headers.forEach(spec::header);
        try {
            org.springframework.http.ResponseEntity<String> response = spec.body(payload)
                    .retrieve()
                    .toEntity(String.class);
            return new ResponseResult(response.getStatusCode().value(), response.getBody());
        } catch (org.springframework.web.client.RestClientResponseException e) {
            return new ResponseResult(e.getStatusCode().value(), e.getResponseBodyAsString());
        }
    }

    private record ResponseResult(int status, String body) {
    }

    /**
     * 每分钟投递上限（0 = 不限）。固定窗口，键按订阅 id + 分钟切分。
     *
     * <p>Redis 不可用时放行：Webhook 是尽力而为的集成通道，Redis 抖一下不该让所有订阅停摆；
     * 真要挡滥用，订阅自身的连续失败自动停用还在那道闸上。</p>
     */
    private boolean overRateLimit(WebhookEntity webhook) {
        Integer configured = webhook.getRateLimitPerMinute();
        int limit = configured == null ? 0 : configured;
        if (limit <= 0) {
            return false;
        }
        String key = "nexusiam:webhook:rate:" + webhook.getId() + ":" + (System.currentTimeMillis() / 60_000L);
        try {
            Long count = redisTemplate.opsForValue().increment(key);
            if (count != null && count == 1L) {
                redisTemplate.expire(key, Duration.ofSeconds(120));
            }
            return count != null && count > limit;
        } catch (Exception e) {
            log.warn("webhook {} 限流计数失败，本次放行: {}", webhook.getId(), e.getMessage());
            return false;
        }
    }

    /**
     * 出网白名单：目标地址解析出的 IP 必须落在名单里，否则拒绝这次投递。
     *
     * <p>Webhook 的 URL 是租户自己填的，不设限就等于把服务端的出网能力交给一段配置文本：
     * 指向 {@code 169.254.169.254} 就能打到云元数据，指向内网地址就是一台内网探测器。
     * 名单留空表示不限制（与 API Key 的 IP 白名单同一口径）。</p>
     *
     * <p>名单按「解析出的地址里有一个命中即放行」判定：DNS 多 A 记录时，
     * 对端只要有一个地址在名单内就算合规。</p>
     *
     * <p>{@code url} 由调用方传入而不是固定取 {@code webhook.getUrl()}：入口判一次，
     * 跟随重定向时每一跳再判一次，否则一条指向白名单外地址的 {@code Location} 就能绕过这道闸。</p>
     */
    private void assertEgressAllowed(WebhookEntity webhook, String url) {
        String allowList = webhook.getIpAllowList();
        if (allowList == null || allowList.isBlank()) {
            return;
        }
        String host = hostOf(url);
        if (host == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Webhook 地址不合法: " + url);
        }
        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(host);
        } catch (UnknownHostException e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Webhook 目标域名解析失败: " + host);
        }
        String cidrs = String.join(",", allowList.split("[,\\s;]+"));
        for (InetAddress address : addresses) {
            if (IpUtils.matchesAny(address.getHostAddress(), cidrs)) {
                return;
            }
        }
        throw new BizException(ErrorCode.FORBIDDEN,
                "目标地址 " + host + " 不在 Webhook 出网白名单内");
    }

    /** 取 URL 里的主机名；不是合法 URL 时返回 null。 */
    private static String hostOf(String url) {
        if (url == null || url.isBlank()) {
            return null;
        }
        try {
            return URI.create(url.trim()).getHost();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private String payloadOf(WebhookEntity webhook, Map<String, Object> body) {
        Map<String, Object> payload = new LinkedHashMap<>(body);
        if (webhook.getIncludeDetail() != null && webhook.getIncludeDetail() == 0) {
            payload.remove("data");
        }
        return JsonUtils.toJson(payload);
    }

    private Map<String, String> headersOf(WebhookEntity webhook, String payload, String eventType,
                                          String deliveryId, String timestamp) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put(HEADER_EVENT, eventType);
        headers.put(HEADER_DELIVERY, deliveryId);
        headers.put(HEADER_TIMESTAMP, timestamp);
        headers.put("User-Agent", properties.getUserAgent());
        String eventId = eventIdOf(payload);
        String secret = webhookService.decryptSecret(webhook);
        if (secret != null && !secret.isBlank()) {
            String header = webhook.getSignatureHeader() == null || webhook.getSignatureHeader().isBlank()
                    ? "X-NexusIAM-Signature" : webhook.getSignatureHeader();
            headers.put(header, WebhookSigner.sign(webhook.getSignatureAlgorithm(), secret,
                    eventId, timestamp, payload));
        }
        if (webhook.getHeaders() != null && !webhook.getHeaders().isBlank()) {
            Map<String, Object> custom = JsonUtils.toMap(webhook.getHeaders());
            if (custom != null) {
                custom.forEach((k, v) -> headers.put(k, String.valueOf(v)));
            }
        }
        return headers;
    }

    private String eventIdOf(String payload) {
        Map<String, Object> map = JsonUtils.toMap(payload);
        Object value = map == null ? null : map.get("eventId");
        return value == null ? "" : String.valueOf(value);
    }

    /**
     * 落一条投递记录。{@code superseded} 非空时（调度器重试）与作废原记录同事务提交。
     *
     * <p>使用行内 {@link TransactionTemplate} 而非在本方法上加 {@code @Transactional} 的原因：
     * 本方法是私有方法，Spring AOP 无法代理；而将事务提到 {@code send} 上会把出站 HTTP 一并纳入，
     * 一次读超时即占用连接十余秒。因此事务只包裹这一对写库动作。</p>
     */
    private WebhookDeliveryEntity record(WebhookEntity webhook, String eventId, String eventType, int deliveryNo,
                                         String payload, Map<String, String> headers,
                                         ResponseResult result, long start, String errorMessage,
                                         boolean liveTraffic, WebhookDeliveryEntity superseded) {
        long duration = System.currentTimeMillis() - start;
        boolean success = result != null && result.status() >= 200 && result.status() < 300;
        WebhookDeliveryEntity delivery = new WebhookDeliveryEntity();
        delivery.setTenantId(webhook.getTenantId());
        delivery.setWebhookId(webhook.getId());
        delivery.setEventId(eventId);
        delivery.setEventType(eventType);
        delivery.setDeliveryNo(deliveryNo);
        delivery.setRequestPayload(payload);
        delivery.setRequestHeaders(JsonUtils.toJson(headers));
        delivery.setResponseStatus(result == null ? null : result.status());
        delivery.setResponseBody(truncate(result == null ? null : result.body(), 60000));
        delivery.setSignature(headers.get(webhook.getSignatureHeader() == null
                ? "X-NexusIAM-Signature" : webhook.getSignatureHeader()));
        delivery.setStatus(success ? "SUCCESS" : "FAILED");
        delivery.setErrorMessage(truncate(errorMessage, 1000));
        delivery.setDurationMs((int) duration);
        if (!success && liveTraffic) {
            int retryMax = webhook.getRetryMax() == null ? properties.getMaxRetries() : webhook.getRetryMax();
            if (deliveryNo <= retryMax) {
                int backoff = webhook.getRetryBackoffSeconds() == null ? 30 : webhook.getRetryBackoffSeconds();
                delivery.setNextRetryAt(LocalDateTime.now()
                        .plusSeconds(OutboundRetryPolicy.backoffSeconds(deliveryNo, backoff)));
            } else {
                // 用尽重试次数就明确置 DEAD。留在 FAILED 且 next_retry_at 为空，台账上与
                // 「等着被领」的行长得一样，运维分不出哪条还在队列里、哪条已经放弃。
                delivery.setStatus("DEAD");
            }
        }
        if (superseded == null) {
            deliveryMapper.insert(delivery);
        } else {
            transactionTemplate.executeWithoutResult(status -> {
                deliveryMapper.insert(delivery);
                deliveryMapper.update(null, new LambdaUpdateWrapper<WebhookDeliveryEntity>()
                        .eq(WebhookDeliveryEntity::getId, superseded.getId())
                        .set(WebhookDeliveryEntity::getNextRetryAt, null)
                        .set(WebhookDeliveryEntity::getLockedUntil, null));
            });
        }
        if (liveTraffic) {
            updateWebhookState(webhook, success, deliveryNo);
        }
        return delivery;
    }

    private void recordSkipped(WebhookEntity webhook, String eventId, String eventType,
                               Map<String, Object> body, String reason) {
        WebhookDeliveryEntity delivery = new WebhookDeliveryEntity();
        delivery.setTenantId(webhook.getTenantId());
        delivery.setWebhookId(webhook.getId());
        delivery.setEventId(eventId);
        delivery.setEventType(eventType);
        delivery.setDeliveryNo(1);
        delivery.setRequestPayload(JsonUtils.toJson(body));
        delivery.setStatus("SKIPPED");
        delivery.setErrorMessage(reason);
        delivery.setDurationMs(0);
        deliveryMapper.insert(delivery);
    }

    /** 回写订阅状态：成功清零失败计数；失败累加，达到阈值自动停用。 */
    private void updateWebhookState(WebhookEntity webhook, boolean success, int deliveryNo) {
        LambdaUpdateWrapper<WebhookEntity> update = new LambdaUpdateWrapper<WebhookEntity>()
                .eq(WebhookEntity::getId, webhook.getId())
                .set(WebhookEntity::getLastDeliveryAt, LocalDateTime.now())
                .set(WebhookEntity::getLastDeliveryStatus, success ? "SUCCESS" : "FAILED");
        if (success) {
            update.set(WebhookEntity::getFailureCount, 0);
        } else {
            int failureCount = (webhook.getFailureCount() == null ? 0 : webhook.getFailureCount()) + 1;
            int retryMax = webhook.getRetryMax() == null ? properties.getMaxRetries() : webhook.getRetryMax();
            update.set(WebhookEntity::getFailureCount, failureCount);
            if (deliveryNo > retryMax || failureCount >= Math.max(retryMax, 1)) {
                update.set(WebhookEntity::getEnabled, 0)
                        .set(WebhookEntity::getAutoDisabled, 1);
                log.warn("webhook {} 连续失败 {} 次，已自动停用", webhook.getId(), failureCount);
            }
        }
        webhookMapper.update(null, update);
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }

    // ============================== 查询 ==============================

    public List<WebhookDeliveryEntity> deliveries(Long tenantId, Long webhookId, int limit) {
        webhookService.require(tenantId, webhookId);
        return deliveryMapper.selectList(new LambdaQueryWrapper<WebhookDeliveryEntity>()
                .eq(WebhookDeliveryEntity::getWebhookId, webhookId)
                .orderByDesc(WebhookDeliveryEntity::getId)
                .last("LIMIT " + Math.min(Math.max(limit, 1), 200)));
    }

    public WebhookDeliveryEntity requireDelivery(Long tenantId, Long deliveryId) {
        WebhookDeliveryEntity delivery = deliveryMapper.selectById(deliveryId);
        if (delivery == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "投递记录不存在");
        }
        webhookService.require(tenantId, delivery.getWebhookId());
        return delivery;
    }

    /** 待重试记录（调度器使用）。 */
    public List<WebhookDeliveryEntity> retryable(int limit) {
        return deliveryMapper.selectRetryable(LocalDateTime.now(), limit);
    }

    public List<WebhookEntity> enabledWebhooks(Long tenantId) {
        List<WebhookEntity> result = new ArrayList<>();
        webhookMapper.selectList(new LambdaQueryWrapper<WebhookEntity>()
                        .eq(WebhookEntity::getEnabled, 1)
                        .eq(tenantId != null, WebhookEntity::getTenantId, tenantId))
                .forEach(result::add);
        return result;
    }
}
