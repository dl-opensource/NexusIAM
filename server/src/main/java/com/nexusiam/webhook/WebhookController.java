package com.nexusiam.webhook;

import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.webhook.entity.WebhookDeliveryEntity;
import com.nexusiam.webhook.entity.WebhookEntity;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@Tag(name = "Webhook", description = "事件订阅、投递记录、重放与签名校验")
@RestController
@RequestMapping("/api/v1/webhooks")
@RequiredArgsConstructor
public class WebhookController {

    private final WebhookService webhookService;
    private final WebhookDispatcher webhookDispatcher;

    @Data
    public static class TestEventRequest {
        private Map<String, Object> data;
    }

    @Data
    public static class VerifyRequest {
        @jakarta.validation.constraints.NotNull(message = "webhookId 不能为空")
        private Long webhookId;
        @NotBlank(message = "签名值不能为空")
        private String signature;
        @NotBlank(message = "eventId 不能为空")
        private String eventId;
        @NotBlank(message = "timestamp 不能为空")
        private String timestamp;
        @NotBlank(message = "body 不能为空")
        private String body;
        private String algorithm;
    }

    @Operation(summary = "分页查询订阅")
    @GetMapping
    public R<PageResult<Map<String, Object>>> page(@RequestParam(required = false) Boolean enabled,
                                                   PageQuery query) {
        return R.ok(webhookService.page(SecurityUtils.currentTenantId(), enabled, query));
    }

    @Operation(summary = "可订阅的事件类型")
    @GetMapping("/events")
    public R<List<String>> events() {
        return R.ok(webhookService.supportedEvents());
    }

    @Operation(summary = "订阅详情")
    @GetMapping("/{id}")
    public R<Map<String, Object>> get(@PathVariable Long id) {
        return R.ok(webhookService.toVo(webhookService.require(SecurityUtils.currentTenantId(), id)));
    }

    @Operation(summary = "新建/更新订阅")
    @PostMapping
    public R<Map<String, Object>> save(@Valid @RequestBody WebhookService.SaveRequest request) {
        WebhookEntity entity = webhookService.save(SecurityUtils.currentTenantId(), request);
        return R.ok(webhookService.toVo(entity));
    }

    @Operation(summary = "删除订阅")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        webhookService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }

    @Operation(summary = "启用/停用订阅", description = "启用会清零失败计数与自动停用标记")
    @PostMapping("/{id}/toggle")
    public R<Map<String, Object>> toggle(@PathVariable Long id, @RequestParam boolean enabled) {
        return R.ok(webhookService.toVo(
                webhookService.toggle(SecurityUtils.currentTenantId(), id, enabled)));
    }

    @Operation(summary = "重置签名密钥", description = "明文仅本次返回")
    @PostMapping("/{id}/rotate-secret")
    public R<String> rotateSecret(@PathVariable Long id) {
        return R.ok(webhookService.rotateSecret(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "发送测试事件")
    @PostMapping("/{id}/test")
    public R<WebhookDeliveryEntity> test(@PathVariable Long id,
                                         @RequestBody(required = false) TestEventRequest request) {
        return R.ok(webhookDispatcher.sendTestEvent(SecurityUtils.currentTenantId(), id,
                request == null ? null : request.getData()));
    }

    @Operation(summary = "投递记录")
    @GetMapping("/{id}/deliveries")
    public R<List<WebhookDeliveryEntity>> deliveries(@PathVariable Long id,
                                                     @RequestParam(required = false, defaultValue = "20") int limit) {
        return R.ok(webhookDispatcher.deliveries(SecurityUtils.currentTenantId(), id, limit));
    }

    @Operation(summary = "重放投递")
    @PostMapping("/deliveries/{deliveryId}/replay")
    public R<WebhookDeliveryEntity> replay(@PathVariable Long deliveryId) {
        WebhookDeliveryEntity origin = webhookDispatcher.requireDelivery(
                SecurityUtils.currentTenantId(), deliveryId);
        return R.ok(webhookDispatcher.replay(origin));
    }

    @Operation(summary = "校验签名", description = "签名原文为 eventId.timestamp.body")
    @PostMapping("/verify-signature")
    public R<Boolean> verify(@Valid @RequestBody VerifyRequest request) {
        WebhookEntity webhook = webhookService.require(SecurityUtils.currentTenantId(), request.getWebhookId());
        String algorithm = request.getAlgorithm() == null
                ? webhook.getSignatureAlgorithm() : request.getAlgorithm();
        return R.ok(WebhookSigner.verify(algorithm, webhookService.decryptSecret(webhook),
                request.getEventId(), request.getTimestamp(), request.getBody(), request.getSignature()));
    }
}
