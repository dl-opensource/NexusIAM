package com.nexusiam.webhook;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.webhook.entity.WebhookEntity;
import com.nexusiam.webhook.mapper.WebhookMapper;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Webhook 订阅管理：CRUD、密钥加密、事件匹配与过滤表达式求值。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class WebhookService {

    private static final String MASK = "******";

    private final WebhookMapper webhookMapper;
    private final DataCryptoService dataCryptoService;
    private final AuditService auditService;
    private final WebhookProperties properties;

    @Data
    @Schema(description = "Webhook 订阅保存请求")
    public static class SaveRequest {
        private Long id;
        @NotBlank(message = "名称不能为空")
        private String name;
        private String description;
        @NotBlank(message = "回调地址不能为空")
        @Pattern(regexp = "^https?://.+", message = "回调地址必须以 http:// 或 https:// 开头")
        private String url;
        private String httpMethod = "POST";
        @Schema(description = "订阅事件类型，逗号分隔；* 表示全部；支持 user.* 前缀通配")
        @NotBlank(message = "订阅事件不能为空")
        private String events;
        private String contentType = "application/json";
        @Schema(description = "HMAC 签名密钥明文，留空表示不修改")
        private String secret;
        private String signatureAlgorithm;
        private String signatureHeader;
        private Map<String, String> headers;
        private Integer includeDetail = 1;
        @Schema(description = "过滤表达式，如 data.level == 'HIGH' && tenantId == 1")
        private String filterExpression;
        private Integer retryMax;
        private Integer retryBackoffSeconds;
        private Integer timeoutMs;
        private Integer rateLimitPerMinute = 0;
        private String ipAllowList;
        private Integer enabled = 1;
    }

    public PageResult<Map<String, Object>> page(Long tenantId, Boolean enabled, PageQuery query) {
        LambdaQueryWrapper<WebhookEntity> wrapper = new LambdaQueryWrapper<WebhookEntity>()
                .eq(WebhookEntity::getTenantId, tenantId)
                .eq(enabled != null, WebhookEntity::getEnabled, enabled == null ? null : (enabled ? 1 : 0))
                .orderByDesc(WebhookEntity::getId);
        if (query.getKeyword() != null) {
            wrapper.and(w -> w.like(WebhookEntity::getName, query.getKeyword())
                    .or().like(WebhookEntity::getUrl, query.getKeyword()));
        }
        IPage<WebhookEntity> page = webhookMapper.selectPage(
                Page.of(query.getPageNum(), query.getPageSize()), wrapper);
        return PageResult.of(page.getRecords().stream().map(this::toVo).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    public WebhookEntity require(Long tenantId, Long id) {
        WebhookEntity entity = webhookMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "Webhook 订阅不存在");
        }
        if (!entity.getTenantId().equals(tenantId) && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
        return entity;
    }

    @Transactional
    public WebhookEntity save(Long tenantId, SaveRequest request) {
        WebhookEntity entity = request.getId() == null ? null : require(tenantId, request.getId());
        boolean create = entity == null;
        if (create) {
            entity = new WebhookEntity();
            entity.setTenantId(tenantId);
            entity.setFailureCount(0);
            entity.setAutoDisabled(0);
            entity.setCreatedBy(SecurityUtils.currentUsername());
        }
        entity.setName(request.getName().trim());
        entity.setDescription(request.getDescription());
        entity.setUrl(request.getUrl().trim());
        entity.setHttpMethod(request.getHttpMethod() == null ? "POST" : request.getHttpMethod().toUpperCase());
        entity.setEvents(normalizeEvents(request.getEvents()));
        entity.setContentType(request.getContentType() == null ? "application/json" : request.getContentType());
        if (request.getSecret() != null && !request.getSecret().isBlank() && !MASK.equals(request.getSecret())) {
            entity.setSecretCipher(dataCryptoService.encrypt(tenantId, request.getSecret().trim()));
        } else if (create && (entity.getSecretCipher() == null || entity.getSecretCipher().isBlank())) {
            // 未提供密钥时自动生成，保证签名能力开箱可用
            entity.setSecretCipher(dataCryptoService.encrypt(tenantId, CodecUtils.randomToken(32)));
        }
        entity.setSignatureAlgorithm(normalizeAlgorithm(request.getSignatureAlgorithm()));
        entity.setSignatureHeader(request.getSignatureHeader() == null || request.getSignatureHeader().isBlank()
                ? "X-NexusIAM-Signature" : request.getSignatureHeader().trim());
        entity.setHeaders(request.getHeaders() == null || request.getHeaders().isEmpty()
                ? null : JsonUtils.toJson(request.getHeaders()));
        entity.setIncludeDetail(request.getIncludeDetail() == null ? 1 : request.getIncludeDetail());
        entity.setFilterExpression(request.getFilterExpression());
        entity.setRetryMax(request.getRetryMax() == null ? properties.getMaxRetries() : request.getRetryMax());
        entity.setRetryBackoffSeconds(request.getRetryBackoffSeconds() == null ? 30 : request.getRetryBackoffSeconds());
        entity.setTimeoutMs(request.getTimeoutMs() == null ? properties.getTimeoutMs() : request.getTimeoutMs());
        entity.setRateLimitPerMinute(request.getRateLimitPerMinute() == null ? 0 : request.getRateLimitPerMinute());
        entity.setIpAllowList(request.getIpAllowList());
        entity.setEnabled(request.getEnabled() == null ? 1 : request.getEnabled());
        if (create) {
            webhookMapper.insert(entity);
        } else {
            webhookMapper.updateById(entity);
        }
        audit(tenantId, create ? "webhook.create" : "webhook.update", entity);
        return entity;
    }

    @Transactional
    public void delete(Long tenantId, Long id) {
        WebhookEntity entity = require(tenantId, id);
        webhookMapper.deleteById(entity.getId());
        audit(tenantId, "webhook.delete", entity);
    }

    @Transactional
    public WebhookEntity toggle(Long tenantId, Long id, boolean enabled) {
        WebhookEntity entity = require(tenantId, id);
        webhookMapper.update(null, new LambdaUpdateWrapper<WebhookEntity>()
                .eq(WebhookEntity::getId, entity.getId())
                .set(WebhookEntity::getEnabled, enabled ? 1 : 0)
                .set(WebhookEntity::getAutoDisabled, 0)
                .set(WebhookEntity::getFailureCount, 0));
        entity.setEnabled(enabled ? 1 : 0);
        entity.setAutoDisabled(0);
        entity.setFailureCount(0);
        audit(tenantId, enabled ? "webhook.enable" : "webhook.disable", entity);
        return entity;
    }

    /** 重新生成签名密钥，返回明文（仅此一次可见）。 */
    @Transactional
    public String rotateSecret(Long tenantId, Long id) {
        WebhookEntity entity = require(tenantId, id);
        String secret = CodecUtils.randomToken(32);
        webhookMapper.update(null, new LambdaUpdateWrapper<WebhookEntity>()
                .eq(WebhookEntity::getId, entity.getId())
                .set(WebhookEntity::getSecretCipher, dataCryptoService.encrypt(tenantId, secret)));
        audit(tenantId, "webhook.rotate_secret", entity);
        return secret;
    }

    public String decryptSecret(WebhookEntity entity) {
        return entity.getSecretCipher() == null ? null : dataCryptoService.decrypt(entity.getSecretCipher());
    }

    /** 查询订阅了指定事件的启用中 Webhook（含平台级 tenant_id=0）。 */
    public List<WebhookEntity> findSubscribers(Long tenantId, String eventType) {
        LambdaQueryWrapper<WebhookEntity> wrapper = new LambdaQueryWrapper<WebhookEntity>()
                .eq(WebhookEntity::getEnabled, 1)
                .and(w -> w.eq(WebhookEntity::getTenantId, tenantId == null ? 0L : tenantId)
                        .or().eq(WebhookEntity::getTenantId, 0L));
        List<WebhookEntity> all = webhookMapper.selectList(wrapper);
        return all.stream().filter(w -> matches(w.getEvents(), eventType)).toList();
    }

    public List<String> supportedEvents() {
        List<String> events = new ArrayList<>();
        for (java.lang.reflect.Field field : IdentityEvents.class.getDeclaredFields()) {
            if (java.lang.reflect.Modifier.isStatic(field.getModifiers())
                    && field.getType() == String.class) {
                try {
                    events.add((String) field.get(null));
                } catch (IllegalAccessException ignored) {
                    // 常量字段不会发生
                }
            }
        }
        events.sort(String::compareTo);
        return events;
    }

    // ============================== 匹配与过滤 ==============================

    /** 事件匹配：* 全部，user.* 前缀通配，其余精确匹配（逗号分隔）。 */
    public static boolean matches(String events, String eventType) {
        if (events == null || events.isBlank() || eventType == null) {
            return false;
        }
        for (String raw : events.split(",")) {
            String pattern = raw.trim();
            if (pattern.isEmpty()) {
                continue;
            }
            if ("*".equals(pattern) || pattern.equalsIgnoreCase(eventType)) {
                return true;
            }
            if (pattern.endsWith("*") && eventType.startsWith(pattern.substring(0, pattern.length() - 1))) {
                return true;
            }
        }
        return false;
    }

    /**
     * 过滤表达式求值：支持 {@code path == 'x'}、{@code !=}、{@code ~=}（包含）、{@code >}、{@code <}，
     * 多条件用 {@code &&} 连接。path 支持 eventId/eventType/tenantId/data.xxx 点号路径。空表达式视为通过。
     */
    public static boolean matchesFilter(String expression, Map<String, Object> body) {
        if (expression == null || expression.isBlank()) {
            return true;
        }
        for (String clause : expression.split("&&")) {
            if (!evalClause(clause.trim(), body)) {
                return false;
            }
        }
        return true;
    }

    private static boolean evalClause(String clause, Map<String, Object> body) {
        if (clause.isEmpty()) {
            return true;
        }
        String[] operators = {"==", "!=", "~=", ">=", "<=", ">", "<"};
        for (String operator : operators) {
            int index = clause.indexOf(operator);
            if (index <= 0) {
                continue;
            }
            String path = clause.substring(0, index).trim();
            String literal = unquote(clause.substring(index + operator.length()).trim());
            Object actual = readPath(body, path);
            return compare(operator, actual, literal);
        }
        // 无操作符时按存在性判断
        return readPath(body, clause) != null;
    }

    private static boolean compare(String operator, Object actual, String literal) {
        String left = actual == null ? null : String.valueOf(actual);
        return switch (operator) {
            case "==" -> left != null && left.equals(literal);
            case "!=" -> left == null || !left.equals(literal);
            case "~=" -> left != null && left.contains(literal);
            case ">", "<", ">=", "<=" -> compareNumeric(operator, left, literal);
            default -> true;
        };
    }

    private static boolean compareNumeric(String operator, String left, String right) {
        if (left == null) {
            return false;
        }
        try {
            double a = Double.parseDouble(left);
            double b = Double.parseDouble(right);
            return switch (operator) {
                case ">" -> a > b;
                case "<" -> a < b;
                case ">=" -> a >= b;
                case "<=" -> a <= b;
                default -> false;
            };
        } catch (NumberFormatException e) {
            return false;
        }
    }

    @SuppressWarnings("unchecked")
    private static Object readPath(Map<String, Object> body, String path) {
        Object current = body;
        for (String segment : path.split("\\.")) {
            if (current instanceof Map<?, ?> map) {
                current = ((Map<String, Object>) map).get(segment);
            } else {
                return null;
            }
            if (current == null) {
                return null;
            }
        }
        return current;
    }

    private static String unquote(String value) {
        if (value == null) {
            return "";
        }
        String trimmed = value.trim();
        if (trimmed.length() >= 2
                && ((trimmed.startsWith("'") && trimmed.endsWith("'"))
                || (trimmed.startsWith("\"") && trimmed.endsWith("\"")))) {
            return trimmed.substring(1, trimmed.length() - 1);
        }
        return trimmed;
    }

    static String normalizeEvents(String events) {
        List<String> result = new ArrayList<>();
        for (String raw : events.split(",")) {
            String value = raw.trim();
            if (!value.isEmpty() && !result.contains(value)) {
                result.add(value);
            }
        }
        if (result.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "订阅事件不能为空");
        }
        return String.join(",", result);
    }

    private String normalizeAlgorithm(String algorithm) {
        if (algorithm == null || algorithm.isBlank()) {
            return properties.getSignatureAlgorithm() == null
                    ? WebhookSigner.ALG_SHA256 : properties.getSignatureAlgorithm().toUpperCase();
        }
        String value = algorithm.trim().replace("-", "").toUpperCase();
        if (value.startsWith("SM3")) {
            return WebhookSigner.ALG_SM3;
        }
        return WebhookSigner.ALG_SHA256;
    }

    private void audit(Long tenantId, String action, WebhookEntity entity) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.SYSTEM)
                .eventType(action)
                .action(action)
                .targetType("WEBHOOK")
                .targetId(String.valueOf(entity.getId()))
                .targetName(entity.getName())
                .detail(Map.of("url", String.valueOf(entity.getUrl()),
                        "events", String.valueOf(entity.getEvents())))
                .build());
    }

    public Map<String, Object> toVo(WebhookEntity entity) {
        Map<String, Object> vo = new LinkedHashMap<>();
        vo.put("id", entity.getId());
        vo.put("tenantId", entity.getTenantId());
        vo.put("name", entity.getName());
        vo.put("description", entity.getDescription());
        vo.put("url", entity.getUrl());
        vo.put("httpMethod", entity.getHttpMethod());
        vo.put("events", entity.getEvents());
        vo.put("contentType", entity.getContentType());
        vo.put("secret", entity.getSecretCipher() == null ? null : MASK);
        vo.put("signatureAlgorithm", entity.getSignatureAlgorithm());
        vo.put("signatureHeader", entity.getSignatureHeader());
        vo.put("headers", entity.getHeaders() == null ? null : JsonUtils.toMap(entity.getHeaders()));
        vo.put("includeDetail", entity.getIncludeDetail());
        vo.put("filterExpression", entity.getFilterExpression());
        vo.put("retryMax", entity.getRetryMax());
        vo.put("retryBackoffSeconds", entity.getRetryBackoffSeconds());
        vo.put("timeoutMs", entity.getTimeoutMs());
        vo.put("rateLimitPerMinute", entity.getRateLimitPerMinute());
        vo.put("ipAllowList", entity.getIpAllowList());
        vo.put("enabled", entity.getEnabled());
        vo.put("autoDisabled", entity.getAutoDisabled());
        vo.put("failureCount", entity.getFailureCount());
        vo.put("lastDeliveryAt", entity.getLastDeliveryAt());
        vo.put("lastDeliveryStatus", entity.getLastDeliveryStatus());
        vo.put("createdAt", entity.getCreatedAt());
        vo.put("updatedAt", entity.getUpdatedAt());
        return vo;
    }
}
