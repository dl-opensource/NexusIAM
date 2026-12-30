package com.nexusiam.i18n;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.i18n.entity.I18nMessageEntity;
import com.nexusiam.i18n.mapper.I18nMessageMapper;
import com.fasterxml.jackson.core.type.TypeReference;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVPrinter;
import org.apache.commons.csv.CSVRecord;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.StringReader;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 多语言文案：CRUD、租户级覆盖平台级（tenant_id=0）、locale 回退、JSON/CSV 导入导出、本地缓存。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class I18nService {

    public static final String DEFAULT_LOCALE = "zh-CN";
    public static final String FALLBACK_LOCALE = "en-US";
    private static final long CACHE_TTL_MS = 60_000;

    private final I18nMessageMapper messageMapper;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;

    private final ConcurrentHashMap<String, CacheEntry> cache = new ConcurrentHashMap<>();

    private record CacheEntry(Map<String, String> messages, long expireAt) {
    }

    @Data
    @Schema(description = "多语言文案保存请求")
    public static class SaveRequest {
        private Long id;
        @NotBlank
        private String locale;
        @NotBlank
        private String namespace;
        @NotBlank
        private String msgKey;
        @NotBlank
        private String msgValue;
        private String description;
    }

    // ============================== 解析（租户覆盖平台 + locale 回退） ==============================

    public Map<String, String> resolveI18n(Long tenantId, String locale, String namespace) {
        long tenant = tenantId == null ? 0L : tenantId;
        String ns = namespace == null || namespace.isBlank() ? "common" : namespace.trim();
        Map<String, String> result = new LinkedHashMap<>();
        List<String> candidates = localeCandidates(locale);
        // 低优先级先放入，高优先级覆盖
        for (int i = candidates.size() - 1; i >= 0; i--) {
            result.putAll(loadMerged(tenant, candidates.get(i), ns));
        }
        return result;
    }

    public String getMessage(Long tenantId, String locale, String namespace, String key, String defaultValue) {
        String value = resolveI18n(tenantId, locale, namespace).get(key);
        return value == null || value.isBlank() ? defaultValue : value;
    }

    public List<String> supportedLocales(Long tenantId) {
        try {
            List<String> locales = messageMapper.selectLocales(tenantId == null ? 0L : tenantId);
            return locales == null || locales.isEmpty() ? List.of(DEFAULT_LOCALE, FALLBACK_LOCALE) : locales;
        } catch (Exception e) {
            return List.of(DEFAULT_LOCALE, FALLBACK_LOCALE);
        }
    }

    /** 回退顺序：精确 locale → 语言主默认（zh* → zh-CN，其余 → en-US）→ zh-CN → en-US。 */
    public static List<String> localeCandidates(String locale) {
        LinkedHashSet<String> candidates = new LinkedHashSet<>();
        if (locale != null && !locale.isBlank()) {
            candidates.add(locale.trim());
            String lang = locale.trim().split("[-_]")[0].toLowerCase();
            candidates.add(lang.startsWith("zh") ? DEFAULT_LOCALE : FALLBACK_LOCALE);
        }
        candidates.add(DEFAULT_LOCALE);
        candidates.add(FALLBACK_LOCALE);
        return new ArrayList<>(candidates);
    }

    /** 租户级覆盖平台级。 */
    public static Map<String, String> overlay(Map<String, String> platform, Map<String, String> tenant) {
        Map<String, String> merged = new LinkedHashMap<>(platform == null ? Map.of() : platform);
        if (tenant != null) {
            tenant.forEach((k, v) -> {
                if (v != null) {
                    merged.put(k, v);
                }
            });
        }
        return merged;
    }

    private Map<String, String> loadMerged(long tenantId, String locale, String namespace) {
        String cacheKey = tenantId + ":" + locale + ":" + namespace;
        long now = System.currentTimeMillis();
        CacheEntry entry = cache.get(cacheKey);
        if (entry != null && entry.expireAt() > now) {
            return entry.messages();
        }
        Map<String, String> platform = loadLevel(0L, locale, namespace);
        Map<String, String> merged = tenantId == 0L ? platform
                : overlay(platform, loadLevel(tenantId, locale, namespace));
        cache.put(cacheKey, new CacheEntry(merged, now + CACHE_TTL_MS));
        return merged;
    }

    private Map<String, String> loadLevel(long tenantId, String locale, String namespace) {
        List<I18nMessageEntity> rows = messageMapper.selectList(new LambdaQueryWrapper<I18nMessageEntity>()
                .eq(I18nMessageEntity::getTenantId, tenantId)
                .eq(I18nMessageEntity::getLocale, locale)
                .eq(I18nMessageEntity::getNamespace, namespace));
        Map<String, String> map = new LinkedHashMap<>();
        rows.forEach(r -> map.put(r.getMsgKey(), r.getMsgValue()));
        return map;
    }

    public void invalidateCache() {
        cache.clear();
    }

    // ============================== CRUD ==============================

    public PageResult<I18nMessageEntity> page(Long tenantId, String locale, String namespace, PageQuery query) {
        LambdaQueryWrapper<I18nMessageEntity> wrapper = new LambdaQueryWrapper<I18nMessageEntity>()
                .and(w -> w.eq(I18nMessageEntity::getTenantId, tenantId).or().eq(I18nMessageEntity::getTenantId, 0L))
                .eq(locale != null && !locale.isBlank(), I18nMessageEntity::getLocale, locale)
                .eq(namespace != null && !namespace.isBlank(), I18nMessageEntity::getNamespace, namespace)
                .orderByAsc(I18nMessageEntity::getNamespace)
                .orderByAsc(I18nMessageEntity::getMsgKey);
        if (query.getKeyword() != null) {
            wrapper.and(w -> w.like(I18nMessageEntity::getMsgKey, query.getKeyword())
                    .or().like(I18nMessageEntity::getMsgValue, query.getKeyword()));
        }
        IPage<I18nMessageEntity> page = messageMapper.selectPage(
                Page.of(query.getPageNum(), query.getPageSize()), wrapper);
        return PageResult.of(page.getRecords(), page.getTotal(), page.getCurrent(), page.getSize());
    }

    @Transactional
    public I18nMessageEntity save(Long tenantId, SaveRequest request) {
        I18nMessageEntity entity = request.getId() == null ? null : messageMapper.selectById(request.getId());
        if (entity != null && !entity.getTenantId().equals(tenantId) && !SecurityUtils.isPlatformAdmin()) {
            // selectById 不带租户条件，与 delete() 的口径不一致：传一个别的租户（或平台级非内置）
            // 文案的 id 就能覆写它。平台内置文案另有 guardBuiltin 拦着，这里补上租户这一层。
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
        if (entity == null) {
            entity = messageMapper.selectOne(new LambdaQueryWrapper<I18nMessageEntity>()
                    .eq(I18nMessageEntity::getTenantId, tenantId)
                    .eq(I18nMessageEntity::getLocale, request.getLocale())
                    .eq(I18nMessageEntity::getNamespace, request.getNamespace())
                    .eq(I18nMessageEntity::getMsgKey, request.getMsgKey())
                    .last("LIMIT 1"));
        }
        boolean create = entity == null;
        if (create) {
            entity = new I18nMessageEntity();
            entity.setTenantId(tenantId);
            entity.setSystemBuiltin(0);
        } else {
            guardBuiltin(entity);
        }
        entity.setLocale(request.getLocale().trim());
        entity.setNamespace(request.getNamespace().trim());
        entity.setMsgKey(request.getMsgKey().trim());
        entity.setMsgValue(request.getMsgValue());
        entity.setDescription(request.getDescription());
        if (create) {
            messageMapper.insert(entity);
        } else {
            messageMapper.updateById(entity);
        }
        invalidateCache();
        auditWrite(tenantId, create ? "i18n.create" : "i18n.update", entity);
        return entity;
    }

    @Transactional
    public int batchSave(Long tenantId, List<SaveRequest> requests) {
        int count = 0;
        for (SaveRequest request : requests) {
            save(tenantId, request);
            count++;
        }
        return count;
    }

    public void delete(Long tenantId, Long id) {
        I18nMessageEntity entity = messageMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "文案不存在");
        }
        guardBuiltin(entity);
        if (!entity.getTenantId().equals(tenantId) && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
        messageMapper.deleteById(id);
        invalidateCache();
        auditWrite(tenantId, "i18n.delete", entity);
    }

    private void guardBuiltin(I18nMessageEntity entity) {
        if (entity.getTenantId() == 0L && entity.getSystemBuiltin() != null
                && entity.getSystemBuiltin() == 1 && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "平台内置文案仅平台管理员可修改，租户可新增覆盖");
        }
    }

    // ============================== 导入 / 导出 ==============================

    public List<I18nMessageEntity> exportRows(Long tenantId, String locale, String namespace) {
        return messageMapper.selectList(new LambdaQueryWrapper<I18nMessageEntity>()
                .and(w -> w.eq(I18nMessageEntity::getTenantId, tenantId).or().eq(I18nMessageEntity::getTenantId, 0L))
                .eq(locale != null && !locale.isBlank(), I18nMessageEntity::getLocale, locale)
                .eq(namespace != null && !namespace.isBlank(), I18nMessageEntity::getNamespace, namespace)
                .orderByAsc(I18nMessageEntity::getNamespace)
                .orderByAsc(I18nMessageEntity::getLocale)
                .orderByAsc(I18nMessageEntity::getMsgKey));
    }

    public String exportJson(Long tenantId, String locale, String namespace) {
        List<Map<String, Object>> rows = new ArrayList<>();
        for (I18nMessageEntity e : exportRows(tenantId, locale, namespace)) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("locale", e.getLocale());
            row.put("namespace", e.getNamespace());
            row.put("msgKey", e.getMsgKey());
            row.put("msgValue", e.getMsgValue());
            row.put("description", e.getDescription());
            rows.add(row);
        }
        return JsonUtils.toJson(rows);
    }

    public String exportCsv(Long tenantId, String locale, String namespace) {
        try {
            StringWriter writer = new StringWriter();
            CSVFormat format = CSVFormat.DEFAULT.builder()
                    .setHeader("locale", "namespace", "msgKey", "msgValue", "description")
                    .build();
            try (CSVPrinter printer = new CSVPrinter(writer, format)) {
                for (I18nMessageEntity e : exportRows(tenantId, locale, namespace)) {
                    printer.printRecord(e.getLocale(), e.getNamespace(), e.getMsgKey(),
                            e.getMsgValue(), e.getDescription());
                }
            }
            return writer.toString();
        } catch (Exception e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "CSV 导出失败: " + e.getMessage(), e);
        }
    }

    @Transactional
    public int importJson(Long tenantId, String json) {
        List<Map<String, Object>> rows = JsonUtils.parse(json, new TypeReference<>() {
        });
        if (rows == null || rows.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "导入内容为空或格式非法");
        }
        int count = 0;
        for (Map<String, Object> row : rows) {
            SaveRequest request = new SaveRequest();
            request.setLocale(str(row.get("locale")));
            request.setNamespace(str(row.get("namespace")));
            request.setMsgKey(str(row.get("msgKey")));
            request.setMsgValue(str(row.get("msgValue")));
            request.setDescription(row.get("description") == null ? null : str(row.get("description")));
            if (request.getLocale() == null || request.getMsgKey() == null || request.getMsgValue() == null) {
                continue;
            }
            if (request.getNamespace() == null) {
                request.setNamespace("common");
            }
            save(tenantId, request);
            count++;
        }
        return count;
    }

    @Transactional
    public int importCsv(Long tenantId, String csv) {
        try {
            CSVParser parser = CSVFormat.DEFAULT.builder()
                    .setHeader("locale", "namespace", "msgKey", "msgValue", "description")
                    .setSkipHeaderRecord(true)
                    .build()
                    .parse(new StringReader(csv));
            int count = 0;
            for (CSVRecord record : parser) {
                SaveRequest request = new SaveRequest();
                request.setLocale(trimToNull(record.get("locale")));
                request.setNamespace(trimToNull(record.get("namespace")));
                request.setMsgKey(trimToNull(record.get("msgKey")));
                request.setMsgValue(record.get("msgValue"));
                request.setDescription(trimToNull(record.get("description")));
                if (request.getLocale() == null || request.getMsgKey() == null || request.getMsgValue() == null) {
                    continue;
                }
                if (request.getNamespace() == null) {
                    request.setNamespace("common");
                }
                save(tenantId, request);
                count++;
            }
            return count;
        } catch (BizException e) {
            throw e;
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "CSV 解析失败: " + e.getMessage(), e);
        }
    }

    private void auditWrite(Long tenantId, String action, I18nMessageEntity entity) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.CONFIG)
                .eventType(IdentityEvents.CONFIG_CHANGED)
                .action(action)
                .targetType("I18N_MESSAGE")
                .targetId(entity.getLocale() + ":" + entity.getNamespace() + ":" + entity.getMsgKey())
                .targetName(entity.getMsgKey())
                .build());
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.CONFIG_CHANGED, tenantId)
                .with("module", "i18n")
                .with("key", entity.getMsgKey()));
    }

    private static String str(Object v) {
        return v == null ? null : trimToNull(String.valueOf(v));
    }

    private static String trimToNull(String v) {
        return v == null || v.isBlank() ? null : v.trim();
    }
}
