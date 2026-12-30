package com.nexusiam.brand.impl.system;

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
import com.nexusiam.crypto.DataCryptoService;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 系统配置（nxi_system_config）：键值 CRUD、租户级覆盖平台级、加密值、本地缓存、便捷读取。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SystemConfigService {

    private static final long CACHE_TTL_MS = 30_000;
    private static final String MASK = "******";

    private final SystemConfigMapper configMapper;
    private final DataCryptoService dataCryptoService;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;

    private final ConcurrentHashMap<String, CacheEntry> cache = new ConcurrentHashMap<>();

    private record CacheEntry(SystemConfigEntity entity, long expireAt) {
    }

    @Data
    @Schema(description = "系统配置保存请求")
    public static class SaveRequest {
        private Long id;
        @NotBlank
        private String configGroup;
        @NotBlank
        private String configKey;
        private String configValue;
        @Schema(description = "STRING/NUMBER/BOOLEAN/JSON/SECRET")
        private String valueType;
        private Integer encrypted;
        private String description;
        private Integer editable;
        private Integer visibleInUi;
    }

    @Data
    @Schema(description = "系统配置视图，加密值脱敏")
    public static class ConfigVO {
        private Long id;
        private Long tenantId;
        private String configGroup;
        private String configKey;
        private String configValue;
        private String valueType;
        private Integer encrypted;
        private String description;
        private Integer editable;
        private Integer visibleInUi;
        private Integer version;
        private String updatedBy;
        private java.time.LocalDateTime updatedAt;
    }

    // ============================== CRUD ==============================

    public PageResult<ConfigVO> page(Long tenantId, String group, PageQuery query) {
        LambdaQueryWrapper<SystemConfigEntity> wrapper = new LambdaQueryWrapper<SystemConfigEntity>()
                .eq(SystemConfigEntity::getTenantId, tenantId)
                .eq(group != null && !group.isBlank(), SystemConfigEntity::getConfigGroup, group)
                .orderByAsc(SystemConfigEntity::getConfigGroup)
                .orderByAsc(SystemConfigEntity::getConfigKey);
        if (query.getKeyword() != null) {
            wrapper.and(w -> w.like(SystemConfigEntity::getConfigKey, query.getKeyword())
                    .or().like(SystemConfigEntity::getDescription, query.getKeyword()));
        }
        IPage<SystemConfigEntity> page = configMapper.selectPage(Page.of(query.getPageNum(), query.getPageSize()), wrapper);
        List<ConfigVO> records = page.getRecords().stream().map(this::toVo).toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public List<String> groups(Long tenantId) {
        return configMapper.selectList(new LambdaQueryWrapper<SystemConfigEntity>()
                        .select(SystemConfigEntity::getConfigGroup)
                        .eq(SystemConfigEntity::getTenantId, tenantId)
                        .groupBy(SystemConfigEntity::getConfigGroup))
                .stream().map(SystemConfigEntity::getConfigGroup).distinct().toList();
    }

    /**
     * 按 (租户, 键) 查配置行 id，不存在返回 null。不做租户回退、不走缓存。
     *
     * <p>给「按键写入」的调用方用：先拿到 id 再调 {@link #save}，否则第二次保存同一个键会撞
     * uk_sys_config 唯一键。查询口径与 {@link #findEntity} 一致，两者对同一个键必然指向同一行。</p>
     */
    public Long idOf(Long tenantId, String configKey) {
        SystemConfigEntity entity = configMapper.selectOne(new LambdaQueryWrapper<SystemConfigEntity>()
                .select(SystemConfigEntity::getId)
                .eq(SystemConfigEntity::getTenantId, tenantId == null ? 0L : tenantId)
                .eq(SystemConfigEntity::getConfigKey, configKey)
                .last("LIMIT 1"));
        return entity == null ? null : entity.getId();
    }

    public ConfigVO save(Long tenantId, SaveRequest request) {
        boolean encrypted = request.getEncrypted() != null && request.getEncrypted() == 1
                || "SECRET".equalsIgnoreCase(request.getValueType());
        String stored = request.getConfigValue();
        if (encrypted && stored != null && !stored.isBlank() && !MASK.equals(stored)) {
            stored = dataCryptoService.encrypt(tenantId, stored);
        }
        SystemConfigEntity entity;
        boolean create = request.getId() == null;
        if (create) {
            entity = new SystemConfigEntity();
            entity.setTenantId(tenantId);
            entity.setVersion(1);
        } else {
            entity = requireOwn(tenantId, request.getId());
            if (entity.getEditable() != null && entity.getEditable() == 0 && !SecurityUtils.isPlatformAdmin()) {
                throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "该配置项不允许修改");
            }
            if (encrypted && (stored == null || stored.isBlank() || MASK.equals(stored))) {
                stored = entity.getConfigValue();
            }
        }
        entity.setConfigGroup(request.getConfigGroup());
        entity.setConfigKey(request.getConfigKey());
        entity.setConfigValue(stored);
        entity.setValueType(request.getValueType() == null ? "STRING" : request.getValueType().toUpperCase());
        entity.setEncrypted(encrypted ? 1 : 0);
        entity.setDescription(request.getDescription());
        if (request.getEditable() != null) {
            entity.setEditable(request.getEditable());
        }
        if (request.getVisibleInUi() != null) {
            entity.setVisibleInUi(request.getVisibleInUi());
        }
        entity.setUpdatedBy(SecurityUtils.currentUsername());
        if (create) {
            configMapper.insert(entity);
        } else {
            entity.setVersion(entity.getVersion() == null ? 1 : entity.getVersion() + 1);
            configMapper.updateById(entity);
        }
        invalidate();
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.CONFIG)
                .eventType(IdentityEvents.CONFIG_CHANGED)
                .action(create ? "system_config.create" : "system_config.update")
                .targetType("SYSTEM_CONFIG")
                .targetId(entity.getConfigGroup() + ":" + entity.getConfigKey())
                .targetName(entity.getConfigKey())
                .build());
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.CONFIG_CHANGED, tenantId)
                .with("group", entity.getConfigGroup())
                .with("key", entity.getConfigKey()));
        return toVo(entity);
    }

    public void delete(Long tenantId, Long id) {
        SystemConfigEntity entity = requireOwn(tenantId, id);
        if (entity.getEditable() != null && entity.getEditable() == 0 && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "该配置项不允许删除");
        }
        configMapper.deleteById(id);
        invalidate();
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.CONFIG)
                .eventType(IdentityEvents.CONFIG_CHANGED)
                .action("system_config.delete")
                .targetType("SYSTEM_CONFIG")
                .targetId(entity.getConfigGroup() + ":" + entity.getConfigKey())
                .targetName(entity.getConfigKey())
                .build());
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.CONFIG_CHANGED, tenantId)
                .with("key", entity.getConfigKey())
                .with("op", "delete"));
    }

    // ============================== 便捷读取（租户级覆盖平台级，带缓存） ==============================

    public String getString(String key, String defaultValue) {
        return getString(SecurityUtils.currentTenantId(), key, defaultValue);
    }

    public String getString(Long tenantId, String key, String defaultValue) {
        SystemConfigEntity entity = resolveEntity(tenantId == null ? 0L : tenantId, key);
        if (entity == null || entity.getConfigValue() == null) {
            return defaultValue;
        }
        if (entity.getEncrypted() != null && entity.getEncrypted() == 1) {
            try {
                return dataCryptoService.decrypt(entity.getConfigValue());
            } catch (Exception e) {
                log.warn("decrypt system config {} failed: {}", key, e.getMessage());
                return defaultValue;
            }
        }
        return entity.getConfigValue();
    }

    public int getInt(Long tenantId, String key, int defaultValue) {
        String value = getString(tenantId, key, null);
        if (value == null || value.isBlank()) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    public boolean getBoolean(Long tenantId, String key, boolean defaultValue) {
        String value = getString(tenantId, key, null);
        if (value == null || value.isBlank()) {
            return defaultValue;
        }
        String v = value.trim();
        return "true".equalsIgnoreCase(v) || "1".equals(v) || "yes".equalsIgnoreCase(v) || "on".equalsIgnoreCase(v);
    }

    public Map<String, Object> getJson(Long tenantId, String key, Map<String, Object> defaultValue) {
        String value = getString(tenantId, key, null);
        if (value == null || value.isBlank()) {
            return defaultValue;
        }
        Map<String, Object> map = JsonUtils.toMap(value);
        return map.isEmpty() ? defaultValue : map;
    }

    private SystemConfigEntity resolveEntity(Long tenantId, String key) {
        String cacheKey = tenantId + ":" + key;
        long now = System.currentTimeMillis();
        CacheEntry entry = cache.get(cacheKey);
        if (entry != null && entry.expireAt() > now) {
            return entry.entity();
        }
        SystemConfigEntity entity = findEntity(tenantId, key);
        cache.put(cacheKey, new CacheEntry(entity, now + CACHE_TTL_MS));
        return entity;
    }

    private SystemConfigEntity findEntity(Long tenantId, String key) {
        SystemConfigEntity entity = configMapper.selectOne(new LambdaQueryWrapper<SystemConfigEntity>()
                .eq(SystemConfigEntity::getTenantId, tenantId)
                .eq(SystemConfigEntity::getConfigKey, key)
                .last("LIMIT 1"));
        if (entity == null && tenantId != null && tenantId != 0L) {
            entity = configMapper.selectOne(new LambdaQueryWrapper<SystemConfigEntity>()
                    .eq(SystemConfigEntity::getTenantId, 0L)
                    .eq(SystemConfigEntity::getConfigKey, key)
                    .last("LIMIT 1"));
        }
        return entity;
    }

    public void invalidate() {
        cache.clear();
    }

    private SystemConfigEntity requireOwn(Long tenantId, Long id) {
        SystemConfigEntity entity = configMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.CONFIG_NOT_FOUND, "配置不存在");
        }
        SecurityUtils.requireSameTenant(entity.getTenantId());
        if (!entity.getTenantId().equals(tenantId) && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
        return entity;
    }

    private ConfigVO toVo(SystemConfigEntity entity) {
        ConfigVO vo = new ConfigVO();
        vo.setId(entity.getId());
        vo.setTenantId(entity.getTenantId());
        vo.setConfigGroup(entity.getConfigGroup());
        vo.setConfigKey(entity.getConfigKey());
        boolean encrypted = entity.getEncrypted() != null && entity.getEncrypted() == 1;
        vo.setConfigValue(encrypted && entity.getConfigValue() != null && !entity.getConfigValue().isBlank()
                ? MASK : entity.getConfigValue());
        vo.setValueType(entity.getValueType());
        vo.setEncrypted(entity.getEncrypted());
        vo.setDescription(entity.getDescription());
        vo.setEditable(entity.getEditable());
        vo.setVisibleInUi(entity.getVisibleInUi());
        vo.setVersion(entity.getVersion());
        vo.setUpdatedBy(entity.getUpdatedBy());
        vo.setUpdatedAt(entity.getUpdatedAt());
        return vo;
    }
}
