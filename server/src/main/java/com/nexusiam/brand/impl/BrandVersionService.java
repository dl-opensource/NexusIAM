package com.nexusiam.brand.impl;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.brand.impl.entity.ConfigVersionEntity;
import com.nexusiam.brand.impl.mapper.ConfigVersionMapper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.JsonUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 配置版本服务：草稿 → 预览 → 发布 → 回滚，快照存于 nxi_config_version。
 * BRAND / LOGIN_PAGE / MSG_TEMPLATE / THEME 共用。
 */
@Service
@RequiredArgsConstructor
public class BrandVersionService {

    public static final String TYPE_BRAND = "BRAND";
    public static final String TYPE_LOGIN_PAGE = "LOGIN_PAGE";
    public static final String TYPE_MSG_TEMPLATE = "MSG_TEMPLATE";
    /**
     * 管理员自建主题。与上面三种的差别只在 {@code configKey}：那三种一个租户一份固定 key，
     * 主题是一个租户多份、key 即主题编码，于是「一个主题一个版本序列」天然成立，
     * 草稿 / 发布 / 归档 / 回滚 / 版本历史全部复用本类，不需要新表也不需要新列。
     */
    public static final String TYPE_THEME = "THEME";

    public static final String STATE_DRAFT = "DRAFT";
    public static final String STATE_PUBLISHED = "PUBLISHED";
    public static final String STATE_ARCHIVED = "ARCHIVED";

    private final ConfigVersionMapper versionMapper;

    @Transactional
    public ConfigVersionEntity saveDraft(Long tenantId, String configType, String configKey,
                                         Map<String, Object> snapshot, String changeNote) {
        ConfigVersionEntity entity = new ConfigVersionEntity();
        entity.setTenantId(tenantId);
        entity.setConfigType(configType);
        entity.setConfigKey(configKey);
        entity.setVersion(nextVersion(tenantId, configType, configKey));
        entity.setState(STATE_DRAFT);
        entity.setSnapshot(JsonUtils.toJson(snapshot));
        entity.setChangeNote(changeNote);
        entity.setCreatedBy(SecurityUtils.currentUsername());
        versionMapper.insert(entity);
        return entity;
    }

    /**
     * 发布指定版本（version 为空则发布最新草稿）。历史 PUBLISHED 转为 ARCHIVED。
     * 返回被发布的版本，调用方负责把快照回写主表。
     */
    @Transactional
    public ConfigVersionEntity publish(Long tenantId, String configType, String configKey,
                                       Integer version, String changeNote) {
        ConfigVersionEntity target;
        if (version == null) {
            target = versionMapper.selectOne(new LambdaQueryWrapper<ConfigVersionEntity>()
                    .eq(ConfigVersionEntity::getTenantId, tenantId)
                    .eq(ConfigVersionEntity::getConfigType, configType)
                    .eq(ConfigVersionEntity::getConfigKey, configKey)
                    .eq(ConfigVersionEntity::getState, STATE_DRAFT)
                    .orderByDesc(ConfigVersionEntity::getVersion)
                    .last("LIMIT 1"));
            if (target == null) {
                throw new BizException(ErrorCode.CONFIG_PUBLISH_FAILED, "没有可发布的草稿版本");
            }
        } else {
            target = versionMapper.selectOne(new LambdaQueryWrapper<ConfigVersionEntity>()
                    .eq(ConfigVersionEntity::getTenantId, tenantId)
                    .eq(ConfigVersionEntity::getConfigType, configType)
                    .eq(ConfigVersionEntity::getConfigKey, configKey)
                    .eq(ConfigVersionEntity::getVersion, version)
                    .last("LIMIT 1"));
            if (target == null) {
                throw new BizException(ErrorCode.CONFIG_NOT_FOUND, "版本不存在: v" + version);
            }
        }
        versionMapper.update(null, new LambdaUpdateWrapper<ConfigVersionEntity>()
                .eq(ConfigVersionEntity::getTenantId, tenantId)
                .eq(ConfigVersionEntity::getConfigType, configType)
                .eq(ConfigVersionEntity::getConfigKey, configKey)
                .eq(ConfigVersionEntity::getState, STATE_PUBLISHED)
                .set(ConfigVersionEntity::getState, STATE_ARCHIVED));
        target.setState(STATE_PUBLISHED);
        target.setPublishedAt(LocalDateTime.now());
        target.setPublishedBy(SecurityUtils.currentUsername());
        if (changeNote != null && !changeNote.isBlank()) {
            target.setChangeNote(changeNote);
        }
        versionMapper.updateById(target);
        return target;
    }

    /** 回滚即重新发布历史版本。 */
    @Transactional
    public ConfigVersionEntity rollback(Long tenantId, String configType, String configKey, Integer version) {
        return publish(tenantId, configType, configKey, version, "回滚到 v" + version);
    }

    public ConfigVersionEntity latestDraft(Long tenantId, String configType, String configKey) {
        return versionMapper.selectOne(new LambdaQueryWrapper<ConfigVersionEntity>()
                .eq(ConfigVersionEntity::getTenantId, tenantId)
                .eq(ConfigVersionEntity::getConfigType, configType)
                .eq(ConfigVersionEntity::getConfigKey, configKey)
                .eq(ConfigVersionEntity::getState, STATE_DRAFT)
                .orderByDesc(ConfigVersionEntity::getVersion)
                .last("LIMIT 1"));
    }

    public ConfigVersionEntity published(Long tenantId, String configType, String configKey) {
        return versionMapper.selectOne(new LambdaQueryWrapper<ConfigVersionEntity>()
                .eq(ConfigVersionEntity::getTenantId, tenantId)
                .eq(ConfigVersionEntity::getConfigType, configType)
                .eq(ConfigVersionEntity::getConfigKey, configKey)
                .eq(ConfigVersionEntity::getState, STATE_PUBLISHED)
                .orderByDesc(ConfigVersionEntity::getVersion)
                .last("LIMIT 1"));
    }

    public PageResult<ConfigVersionEntity> list(Long tenantId, String configType, String configKey, PageQuery query) {
        IPage<ConfigVersionEntity> page = versionMapper.selectPage(
                Page.of(query.getPageNum(), query.getPageSize()),
                new LambdaQueryWrapper<ConfigVersionEntity>()
                        .eq(ConfigVersionEntity::getTenantId, tenantId)
                        .eq(ConfigVersionEntity::getConfigType, configType)
                        .eq(ConfigVersionEntity::getConfigKey, configKey)
                        .orderByDesc(ConfigVersionEntity::getVersion));
        return PageResult.of(page.getRecords(), page.getTotal(), page.getCurrent(), page.getSize());
    }

    public ConfigVersionEntity require(Long tenantId, Long versionId) {
        ConfigVersionEntity entity = versionMapper.selectById(versionId);
        if (entity == null || !entity.getTenantId().equals(tenantId)) {
            throw new BizException(ErrorCode.CONFIG_NOT_FOUND, "配置版本不存在");
        }
        return entity;
    }

    /** 对比两个版本快照的字段级差异。 */
    public List<Map<String, Object>> diff(Long tenantId, Long leftVersionId, Long rightVersionId) {
        Map<String, Object> left = JsonUtils.toMap(require(tenantId, leftVersionId).getSnapshot());
        Map<String, Object> right = JsonUtils.toMap(require(tenantId, rightVersionId).getSnapshot());
        Set<String> keys = new LinkedHashSet<>();
        keys.addAll(left.keySet());
        keys.addAll(right.keySet());
        List<Map<String, Object>> changes = new ArrayList<>();
        for (String key : keys) {
            Object lv = left.get(key);
            Object rv = right.get(key);
            if (lv == null && rv == null) {
                continue;
            }
            String ls = lv == null ? null : (lv instanceof String s ? s : JsonUtils.toJson(lv));
            String rs = rv == null ? null : (rv instanceof String s ? s : JsonUtils.toJson(rv));
            if (ls == null ? rs == null : ls.equals(rs)) {
                continue;
            }
            Map<String, Object> change = new LinkedHashMap<>();
            change.put("field", key);
            change.put("left", lv);
            change.put("right", rv);
            change.put("changeType", lv == null ? "ADDED" : rv == null ? "REMOVED" : "MODIFIED");
            changes.add(change);
        }
        return changes;
    }

    private int nextVersion(Long tenantId, String configType, String configKey) {
        ConfigVersionEntity latest = versionMapper.selectOne(new LambdaQueryWrapper<ConfigVersionEntity>()
                .eq(ConfigVersionEntity::getTenantId, tenantId)
                .eq(ConfigVersionEntity::getConfigType, configType)
                .eq(ConfigVersionEntity::getConfigKey, configKey)
                .orderByDesc(ConfigVersionEntity::getVersion)
                .last("LIMIT 1"));
        return latest == null ? 1 : latest.getVersion() + 1;
    }
}
