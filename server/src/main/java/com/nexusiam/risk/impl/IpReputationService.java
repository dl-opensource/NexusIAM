package com.nexusiam.risk.impl;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.config.AsyncConfig;
import com.nexusiam.risk.impl.entity.IpReputationEntity;
import com.nexusiam.risk.impl.mapper.IpReputationMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * IP 信誉与黑白名单。带进程内缓存，命中计数异步累加，避免阻塞登录主流程。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class IpReputationService {

    private static final long CACHE_TTL_MILLIS = 60_000L;
    private static final int MAX_CACHE_SIZE = 20000;

    private final IpReputationMapper ipReputationMapper;
    @Qualifier(AsyncConfig.EXECUTOR_AUDIT)
    private final java.util.concurrent.Executor asyncExecutor;

    private volatile List<IpReputationEntity> cache = List.of();
    private volatile long cacheLoadedAt = 0L;

    /** 命中结果：DENY &gt; WATCH &gt; ALLOW，精确匹配优先于 CIDR。 */
    public IpReputationEntity lookup(String ip) {
        return lookup(ip, TenantContext.effectiveTenantId());
    }

    public IpReputationEntity lookup(String ip, Long tenantId) {
        if (ip == null || ip.isBlank() || !IpUtils.isValidIp(ip)) {
            return null;
        }
        long tenant = tenantId == null ? TenantContext.PLATFORM_TENANT_ID : tenantId;
        IpReputationEntity best = null;
        for (IpReputationEntity entry : snapshot()) {
            if (!visibleTo(entry, tenant)) {
                continue;
            }
            if (!matches(entry.getIpOrCidr(), ip)) {
                continue;
            }
            if (best == null || better(entry, best)) {
                best = entry;
            }
        }
        if (best != null) {
            recordHitAsync(best.getId());
        }
        return best;
    }

    /** 登录流程可直接调用：命中 DENY 名单则阻断。 */
    public boolean isBlocked(String ip) {
        return isBlocked(ip, TenantContext.effectiveTenantId());
    }

    public boolean isBlocked(String ip, Long tenantId) {
        IpReputationEntity hit = lookup(ip, tenantId);
        return hit != null && IpReputationEntity.LIST_DENY.equalsIgnoreCase(hit.getListType())
                && isActive(hit);
    }

    public String geoCountryOf(String ip, Long tenantId) {
        IpReputationEntity hit = lookup(ip, tenantId);
        return hit == null ? null : hit.getGeoCountry();
    }

    /** 纯匹配逻辑：单 IP 精确匹配或 CIDR 匹配。 */
    public static boolean matches(String ipOrCidr, String ip) {
        if (ipOrCidr == null || ipOrCidr.isBlank() || ip == null) {
            return false;
        }
        String entry = ipOrCidr.trim();
        if (entry.contains("/")) {
            return IpUtils.inCidr(ip, entry);
        }
        return entry.equalsIgnoreCase(ip.trim());
    }

    private boolean better(IpReputationEntity candidate, IpReputationEntity current) {
        int candidateRank = rank(candidate);
        int currentRank = rank(current);
        if (candidateRank != currentRank) {
            return candidateRank > currentRank;
        }
        boolean candidateExact = !candidate.getIpOrCidr().contains("/");
        boolean currentExact = !current.getIpOrCidr().contains("/");
        if (candidateExact != currentExact) {
            return candidateExact;
        }
        return tenantSpecificity(candidate) > tenantSpecificity(current);
    }

    private int rank(IpReputationEntity entry) {
        String type = entry.getListType() == null ? "" : entry.getListType().toUpperCase();
        return switch (type) {
            case "DENY" -> 3;
            case "WATCH" -> 2;
            case "ALLOW" -> 1;
            default -> 0;
        };
    }

    private int tenantSpecificity(IpReputationEntity entry) {
        return entry.getTenantId() != null && entry.getTenantId() != TenantContext.PLATFORM_TENANT_ID ? 1 : 0;
    }

    private boolean visibleTo(IpReputationEntity entry, long tenantId) {
        Long entryTenant = entry.getTenantId();
        if (entryTenant == null || entryTenant == TenantContext.PLATFORM_TENANT_ID) {
            return true;
        }
        return entryTenant == tenantId;
    }

    public static boolean isActive(IpReputationEntity entry) {
        LocalDateTime now = LocalDateTime.now();
        if (entry.getEffectiveAt() != null && entry.getEffectiveAt().isAfter(now)) {
            return false;
        }
        return entry.getExpireAt() == null || entry.getExpireAt().isAfter(now);
    }

    private List<IpReputationEntity> snapshot() {
        long now = System.currentTimeMillis();
        if (now - cacheLoadedAt > CACHE_TTL_MILLIS) {
            synchronized (this) {
                if (System.currentTimeMillis() - cacheLoadedAt > CACHE_TTL_MILLIS) {
                    cache = loadAll();
                    cacheLoadedAt = System.currentTimeMillis();
                }
            }
        }
        return cache;
    }

    private List<IpReputationEntity> loadAll() {
        try {
            List<IpReputationEntity> entries = ipReputationMapper.selectList(
                    new LambdaQueryWrapper<IpReputationEntity>()
                            .and(w -> w.isNull(IpReputationEntity::getExpireAt)
                                    .or().gt(IpReputationEntity::getExpireAt, LocalDateTime.now()))
                            .orderByDesc(IpReputationEntity::getId)
                            .last("LIMIT " + MAX_CACHE_SIZE));
            List<IpReputationEntity> active = new ArrayList<>(entries.size());
            for (IpReputationEntity entry : entries) {
                if (isActive(entry)) {
                    active.add(entry);
                }
            }
            active.sort(Comparator.comparingInt(this::rank).reversed());
            return List.copyOf(active);
        } catch (Exception e) {
            log.warn("load ip reputation cache failed: {}", e.getMessage());
            return List.of();
        }
    }

    public void invalidateCache() {
        cacheLoadedAt = 0L;
        cache = List.of();
    }

    /** 命中计数异步累加，不阻塞登录主流程。 */
    public void recordHitAsync(Long id) {
        if (id == null) {
            return;
        }
        try {
            asyncExecutor.execute(() -> {
                try {
                    ipReputationMapper.increaseHit(id);
                } catch (Exception e) {
                    log.debug("increase ip reputation hit_count failed for id {}: {}", id, e.getMessage());
                }
            });
        } catch (Exception e) {
            log.debug("submit ip reputation hit task failed: {}", e.getMessage());
        }
    }

    // ==================== CRUD ====================

    public PageResult<IpReputationEntity> page(long tenantId, String keyword, String listType, String source,
                                               long pageNum, long pageSize) {
        LambdaQueryWrapper<IpReputationEntity> wrapper = new LambdaQueryWrapper<IpReputationEntity>()
                .and(w -> w.eq(IpReputationEntity::getTenantId, tenantId)
                        .or().eq(IpReputationEntity::getTenantId, TenantContext.PLATFORM_TENANT_ID));
        if (listType != null && !listType.isBlank()) {
            wrapper.eq(IpReputationEntity::getListType, listType.trim().toUpperCase());
        }
        if (source != null && !source.isBlank()) {
            wrapper.eq(IpReputationEntity::getSource, source.trim().toUpperCase());
        }
        if (keyword != null && !keyword.isBlank()) {
            String like = "%" + keyword.trim() + "%";
            wrapper.and(w -> w.like(IpReputationEntity::getIpOrCidr, like)
                    .or().like(IpReputationEntity::getReason, like));
        }
        Page<IpReputationEntity> page = ipReputationMapper.selectPage(new Page<>(pageNum, pageSize),
                wrapper.orderByDesc(IpReputationEntity::getId));
        return PageResult.of(page.getRecords(), page.getTotal(), pageNum, pageSize);
    }

    public List<IpReputationEntity> list(long tenantId, String listType) {
        LambdaQueryWrapper<IpReputationEntity> wrapper = new LambdaQueryWrapper<IpReputationEntity>()
                .eq(IpReputationEntity::getTenantId, tenantId);
        if (listType != null && !listType.isBlank()) {
            wrapper.eq(IpReputationEntity::getListType, listType.trim().toUpperCase());
        }
        return ipReputationMapper.selectList(wrapper.orderByDesc(IpReputationEntity::getId));
    }

    public IpReputationEntity create(long tenantId, IpReputationEntity form, String operator) {
        validate(form);
        form.setId(null);
        form.setTenantId(form.getTenantId() == null ? tenantId : form.getTenantId());
        SecurityUtils.requireSameTenant(form.getTenantId());
        form.setHitCount(0L);
        form.setCreatedBy(operator);
        Long exists = ipReputationMapper.selectCount(new LambdaQueryWrapper<IpReputationEntity>()
                .eq(IpReputationEntity::getTenantId, form.getTenantId())
                .eq(IpReputationEntity::getIpOrCidr, form.getIpOrCidr())
                .eq(IpReputationEntity::getListType, form.getListType()));
        if (exists != null && exists > 0) {
            throw new BizException(ErrorCode.CONFLICT, "该 IP/网段已在同类型名单中");
        }
        ipReputationMapper.insert(form);
        invalidateCache();
        return form;
    }

    public IpReputationEntity update(long tenantId, Long id, IpReputationEntity form) {
        IpReputationEntity existing = requireOwned(tenantId, id);
        validate(form);
        form.setId(existing.getId());
        form.setTenantId(existing.getTenantId());
        form.setHitCount(null);
        form.setCreatedAt(null);
        ipReputationMapper.updateById(form);
        invalidateCache();
        return ipReputationMapper.selectById(existing.getId());
    }

    public void delete(long tenantId, Long id) {
        IpReputationEntity existing = requireOwned(tenantId, id);
        ipReputationMapper.deleteById(existing.getId());
        invalidateCache();
    }

    public IpReputationEntity get(long tenantId, Long id) {
        return requireOwned(tenantId, id);
    }

    private IpReputationEntity requireOwned(long tenantId, Long id) {
        IpReputationEntity entity = ipReputationMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "IP 信誉记录不存在");
        }
        SecurityUtils.requireSameTenant(entity.getTenantId());
        if (entity.getTenantId() != null && entity.getTenantId() == TenantContext.PLATFORM_TENANT_ID
                && tenantId != TenantContext.PLATFORM_TENANT_ID && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "平台级名单只能由平台管理员维护");
        }
        return entity;
    }

    private void validate(IpReputationEntity form) {
        if (form.getIpOrCidr() == null || form.getIpOrCidr().isBlank()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "IP 或网段不能为空");
        }
        form.setIpOrCidr(form.getIpOrCidr().trim());
        String value = form.getIpOrCidr();
        String ipPart = value.contains("/") ? value.substring(0, value.indexOf('/')) : value;
        if (!IpUtils.isValidIp(ipPart)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "IP 格式非法: " + value);
        }
        String listType = form.getListType() == null ? "" : form.getListType().trim().toUpperCase();
        if (!List.of(IpReputationEntity.LIST_ALLOW, IpReputationEntity.LIST_DENY, IpReputationEntity.LIST_WATCH)
                .contains(listType)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "名单类型只能是 ALLOW/DENY/WATCH");
        }
        form.setListType(listType);
        String source = form.getSource() == null ? "MANUAL" : form.getSource().trim().toUpperCase();
        if (!List.of("MANUAL", "THREAT_FEED", "AUTO").contains(source)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "来源只能是 MANUAL/THREAT_FEED/AUTO");
        }
        form.setSource(source);
        if (form.getRiskDelta() == null) {
            form.setRiskDelta(0);
        }
        if (form.getEffectiveAt() == null) {
            form.setEffectiveAt(LocalDateTime.now());
        }
        if (form.getExpireAt() != null && form.getExpireAt().isBefore(form.getEffectiveAt())) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "过期时间不能早于生效时间");
        }
    }
}
