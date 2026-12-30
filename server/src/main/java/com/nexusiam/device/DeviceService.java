package com.nexusiam.device;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.device.entity.DeviceEntity;
import com.nexusiam.device.mapper.DeviceMapper;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/**
 * 设备指纹登记与信任管理。登录时自动 upsert，维护 first_seen/last_seen/seen_count/last_seen_ip。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class DeviceService {

    private final DeviceMapper deviceMapper;
    private final DeviceSecurityProperties properties;

    @Data
    @Builder(toBuilder = true)
    public static class DeviceSnapshot {
        private DeviceEntity device;
        /** 该用户首次出现该指纹 */
        private boolean newForUser;
        /** 平台内首次出现该指纹 */
        private boolean newForTenant;
        private boolean trusted;
        private boolean blocked;
        private String complianceStatus;
    }

    @Data
    @Builder
    public static class DeviceQuery {
        private Long userId;
        private String ip;
        private String fingerprint;
        private String complianceStatus;
        private Boolean trusted;
        private Boolean blocked;
        private String keyword;
        private long pageNum;
        private long pageSize;
    }

    /**
     * 前端指纹缺失时用 UA + IP 网段派生稳定指纹。
     */
    public static String deriveFingerprint(String reportedFingerprint, String userAgent, String ip) {
        if (reportedFingerprint != null && !reportedFingerprint.isBlank()) {
            return CodecUtils.sha256Hex("r|" + reportedFingerprint.trim()).substring(0, 64);
        }
        return CodecUtils.sha256Hex("d|" + (userAgent == null ? "" : userAgent.trim())
                + "|" + networkSegment(ip)).substring(0, 64);
    }

    /** IPv4 取前三段，IPv6 取前四组，作为同一网络的粗粒度标识。 */
    public static String networkSegment(String ip) {
        if (ip == null || ip.isBlank()) {
            return "unknown";
        }
        String value = ip.trim();
        String[] parts = value.contains(":") ? value.split(":") : value.split("\\.");
        int keep = value.contains(":") ? 4 : 3;
        if (parts.length <= keep) {
            return value;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < keep; i++) {
            if (i > 0) {
                sb.append(value.contains(":") ? ':' : '.');
            }
            sb.append(parts[i]);
        }
        return sb.toString();
    }

    public DeviceSnapshot observe(long tenantId, Long userId, String reportedFingerprint,
                                  String userAgent, String ip, String deviceName) {
        String fingerprint = deriveFingerprint(reportedFingerprint, userAgent, ip);
        LocalDateTime now = LocalDateTime.now();
        DeviceEntity existing = findByFingerprint(tenantId, fingerprint);
        boolean newForTenant = existing == null;
        boolean newForUser = newForTenant
                || existing.getUserId() == null
                || (userId != null && !existing.getUserId().equals(userId));

        if (existing == null) {
            DeviceEntity entity = new DeviceEntity();
            entity.setTenantId(tenantId);
            entity.setUserId(userId);
            entity.setFingerprint(fingerprint);
            entity.setDeviceName(resolveDeviceName(deviceName, userAgent, null));
            entity.setBrowser(IpUtils.userAgentBrowser(userAgent));
            entity.setOs(IpUtils.userAgentOs(userAgent));
            entity.setPlatform(detectPlatform(userAgent));
            entity.setUserAgent(truncate(userAgent, 512));
            entity.setTrusted(0);
            entity.setBlocked(0);
            entity.setComplianceStatus(DeviceEntity.COMPLIANCE_UNKNOWN);
            entity.setFirstSeenAt(now);
            entity.setLastSeenAt(now);
            entity.setLastSeenIp(ip);
            entity.setSeenCount(1);
            try {
                deviceMapper.insert(entity);
            } catch (Exception e) {
                log.warn("insert device failed, fallback to lookup: {}", e.getMessage());
                existing = findByFingerprint(tenantId, fingerprint);
                if (existing == null) {
                    throw new BizException(ErrorCode.DB_ERROR, "设备登记失败: " + e.getMessage(), e);
                }
            }
            if (existing == null) {
                existing = entity;
            }
        } else {
            DeviceEntity update = new DeviceEntity();
            update.setId(existing.getId());
            update.setLastSeenAt(now);
            update.setLastSeenIp(ip);
            update.setSeenCount((existing.getSeenCount() == null ? 1 : existing.getSeenCount()) + 1);
            if (userId != null && existing.getUserId() == null) {
                update.setUserId(userId);
                existing.setUserId(userId);
                newForUser = false;
            }
            if (userAgent != null && !userAgent.isBlank()) {
                update.setBrowser(IpUtils.userAgentBrowser(userAgent));
                update.setOs(IpUtils.userAgentOs(userAgent));
                update.setUserAgent(truncate(userAgent, 512));
                existing.setBrowser(update.getBrowser());
                existing.setOs(update.getOs());
            }
            if (deviceName != null && !deviceName.isBlank()) {
                update.setDeviceName(truncate(deviceName, 128));
                existing.setDeviceName(update.getDeviceName());
            }
            deviceMapper.updateById(update);
            existing.setLastSeenAt(now);
            existing.setLastSeenIp(ip);
            existing.setSeenCount(update.getSeenCount());
        }

        return DeviceSnapshot.builder()
                .device(existing)
                .newForUser(newForUser)
                .newForTenant(newForTenant)
                .trusted(isTrustedNow(existing) && (userId == null || userId.equals(existing.getUserId())))
                .blocked(Integer.valueOf(1).equals(existing.getBlocked()))
                .complianceStatus(existing.getComplianceStatus())
                .build();
    }

    public DeviceEntity findByFingerprint(long tenantId, String fingerprint) {
        if (fingerprint == null || fingerprint.isBlank()) {
            return null;
        }
        return deviceMapper.selectOne(new LambdaQueryWrapper<DeviceEntity>()
                .eq(DeviceEntity::getTenantId, tenantId)
                .eq(DeviceEntity::getFingerprint, fingerprint)
                .last("LIMIT 1"));
    }

    public DeviceEntity findById(long tenantId, Long deviceId) {
        DeviceEntity entity = deviceMapper.selectOne(new LambdaQueryWrapper<DeviceEntity>()
                .eq(DeviceEntity::getId, deviceId)
                .eq(DeviceEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "设备不存在");
        }
        return entity;
    }

    public boolean isKnownForUser(long tenantId, Long userId, String fingerprint) {
        if (userId == null || fingerprint == null || fingerprint.isBlank()) {
            return false;
        }
        DeviceEntity entity = findByFingerprint(tenantId, fingerprint);
        return entity != null && userId.equals(entity.getUserId());
    }

    /** 只读探测，不落库。风险评估应在 {@link #observe} 之前调用本方法。 */
    public DeviceSnapshot inspect(long tenantId, Long userId, String fingerprint) {
        DeviceEntity entity = findByFingerprint(tenantId, fingerprint);
        if (entity == null) {
            return DeviceSnapshot.builder()
                    .newForUser(true)
                    .newForTenant(true)
                    .trusted(false)
                    .blocked(false)
                    .complianceStatus(DeviceEntity.COMPLIANCE_UNKNOWN)
                    .build();
        }
        boolean newForUser = entity.getUserId() == null || (userId != null && !userId.equals(entity.getUserId()));
        return DeviceSnapshot.builder()
                .device(entity)
                .newForUser(newForUser)
                .newForTenant(false)
                .trusted(isTrustedNow(entity) && userId != null && userId.equals(entity.getUserId()))
                .blocked(Integer.valueOf(1).equals(entity.getBlocked()))
                .complianceStatus(entity.getComplianceStatus())
                .build();
    }

    public static boolean isTrustedNow(DeviceEntity entity) {
        return entity != null
                && Integer.valueOf(1).equals(entity.getTrusted())
                && entity.getTrustedUntil() != null
                && entity.getTrustedUntil().isAfter(LocalDateTime.now());
    }

    public DeviceEntity trust(long tenantId, Long userId, Long deviceId, Integer days) {
        DeviceEntity entity = findById(tenantId, deviceId);
        if (userId != null && entity.getUserId() != null && !userId.equals(entity.getUserId())) {
            throw new BizException(ErrorCode.FORBIDDEN, "只能信任自己的设备");
        }
        int trustDays = days == null || days <= 0 ? properties.getDefaultTrustDays() : days;
        trustDays = Math.min(trustDays, properties.getMaxTrustDays());
        LocalDateTime until = LocalDateTime.now().plusDays(trustDays);
        deviceMapper.update(null, new LambdaUpdateWrapper<DeviceEntity>()
                .eq(DeviceEntity::getId, entity.getId())
                .eq(DeviceEntity::getTenantId, tenantId)
                .set(DeviceEntity::getTrusted, 1)
                .set(DeviceEntity::getTrustedUntil, until));
        entity.setTrusted(1);
        entity.setTrustedUntil(until);
        return entity;
    }

    public void untrust(long tenantId, Long deviceId) {
        findById(tenantId, deviceId);
        deviceMapper.update(null, new LambdaUpdateWrapper<DeviceEntity>()
                .eq(DeviceEntity::getId, deviceId)
                .eq(DeviceEntity::getTenantId, tenantId)
                .set(DeviceEntity::getTrusted, 0)
                .set(DeviceEntity::getTrustedUntil, null));
    }

    public void setBlocked(long tenantId, Long deviceId, boolean blocked) {
        findById(tenantId, deviceId);
        deviceMapper.update(null, new LambdaUpdateWrapper<DeviceEntity>()
                .eq(DeviceEntity::getId, deviceId)
                .eq(DeviceEntity::getTenantId, tenantId)
                .set(DeviceEntity::getBlocked, blocked ? 1 : 0)
                .set(blocked, DeviceEntity::getTrusted, 0)
                .set(blocked, DeviceEntity::getTrustedUntil, null));
    }

    /** 预留给 EDR / MDM 上报合规状态。 */
    public DeviceEntity updateCompliance(long tenantId, Long deviceId, String status, Map<String, Object> detail) {
        DeviceEntity entity = findById(tenantId, deviceId);
        String normalized = status == null || status.isBlank()
                ? DeviceEntity.COMPLIANCE_UNKNOWN : status.trim().toUpperCase();
        if (!List.of(DeviceEntity.COMPLIANCE_COMPLIANT, DeviceEntity.COMPLIANCE_NON_COMPLIANT,
                DeviceEntity.COMPLIANCE_UNKNOWN).contains(normalized)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "合规状态只能是 COMPLIANT/NON_COMPLIANT/UNKNOWN");
        }
        deviceMapper.update(null, new LambdaUpdateWrapper<DeviceEntity>()
                .eq(DeviceEntity::getId, deviceId)
                .eq(DeviceEntity::getTenantId, tenantId)
                .set(DeviceEntity::getComplianceStatus, normalized)
                .set(DeviceEntity::getComplianceDetail, detail == null ? null : JsonUtils.toJson(detail)));
        entity.setComplianceStatus(normalized);
        return entity;
    }

    public List<DeviceEntity> listMine(long tenantId, long userId) {
        return deviceMapper.selectList(new LambdaQueryWrapper<DeviceEntity>()
                .eq(DeviceEntity::getTenantId, tenantId)
                .eq(DeviceEntity::getUserId, userId)
                .orderByDesc(DeviceEntity::getLastSeenAt));
    }

    public PageResult<DeviceEntity> pageAll(long tenantId, DeviceQuery query) {
        LambdaQueryWrapper<DeviceEntity> wrapper = new LambdaQueryWrapper<DeviceEntity>()
                .eq(DeviceEntity::getTenantId, tenantId);
        if (query != null) {
            if (query.getUserId() != null) {
                wrapper.eq(DeviceEntity::getUserId, query.getUserId());
            }
            if (query.getFingerprint() != null && !query.getFingerprint().isBlank()) {
                wrapper.eq(DeviceEntity::getFingerprint, query.getFingerprint().trim());
            }
            if (query.getIp() != null && !query.getIp().isBlank()) {
                wrapper.eq(DeviceEntity::getLastSeenIp, query.getIp().trim());
            }
            if (query.getComplianceStatus() != null && !query.getComplianceStatus().isBlank()) {
                wrapper.eq(DeviceEntity::getComplianceStatus, query.getComplianceStatus().trim().toUpperCase());
            }
            if (query.getTrusted() != null) {
                wrapper.eq(DeviceEntity::getTrusted, query.getTrusted() ? 1 : 0);
            }
            if (query.getBlocked() != null) {
                wrapper.eq(DeviceEntity::getBlocked, query.getBlocked() ? 1 : 0);
            }
            if (query.getKeyword() != null && !query.getKeyword().isBlank()) {
                String like = "%" + query.getKeyword().trim() + "%";
                wrapper.and(w -> w.like(DeviceEntity::getDeviceName, like)
                        .or().like(DeviceEntity::getBrowser, like)
                        .or().like(DeviceEntity::getOs, like)
                        .or().like(DeviceEntity::getLastSeenIp, like));
            }
        }
        long pageNum = query == null || query.getPageNum() < 1 ? 1 : query.getPageNum();
        long pageSize = query == null || query.getPageSize() < 1 ? 20 : Math.min(query.getPageSize(), 200);
        Page<DeviceEntity> page = deviceMapper.selectPage(new Page<>(pageNum, pageSize),
                wrapper.orderByDesc(DeviceEntity::getLastSeenAt));
        return PageResult.of(page.getRecords(), page.getTotal(), pageNum, pageSize);
    }

    public List<Map<String, Object>> complianceStats(long tenantId) {
        return deviceMapper.countByCompliance(tenantId);
    }

    public int countTrusted(long tenantId) {
        return deviceMapper.countTrusted(tenantId, LocalDateTime.now());
    }

    private String resolveDeviceName(String reported, String userAgent, String fallback) {
        if (reported != null && !reported.isBlank()) {
            return truncate(reported, 128);
        }
        String browser = IpUtils.userAgentBrowser(userAgent);
        String os = IpUtils.userAgentOs(userAgent);
        if ("unknown".equals(browser) && "unknown".equals(os)) {
            return fallback == null ? "未知设备" : fallback;
        }
        return truncate(browser + " on " + os, 128);
    }

    private String detectPlatform(String userAgent) {
        if (userAgent == null) {
            return null;
        }
        String ua = userAgent.toLowerCase();
        if (ua.contains("iphone") || ua.contains("ipad") || ua.contains("ios")) {
            return "iOS";
        }
        if (ua.contains("android")) {
            return "Android";
        }
        if (ua.contains("windows") || ua.contains("mac os") || ua.contains("linux")) {
            return "Desktop";
        }
        return "Other";
    }

    private String truncate(String value, int max) {
        if (value == null || value.length() <= max) {
            return value;
        }
        return value.substring(0, max);
    }

    public void requireReadable(Long resourceTenantId) {
        SecurityUtils.requireSameTenant(resourceTenantId);
    }
}
