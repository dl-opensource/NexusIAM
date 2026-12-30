package com.nexusiam.session.impl;

import com.nexusiam.mfa.impl.RedisKeys;
import com.nexusiam.session.impl.entity.SessionEntity;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 会话活跃态存储。Redis 是权威来源（带 TTL 自动过期），
 * nxi_session 只是可查询镜像，两边由 SessionService 保持一致。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SessionRedisStore {

    private static final String FIELD_TENANT = "tenantId";
    private static final String FIELD_USER = "userId";
    private static final String FIELD_PRINCIPAL_NAME = "principalName";
    private static final String FIELD_PRINCIPAL_TYPE = "principalType";
    private static final String FIELD_SESSION_TYPE = "sessionType";
    private static final String FIELD_IP = "ip";
    private static final String FIELD_GEO = "geoLocation";
    private static final String FIELD_DEVICE_FP = "deviceFp";
    private static final String FIELD_DEVICE_NAME = "deviceName";
    private static final String FIELD_USER_AGENT = "userAgent";
    private static final String FIELD_BROWSER = "browser";
    private static final String FIELD_OS = "os";
    private static final String FIELD_AUTH_METHOD = "authMethod";
    private static final String FIELD_MFA_USED = "mfaUsed";
    private static final String FIELD_RISK_LEVEL = "riskLevel";
    private static final String FIELD_HIJACK = "hijackSuspected";
    private static final String FIELD_LOGIN_AT = "loginAt";
    private static final String FIELD_LAST_ACCESS = "lastAccessAt";
    private static final String FIELD_ABSOLUTE_EXPIRE = "absoluteExpireAt";
    private static final String FIELD_IDLE_EXPIRE = "idleExpireAt";
    private static final String FIELD_STATUS = "status";
    private static final String FIELD_NETWORK_SEGMENT = "networkSegment";

    private final StringRedisTemplate redis;
    private final SessionProperties properties;

    public void put(SessionEntity entity, Duration ttl) {
        String key = RedisKeys.session(entity.getId());
        Map<String, String> fields = new LinkedHashMap<>();
        put(fields, FIELD_TENANT, entity.getTenantId());
        put(fields, FIELD_USER, entity.getUserId());
        put(fields, FIELD_PRINCIPAL_NAME, entity.getPrincipalName());
        put(fields, FIELD_PRINCIPAL_TYPE, entity.getPrincipalType());
        put(fields, FIELD_SESSION_TYPE, entity.getSessionType());
        put(fields, FIELD_IP, entity.getIp());
        put(fields, FIELD_GEO, entity.getGeoLocation());
        put(fields, FIELD_DEVICE_FP, entity.getDeviceFp());
        put(fields, FIELD_DEVICE_NAME, entity.getDeviceName());
        put(fields, FIELD_USER_AGENT, entity.getUserAgent());
        put(fields, FIELD_BROWSER, entity.getBrowser());
        put(fields, FIELD_OS, entity.getOs());
        put(fields, FIELD_AUTH_METHOD, entity.getAuthMethod());
        put(fields, FIELD_MFA_USED, entity.getMfaUsed());
        put(fields, FIELD_RISK_LEVEL, entity.getRiskLevel());
        put(fields, FIELD_HIJACK, entity.getHijackSuspected());
        put(fields, FIELD_LOGIN_AT, entity.getLoginAt());
        put(fields, FIELD_LAST_ACCESS, entity.getLastAccessAt());
        put(fields, FIELD_ABSOLUTE_EXPIRE, entity.getAbsoluteExpireAt());
        put(fields, FIELD_IDLE_EXPIRE, entity.getIdleExpireAt());
        put(fields, FIELD_STATUS, entity.getStatus());
        put(fields, FIELD_NETWORK_SEGMENT, com.nexusiam.device.DeviceService.networkSegment(entity.getIp()));
        try {
            redis.opsForHash().putAll(key, fields);
            redis.expire(key, ttl.plusSeconds(Math.max(0, properties.getRedisTtlPaddingSeconds())));
            if (entity.getTenantId() != null && entity.getUserId() != null) {
                String index = RedisKeys.userSessions(entity.getTenantId(), entity.getUserId());
                redis.opsForSet().add(index, entity.getId());
                redis.expire(index, ttl.plusSeconds(Math.max(0, properties.getRedisTtlPaddingSeconds())));
            }
        } catch (Exception e) {
            log.warn("写入会话活跃态失败 {}: {}", entity.getId(), e.getMessage());
        }
    }

    public SessionEntity find(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return null;
        }
        try {
            Map<Object, Object> raw = redis.opsForHash().entries(RedisKeys.session(sessionId));
            if (raw == null || raw.isEmpty()) {
                return null;
            }
            return fromHash(sessionId, raw);
        } catch (Exception e) {
            log.debug("读取会话活跃态失败 {}: {}", sessionId, e.getMessage());
            return null;
        }
    }

    public boolean isActive(String sessionId) {
        return find(sessionId) != null;
    }

    public void touch(String sessionId, LocalDateTime lastAccessAt, LocalDateTime idleExpireAt) {
        String key = RedisKeys.session(sessionId);
        try {
            Map<String, String> fields = new LinkedHashMap<>();
            put(fields, FIELD_LAST_ACCESS, lastAccessAt);
            put(fields, FIELD_IDLE_EXPIRE, idleExpireAt);
            redis.opsForHash().putAll(key, fields);
        } catch (Exception e) {
            log.debug("续期会话活跃态失败 {}: {}", sessionId, e.getMessage());
        }
    }

    public void markHijack(String sessionId) {
        try {
            redis.opsForHash().put(RedisKeys.session(sessionId), FIELD_HIJACK, "1");
        } catch (Exception ignored) {
            // 标记失败不阻断主流程
        }
    }

    public void remove(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return;
        }
        try {
            redis.delete(RedisKeys.session(sessionId));
            redis.delete(RedisKeys.sessionApps(sessionId));
        } catch (Exception e) {
            log.debug("删除会话活跃态失败 {}: {}", sessionId, e.getMessage());
        }
    }

    public Set<String> sessionIdsOf(Long tenantId, Long userId) {
        if (tenantId == null || userId == null) {
            return new LinkedHashSet<>();
        }
        try {
            Set<String> ids = redis.opsForSet().members(RedisKeys.userSessions(tenantId, userId));
            return ids == null ? new LinkedHashSet<>() : ids;
        } catch (Exception e) {
            return new LinkedHashSet<>();
        }
    }

    public void removeFromIndex(Long tenantId, Long userId, String sessionId) {
        if (tenantId == null || userId == null || sessionId == null) {
            return;
        }
        try {
            redis.opsForSet().remove(RedisKeys.userSessions(tenantId, userId), sessionId);
        } catch (Exception ignored) {
            // 索引清理失败由数据库兜底
        }
    }

    /** 记录该会话登录过哪些应用，单点登出时按此逐个通知。 */
    public void recordApp(String sessionId, Long appId) {
        if (sessionId == null || appId == null) {
            return;
        }
        try {
            String key = RedisKeys.sessionApps(sessionId);
            redis.opsForSet().add(key, String.valueOf(appId));
            Long ttl = redis.getExpire(RedisKeys.session(sessionId), java.util.concurrent.TimeUnit.SECONDS);
            redis.expire(key, Duration.ofSeconds(ttl == null || ttl <= 0 ? 3600 : ttl));
        } catch (Exception e) {
            log.debug("记录会话应用失败 {} app {}: {}", sessionId, appId, e.getMessage());
        }
    }

    public List<Long> appsOf(String sessionId) {
        List<Long> result = new ArrayList<>();
        if (sessionId == null) {
            return result;
        }
        try {
            Set<String> members = redis.opsForSet().members(RedisKeys.sessionApps(sessionId));
            if (members != null) {
                for (String member : members) {
                    try {
                        result.add(Long.valueOf(member));
                    } catch (NumberFormatException ignored) {
                        // 忽略非法成员
                    }
                }
            }
        } catch (Exception ignored) {
            // 读取失败时由数据库回退
        }
        return result;
    }

    private SessionEntity fromHash(String sessionId, Map<Object, Object> raw) {
        SessionEntity entity = new SessionEntity();
        entity.setId(sessionId);
        entity.setTenantId(longOf(raw.get(FIELD_TENANT)));
        entity.setUserId(longOf(raw.get(FIELD_USER)));
        entity.setPrincipalName(stringOf(raw.get(FIELD_PRINCIPAL_NAME)));
        entity.setPrincipalType(stringOf(raw.get(FIELD_PRINCIPAL_TYPE)));
        entity.setSessionType(stringOf(raw.get(FIELD_SESSION_TYPE)));
        entity.setIp(stringOf(raw.get(FIELD_IP)));
        entity.setGeoLocation(stringOf(raw.get(FIELD_GEO)));
        entity.setDeviceFp(stringOf(raw.get(FIELD_DEVICE_FP)));
        entity.setDeviceName(stringOf(raw.get(FIELD_DEVICE_NAME)));
        entity.setUserAgent(stringOf(raw.get(FIELD_USER_AGENT)));
        entity.setBrowser(stringOf(raw.get(FIELD_BROWSER)));
        entity.setOs(stringOf(raw.get(FIELD_OS)));
        entity.setAuthMethod(stringOf(raw.get(FIELD_AUTH_METHOD)));
        entity.setMfaUsed(stringOf(raw.get(FIELD_MFA_USED)));
        entity.setRiskLevel(stringOf(raw.get(FIELD_RISK_LEVEL)));
        String hijack = stringOf(raw.get(FIELD_HIJACK));
        entity.setHijackSuspected("1".equals(hijack) ? 1 : 0);
        entity.setLoginAt(timeOf(raw.get(FIELD_LOGIN_AT)));
        entity.setLastAccessAt(timeOf(raw.get(FIELD_LAST_ACCESS)));
        entity.setAbsoluteExpireAt(timeOf(raw.get(FIELD_ABSOLUTE_EXPIRE)));
        entity.setIdleExpireAt(timeOf(raw.get(FIELD_IDLE_EXPIRE)));
        entity.setStatus(stringOf(raw.get(FIELD_STATUS)));
        return entity;
    }

    private static void put(Map<String, String> fields, String key, Object value) {
        if (value == null) {
            return;
        }
        fields.put(key, value instanceof LocalDateTime time ? time.toString() : String.valueOf(value));
    }

    private static String stringOf(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private static Long longOf(Object value) {
        if (value == null) {
            return null;
        }
        try {
            return Long.valueOf(String.valueOf(value));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static LocalDateTime timeOf(Object value) {
        if (value == null) {
            return null;
        }
        try {
            return LocalDateTime.parse(String.valueOf(value));
        } catch (Exception e) {
            return null;
        }
    }

    public static long epochSecond(LocalDateTime time) {
        return time == null ? 0 : time.atZone(ZoneId.systemDefault()).toEpochSecond();
    }
}
