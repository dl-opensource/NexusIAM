package com.nexusiam.mfa.impl;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.JsonUtils;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * MFA 中间态：第一因子通过但 MFA 未完成时，把上下文暂存到 Redis。
 * 匿名放行接口必须凭 sessionId 换取这里的上下文，等价于一道 CSRF 防护。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class MfaPendingStore {

    private final StringRedisTemplate redis;
    private final MfaProperties mfaProperties;

    @Data
    @Builder
    public static class PendingMfa {
        private String sessionId;
        private Long tenantId;
        private Long userId;
        private String username;
        private Long appId;
        private String ip;
        private String userAgent;
        private String deviceFingerprint;
        private int riskScore;
        private String riskLevel;
        private Long mfaPolicyId;
        private List<String> availableFactors;
        private String preferredFactor;
        /** 第一因子是否为无密码（Passkey / Magic Link） */
        private boolean firstFactorPasswordless;
        private boolean trustedDevice;
        private int remainingAttempts;
        private int failureCount;
        private long createdAt;
        /** 最近一次下发的挑战 ID */
        private String lastChallengeId;
    }

    public PendingMfa save(PendingMfa pending) {
        if (pending == null || pending.getSessionId() == null || pending.getSessionId().isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "缺少 sessionId");
        }
        if (pending.getCreatedAt() <= 0) {
            pending.setCreatedAt(System.currentTimeMillis());
        }
        if (pending.getAvailableFactors() == null) {
            pending.setAvailableFactors(new ArrayList<>());
        }
        redis.opsForValue().set(RedisKeys.mfaPending(pending.getSessionId()),
                JsonUtils.toJson(toMap(pending)),
                Duration.ofSeconds(Math.max(30, mfaProperties.getAdaptive().getPendingTtlSeconds())));
        return pending;
    }

    public PendingMfa find(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return null;
        }
        String json = redis.opsForValue().get(RedisKeys.mfaPending(sessionId));
        if (json == null || json.isBlank()) {
            return null;
        }
        Map<String, Object> map = JsonUtils.toMap(json);
        if (map.isEmpty()) {
            return null;
        }
        return PendingMfa.builder()
                .sessionId(sessionId)
                .tenantId(longValue(map.get("tenantId")))
                .userId(longValue(map.get("userId")))
                .username(stringValue(map.get("username")))
                .appId(longValue(map.get("appId")))
                .ip(stringValue(map.get("ip")))
                .userAgent(stringValue(map.get("userAgent")))
                .deviceFingerprint(stringValue(map.get("deviceFingerprint")))
                .riskScore(intValue(map.get("riskScore")))
                .riskLevel(stringValue(map.get("riskLevel")))
                .mfaPolicyId(longValue(map.get("mfaPolicyId")))
                .availableFactors(stringList(map.get("availableFactors")))
                .preferredFactor(stringValue(map.get("preferredFactor")))
                .firstFactorPasswordless(Boolean.TRUE.equals(map.get("firstFactorPasswordless")))
                .trustedDevice(Boolean.TRUE.equals(map.get("trustedDevice")))
                .remainingAttempts(intValue(map.get("remainingAttempts")))
                .failureCount(intValue(map.get("failureCount")))
                .createdAt(intValue(map.get("createdAt")))
                .lastChallengeId(stringValue(map.get("lastChallengeId")))
                .build();
    }

    /** 读取并要求「第一因子已通过」，否则拒绝匿名接口继续。 */
    public PendingMfa require(String sessionId) {
        PendingMfa pending = find(sessionId);
        if (pending == null) {
            throw new BizException(ErrorCode.UNAUTHENTICATED, "登录状态已失效，请重新登录");
        }
        return pending;
    }

    public void remove(String sessionId) {
        if (sessionId != null && !sessionId.isBlank()) {
            redis.delete(RedisKeys.mfaPending(sessionId));
        }
    }

    public PendingMfa recordFailure(String sessionId) {
        PendingMfa pending = find(sessionId);
        if (pending == null) {
            return null;
        }
        pending.setFailureCount(pending.getFailureCount() + 1);
        if (pending.getRemainingAttempts() > 0) {
            pending.setRemainingAttempts(pending.getRemainingAttempts() - 1);
        }
        return save(pending);
    }

    public PendingMfa recordChallenge(String sessionId, String challengeId) {
        PendingMfa pending = find(sessionId);
        if (pending == null) {
            return null;
        }
        pending.setLastChallengeId(challengeId);
        return save(pending);
    }

    public long ttlSeconds(String sessionId) {
        Long ttl = redis.getExpire(RedisKeys.mfaPending(sessionId), java.util.concurrent.TimeUnit.SECONDS);
        return ttl == null || ttl < 0 ? 0 : ttl;
    }

    private static Map<String, Object> toMap(PendingMfa pending) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("tenantId", pending.getTenantId());
        map.put("userId", pending.getUserId());
        map.put("username", pending.getUsername());
        map.put("appId", pending.getAppId());
        map.put("ip", pending.getIp());
        map.put("userAgent", pending.getUserAgent());
        map.put("deviceFingerprint", pending.getDeviceFingerprint());
        map.put("riskScore", pending.getRiskScore());
        map.put("riskLevel", pending.getRiskLevel());
        map.put("mfaPolicyId", pending.getMfaPolicyId());
        map.put("availableFactors", pending.getAvailableFactors());
        map.put("preferredFactor", pending.getPreferredFactor());
        map.put("firstFactorPasswordless", pending.isFirstFactorPasswordless());
        map.put("trustedDevice", pending.isTrustedDevice());
        map.put("remainingAttempts", pending.getRemainingAttempts());
        map.put("failureCount", pending.getFailureCount());
        map.put("createdAt", pending.getCreatedAt());
        map.put("lastChallengeId", pending.getLastChallengeId());
        return map;
    }

    private static Long longValue(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value instanceof String text && !text.isBlank()) {
            try {
                return Long.valueOf(text.trim());
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return null;
    }

    private static int intValue(Object value) {
        Long parsed = longValue(value);
        return parsed == null ? 0 : parsed.intValue();
    }

    private static String stringValue(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    @SuppressWarnings("unchecked")
    private static List<String> stringList(Object value) {
        if (value instanceof List<?> list) {
            List<String> result = new ArrayList<>();
            for (Object item : list) {
                if (item != null) {
                    result.add(String.valueOf(item));
                }
            }
            return result;
        }
        return new ArrayList<>();
    }
}
