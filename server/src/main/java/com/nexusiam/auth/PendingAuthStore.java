package com.nexusiam.auth;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.LocalDateTime;

/**
 * 待验证票据存取。Redis 不可用时退化为内存缓存，保证登录链路不因缓存故障整体中断。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class PendingAuthStore {

    private static final String KEY_PREFIX = "nxi:auth:pending:";

    private final RedisTemplate<String, Object> redisTemplate;

    @Value("${nexusiam.mfa.pending-token-ttl-seconds:300}")
    private int ttlSeconds;

    private final java.util.Map<String, PendingAuthentication> fallback = new java.util.concurrent.ConcurrentHashMap<>();

    public String create(PendingAuthentication pending) {
        String token = CodecUtils.randomToken(32);
        pending.setToken(token);
        pending.setCreatedAt(LocalDateTime.now());
        pending.setExpiresAt(LocalDateTime.now().plusSeconds(ttlSeconds));
        try {
            redisTemplate.opsForValue().set(KEY_PREFIX + token, pending, Duration.ofSeconds(ttlSeconds));
        } catch (Exception e) {
            log.warn("Redis 写入待验证票据失败，退化为内存缓存: {}", e.getMessage());
            fallback.put(token, pending);
        }
        return token;
    }

    public PendingAuthentication find(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        Object value = null;
        try {
            value = redisTemplate.opsForValue().get(KEY_PREFIX + token);
        } catch (Exception e) {
            log.warn("Redis 读取待验证票据失败，尝试内存缓存: {}", e.getMessage());
        }
        PendingAuthentication pending = value instanceof PendingAuthentication p ? p : fallback.get(token);
        if (pending == null) {
            return null;
        }
        if (pending.getExpiresAt() != null && pending.getExpiresAt().isBefore(LocalDateTime.now())) {
            delete(token);
            return null;
        }
        return pending;
    }

    public PendingAuthentication require(String token) {
        PendingAuthentication pending = find(token);
        if (pending == null) {
            throw new BizException(ErrorCode.TOKEN_EXPIRED, "登录票据无效或已过期，请重新登录");
        }
        return pending;
    }

    public PendingAuthentication requireStage(String token, String stage) {
        PendingAuthentication pending = require(token);
        if (!stage.equals(pending.getStage())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "票据类型不匹配");
        }
        return pending;
    }

    public void update(PendingAuthentication pending) {
        if (pending.getToken() == null) {
            return;
        }
        long remaining = pending.getExpiresAt() == null
                ? ttlSeconds
                : Math.max(1, Duration.between(LocalDateTime.now(), pending.getExpiresAt()).toSeconds());
        try {
            redisTemplate.opsForValue().set(KEY_PREFIX + pending.getToken(), pending, Duration.ofSeconds(remaining));
        } catch (Exception e) {
            fallback.put(pending.getToken(), pending);
        }
    }

    public void delete(String token) {
        if (token == null || token.isBlank()) {
            return;
        }
        fallback.remove(token);
        try {
            redisTemplate.delete(KEY_PREFIX + token);
        } catch (Exception e) {
            log.debug("删除待验证票据失败: {}", e.getMessage());
        }
    }

    public int ttlSeconds() {
        return ttlSeconds;
    }
}
