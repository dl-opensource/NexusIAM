package com.nexusiam.auth.support;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

/**
 * 匿名认证接口的 Redis 固定窗口限流。
 *
 * <p>不复用现成组件的原因：{@code OtpService} 的计数器按（租户, 用户, 通道）落键，
 * 注册时用户尚不存在；{@code NhiRateLimiter} 是进程内 60 秒滑动窗口，多节点各自计数，
 * 对匿名接口等于把阈值乘以节点数。这里按 {@code INCR + EXPIRE} 实现全局固定窗口，
 * 与 OtpService.checkWindow 同一套实现。
 *
 * <p>Redis 不可用时直接抛错（fail closed）：匿名注册接口一旦失去限流，
 * 即成为无成本的账号批量创建入口，短暂拒绝优于失去该边界。会话本身也依赖 Redis，
 * 此时整个认证面已不可用。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AuthRateLimiter {

    private final StringRedisTemplate redis;

    /**
     * 计一次并判阈值。超限抛业务错误码 RATE_LIMITED，由 GlobalExceptionHandler
     * 转成 HTTP 200 + code=1005，不会变成 500 语义的 429。
     *
     * @param limit 阈值，&lt;= 0 表示不限流
     * @param action 中文动作名，拼进错误提示
     */
    public void acquire(String key, int windowSeconds, int limit, String action) {
        if (limit <= 0) {
            return;
        }
        Long count = increment(key, windowSeconds);
        if (count != null && count > limit) {
            log.warn("rate limited: key={} count={} limit={}", key, count, limit);
            throw new BizException(ErrorCode.RATE_LIMITED,
                    action + "过于频繁，请 " + retryAfterSeconds(key, windowSeconds) + " 秒后重试");
        }
    }

    /** 只读判阈值，不自增。用于「先校验再计失败次数」的验证码试错场景。 */
    public void rejectIfExhausted(String key, int limit, String action) {
        if (limit <= 0) {
            return;
        }
        long count = count(key);
        if (count >= limit) {
            log.warn("attempts exhausted: key={} count={} limit={}", key, count, limit);
            throw new BizException(ErrorCode.RATE_LIMITED, action + "失败次数过多，请稍后再试");
        }
    }

    /** 记一次失败。窗口到期自动清零，不需要显式重置。 */
    public void countFailure(String key, int windowSeconds) {
        increment(key, windowSeconds);
    }

    public long count(String key) {
        String value = redis.opsForValue().get(key);
        if (value == null || value.isBlank()) {
            return 0L;
        }
        try {
            return Long.parseLong(value.trim());
        } catch (NumberFormatException e) {
                        // 键被其他用途占用时按已达上限处理，避免限流被绕过
            log.warn("unexpected counter value under key {}", key);
            return Long.MAX_VALUE;
        }
    }

    private Long increment(String key, int windowSeconds) {
        Long count = redis.opsForValue().increment(key);
        if (count != null && count == 1L) {
            redis.expire(key, Duration.ofSeconds(Math.max(1, windowSeconds)));
        }
        return count;
    }

    /** 剩余等待秒数。键上没有 TTL（异常状态）时退回整窗，保证提示不会出现 0 秒。 */
    private long retryAfterSeconds(String key, int windowSeconds) {
        Long ttl = redis.getExpire(key, TimeUnit.SECONDS);
        if (ttl == null || ttl <= 0) {
            return Math.max(1, windowSeconds);
        }
        return ttl;
    }
}
