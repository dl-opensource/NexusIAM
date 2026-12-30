package com.nexusiam.sdk.auth;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * 已获取的 access_token 及其有效性判定所需的元数据。
 *
 * @param value     令牌原文。用于 {@code Authorization} 头，不得写入日志。
 * @param expiresAt 绝对过期时间；服务端未返回 {@code expires_in} 时按保守值推算。
 * @param scopes    令牌中 {@code scope} 声明的副本，用于定位全部接口返回 2013 的原因。
 */
public record AccessToken(String value, Instant expiresAt, List<String> scopes) {

    /**
     * 服务端未返回 {@code expires_in} 时的兜底有效期。
     *
     * <p>取值明显偏短：额外换取令牌的代价为一次内网往返，
     * 而使用已过期令牌调用会使每个请求先失败一次才触发刷新。</p>
     */
    private static final Duration FALLBACK_TTL = Duration.ofMinutes(5);

    public AccessToken {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("access_token 不能为空");
        }
        scopes = scopes == null ? List.of() : List.copyOf(scopes);
        expiresAt = expiresAt == null ? Instant.now().plus(FALLBACK_TTL) : expiresAt;
    }

    /**
     * 按给定提前量判断是否需要换取令牌。
     *
     * <p>提前量非零：令牌在服务端过期时，本机 {@code expiresAt} 可能仍余数秒，
     * 该区间内的调用会收到 2014。</p>
     */
    public boolean isExpired(Duration skew) {
        Duration margin = skew == null ? Duration.ZERO : skew;
        return !Instant.now().plus(margin).isBefore(expiresAt);
    }

    /** 令牌是否包含该 scope。 */
    public boolean hasScope(String scope) {
        return scopes.contains(scope);
    }

    @Override
    public String toString() {
        // 仅输出描述信息：该对象的 toString 会进入日志与异常消息
        return "AccessToken{expiresAt=" + expiresAt + ", scopes=" + scopes + ", value=<redacted>}";
    }
}
