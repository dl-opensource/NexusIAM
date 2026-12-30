package com.nexusiam.sso.federation.service;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;

import java.time.Duration;

/**
 * 匿名联邦端点被按来源 IP 限流。
 *
 * <p>它是 {@link BizException} 的子类，但调用方必须<b>在自己的 {@code catch (BizException)} 之前</b>
 * 先接住它：这两个端点的既有分流把 {@code BizException} 判成「参数或记录不对」（400/404），
 * 而限流是「现在太多、稍后再来」，语义与状态码都不一样。</p>
 *
 * @param retryAfter 建议的重试间隔，取自计数键的剩余 TTL
 * @param limit      当前窗口阈值，只用于给运维看的提示文本
 */
public class FederationRateLimitedException extends BizException {

    private final Duration retryAfter;
    private final int limit;

    public FederationRateLimitedException(Duration retryAfter, int limit) {
        super(ErrorCode.RATE_LIMITED, "操作过于频繁，请在 "
                + Math.max(1L, retryAfter == null ? 60L : retryAfter.getSeconds()) + " 秒后重试");
        this.retryAfter = retryAfter;
        this.limit = limit;
    }

    public Duration retryAfter() {
        return retryAfter;
    }

    public int limit() {
        return limit;
    }
}
