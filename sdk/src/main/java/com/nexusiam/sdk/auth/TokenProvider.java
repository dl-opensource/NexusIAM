package com.nexusiam.sdk.auth;

/**
 * 令牌来源。
 *
 * <p>定义为接口以支持替换令牌来源。默认实现是
 * {@link ClientCredentialsTokenProvider}（用 client_id/secret 获取令牌）；
 * 调用方已持有令牌时，实现本接口返回该令牌，无需再次换取。</p>
 */
public interface TokenProvider {

    /**
     * 获取当前可用的令牌，必要时由实现自行刷新。
     *
     * <p>实现必须支持并发调用：同一个 SDK 实例由 Web 容器的多个线程共用。</p>
     */
    AccessToken currentToken();

    /**
     * 将当前令牌标记为作废，下一次 {@link #currentToken()} 必须重新获取。
     *
     * <p>传输层收到 401 时调用本方法，随后重试一次。无缓存或缓存不影响正确性的实现可留空。</p>
     */
    default void invalidate() {
        // 默认空实现
    }
}
