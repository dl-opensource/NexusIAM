package com.nexusiam.auth.oidc;

/**
 * 「接下来这一次 {@code save} 是我方主动吊销，不是 SAS 自己的状态变更」。
 *
 * <p>为什么需要它：管控服务吊销令牌的顺序是<b>先写台账、再调 {@code authorizationService.save}</b>，
 * 而那次 save 会经过装饰器。此时请求路径是 {@code /api/v1/oidc-tokens/{id}/revoke}，
 * 不是 {@code /oauth2/revoke}，装饰器只能看到「有一个 access token 被作废了、又没有新的签出来」——
 * 这个形状与 {@code redirect_uri} 不匹配触发的毒码保护<b>一模一样</b>，
 * 于是会被推导成 {@code CODE_POISONED}，把一次管理员吊销记成 SAS 自我保护。</p>
 *
 * <p>用 ThreadLocal 而不是 request attribute：会话处置联动那条路
 * （{@code SessionRevocationListener} 的 {@code @TransactionalEventListener}）跑在发布者线程上，
 * 未必有请求上下文；批量吊销也是一次线程内连做 N 次 save。房屋先例是
 * {@code SessionRevocationScope}，同一个问题同一个解法。</p>
 *
 * <p>{@code run} 在 finally 里清理，绝不让标记漏到同一线程后续的无关操作上——
 * 线程池里的线程是复用的。</p>
 */
public final class OidcRevocationScope {

    private static final ThreadLocal<Source> CURRENT = new ThreadLocal<>();

    private OidcRevocationScope() {
    }

    /**
     * 一次主动吊销的来由。
     *
     * @param revokeSource 取值见 {@link OidcRevokeSource}
     * @param reason       管理员填的理由，或联动触发时的说明
     * @param actor        操作人；系统联动时为 null，交给审计的 enrich 去解析
     */
    public record Source(String revokeSource, String reason, String actor) {
    }

    /** 在标记生效期间执行 {@code action}；无论成功失败都清理标记。 */
    public static void run(Source source, Runnable action) {
        call(source, () -> {
            action.run();
            return null;
        });
    }

    /**
     * 在标记生效期间执行 {@code action} 并返回其结果；无论成功失败都清理标记。
     *
     * <p>与 {@link #run} 并存是因为吊销那条路要返回「是否真的作废了令牌」，
     * 用 {@code Runnable} 版本就得再绕一层可变容器把结果带出来。</p>
     */
    public static <T> T call(Source source, java.util.function.Supplier<T> action) {
        Source previous = CURRENT.get();
        CURRENT.set(source);
        try {
            return action.get();
        } finally {
            if (previous == null) {
                CURRENT.remove();
            } else {
                CURRENT.set(previous);
            }
        }
    }

    /** 当前线程上是否有主动吊销标记。 */
    public static Source current() {
        return CURRENT.get();
    }

    /** 只取来源名，没有标记时返回 null。供阶段推导使用。 */
    public static String currentSource() {
        Source source = CURRENT.get();
        return source == null ? null : source.revokeSource();
    }
}
