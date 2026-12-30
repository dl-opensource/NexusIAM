package com.nexusiam.session.spi;

/**
 * 口令变更自动吊销会话的线程内抑制开关。
 *
 * <p>{@code user.password.changed} 由口令服务在事务内发出，事件里不带自助改密的
 * {@code revokeOtherSessions} 开关，监听方无法判断用户是否明确要求保留其它设备的会话。
 * 由发起方在执行期间显式声明抑制，才能保证吊销语义只有一套、且该开关不被绕过。</p>
 *
 * <p>抑制状态只在本线程可见，{@link #enter(boolean)} 与 {@link #exit()} 必须成对出现在
 * try/finally 中：事件监听是同步的，且线程来自请求线程池，漏掉 exit 会污染后续请求。</p>
 */
public final class SessionRevocationScope {

    private static final ThreadLocal<Boolean> SUPPRESSED = new ThreadLocal<>();

    private SessionRevocationScope() {
    }

    /** 声明本线程后续的口令变更事件是否跳过自动吊销。 */
    public static void enter(boolean suppress) {
        SUPPRESSED.set(suppress);
    }

    /** 恢复默认（不抑制）。 */
    public static void exit() {
        SUPPRESSED.remove();
    }

    public static boolean suppressed() {
        return Boolean.TRUE.equals(SUPPRESSED.get());
    }
}
