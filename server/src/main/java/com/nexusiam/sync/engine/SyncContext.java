package com.nexusiam.sync.engine;

/**
 * 同步执行期的线程内标记，是双向同步「回声抑制」的第一道闸。
 *
 * <p>{@code SyncEngine} 在调用 {@code UserWritePort} 前后包裹 {@link #begin}/{@link #end}。
 * 身份模块在写用户时会发布 {@code user.created} / {@code user.updated} 事件，而 Spring 的
 * {@code @EventListener} 默认在发布线程上同步执行 —— 因此 {@code OutboundPushService}
 * 只要读到本标记，就知道这次变更源自入站同步，绝不能又推回源系统形成 A→B→A 死循环。</p>
 *
 * <p>注意：{@code user.created} 的载荷里并没有 {@code source=sync} 标记
 * （只有 {@code user.updated} 有），所以单靠事件载荷判断是不够的，必须有这个线程内标记兜底。
 * 反过来，若推送逻辑被切到别的线程执行，线程标记会丢失，因此 {@code OutboundPushService}
 * 的监听方法本身保持同步，只把耗时的 HTTP 调用丢到线程池。</p>
 */
public final class SyncContext {

    /**
     * @param sourceId  触发变更的身份源
     * @param jobId     同步任务 ID
     * @param direction INBOUND / OUTBOUND
     */
    public record Marker(Long sourceId, Long jobId, String direction) {
    }

    private static final ThreadLocal<Marker> HOLDER = new ThreadLocal<>();

    private SyncContext() {
    }

    public static void begin(Long sourceId, Long jobId, String direction) {
        HOLDER.set(new Marker(sourceId, jobId, direction));
    }

    public static void end() {
        HOLDER.remove();
    }

    public static boolean inSync() {
        return HOLDER.get() != null;
    }

    public static Marker current() {
        return HOLDER.get();
    }

    public static Long sourceId() {
        Marker marker = HOLDER.get();
        return marker == null ? null : marker.sourceId();
    }

    public static Long jobId() {
        Marker marker = HOLDER.get();
        return marker == null ? null : marker.jobId();
    }

    public static String direction() {
        Marker marker = HOLDER.get();
        return marker == null ? null : marker.direction();
    }
}
