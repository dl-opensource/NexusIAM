package com.nexusiam.common.retry;

import java.time.LocalDateTime;

/**
 * 出站投递重试的统一口径：租约认领 + 指数退避（1 小时封顶）+ 用尽即 DEAD。
 *
 * <p>三条出站链路（应用级 SCIM 开通、Webhook、同步出站）共用本口径：认领采用租约而非清空
 * {@code next_retry_at}，同步出站的重试由 {@code SyncPushRetryService} 按同一口径实现。
 * 口径不一致会使运维面对三种退避曲线与三种终态语义。</p>
 *
 * <p><b>退避必须封顶的原因。</b>{@code base * 2^(n-1)} 在 n=11 时是 base 的 1024 倍：
 * base=30 秒即 8.5 小时。对端短暂不可用时，一条投递会被推迟半天以上，
 * 台账中表现为「FAILED 且下次重试在次日」，与投递丢失难以区分。1 小时是
 * 对端故障通常在一小时内恢复与队列延迟不超过一天之间的折中。</p>
 *
 * <p><b>租约必须有下限的原因。</b>租约必须长于单次出站的最坏耗时（connect + read 超时），
 * 否则租约会在请求仍在进行中时到期，另一个节点领取同一行并发送第二次。60 秒高于各链路的
 * 超时上限；配置值小于该下限时一律抬到 60。</p>
 *
 * <p>本类只提供<b>纯策略</b>，不含 SQL：三条链路的台账表结构不同（开通在同一行累加
 * {@code attempts}，Webhook 每次尝试新插一行），认领语句无法共用，但退避时长、租约时长与
 * 用尽判定必须一致。</p>
 */
public final class OutboundRetryPolicy {

    /** 退避上限：1 小时。 */
    public static final int MAX_BACKOFF_SECONDS = 3600;

    /** 租约下限：60 秒，必须覆盖单次出站的最坏耗时。 */
    public static final int MIN_LEASE_SECONDS = 60;

    /** 指数位移上限，防止 {@code 1L << n} 在 n 很大时溢出成负数。 */
    private static final int MAX_SHIFT = 10;

    private OutboundRetryPolicy() {
    }

    /** 第 {@code attempts} 次失败后该等多少秒。{@code attempts} 从 1 起算。 */
    public static int backoffSeconds(int attempts, long baseSeconds) {
        long base = Math.max(1L, baseSeconds);
        long delay = base << Math.min(Math.max(attempts - 1, 0), MAX_SHIFT);
        return (int) Math.min(delay, MAX_BACKOFF_SECONDS);
    }

    /** 认领时把租约推到哪个时刻。 */
    public static LocalDateTime leaseUntil(LocalDateTime now, int leaseSeconds) {
        return now.plusSeconds(Math.max(MIN_LEASE_SECONDS, leaseSeconds));
    }

    /** 尝试次数是否已用尽——用尽即转 DEAD，不再自动重试。 */
    public static boolean exhausted(int attempts, int maxAttempts) {
        return attempts >= Math.max(1, maxAttempts);
    }
}