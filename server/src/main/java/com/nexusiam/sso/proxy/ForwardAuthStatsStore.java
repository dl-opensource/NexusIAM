package com.nexusiam.sso.proxy;

import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.Cursor;
import org.springframework.data.redis.core.HashOperations;
import org.springframework.data.redis.core.ScanOptions;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * Forward Auth 计数器（Redis）。
 *
 * <h2>为什么放行不写审计</h2>
 * <p>Forward Auth 是<b>每个页面请求都会打一次</b>的高频端点：一次带 20 个静态资源的页面加载
 * 就是 21 次判定。若放行也逐条写审计，审计表会在几天内被冲垮，哈希链计算（每次插入都要串行取
 * 前一条哈希）会成为登录风暴下的瓶颈，而真正有价值的「谁被拒了、为什么被拒」反而被淹没。
 * 这是真实发生过的运维事故，所以这里的取舍是：</p>
 * <ul>
 *   <li><b>拒绝</b>（401 / 403）→ 写审计（{@code AuditCategory.AUTHORIZATION}，
 *       {@code forward_auth.denied}），因为它是有安全意义的事件；</li>
 *   <li><b>放行</b> → 只在 Redis 里按「用户 + 路由」计数，不落审计。</li>
 * </ul>
 * <p>{@code GET /forward-auth/stats} 汇总近 24 小时（可调窗口）的放行 / 拒绝计数。</p>
 *
 * <h2>Redis 结构</h2>
 * <p>按小时分桶，TTL 25 小时（比 24 小时窗口多 1 小时，避免边界桶提前消失）：</p>
 * <ul>
 *   <li>{@code nxi:proxy:fa:agg:{yyyyMMddHH}} —— 小基数聚合桶，字段形如
 *       {@code allow:{tenantId}} / {@code deny:{tenantId}} /
 *       {@code allow:{tenantId}:route:{routeId}} / {@code deny:{tenantId}:route:{routeId}} /
 *       {@code deny:{tenantId}:reason:{reasonCode}}；</li>
 *   <li>{@code nxi:proxy:fa:ur:{yyyyMMddHH}} —— 「用户 + 路由」明细桶，字段形如
 *       {@code {tenantId}:{routeId}:{userId}}，用 HSCAN 有界读取，绝不 HGETALL 整桶。</li>
 * </ul>
 * <p>Redis 不可用时所有方法静默降级（计数丢弃、统计返回 0 并标记 {@code redisAvailable=false}），
 * 绝不因为统计功能不可用而阻断判定主流程。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ForwardAuthStatsStore {

    static final String AGG_PREFIX = "nxi:proxy:fa:agg:";
    static final String USER_ROUTE_PREFIX = "nxi:proxy:fa:ur:";

    private static final DateTimeFormatter HOUR = DateTimeFormatter.ofPattern("yyyyMMddHH");
    private static final Duration TTL = Duration.ofHours(25);
    private static final int MAX_WINDOW_HOURS = 72;
    /** 单次统计最多扫描多少个「用户+路由」明细字段，避免大租户场景下 stats 导致 Redis 过载 */
    private static final int MAX_USER_ROUTE_FIELDS = 20000;
    private static final int TOP_SUBJECTS = 20;
    private static final long NO_ROUTE = 0L;

    private final StringRedisTemplate redisTemplate;

    // ============================== 写入 ==============================

    /** 放行计数。只写 Redis，不写审计（原因见类注释）。 */
    public void recordAllow(long tenantId, Long routeId, Long userId) {
        try {
            String bucket = HOUR.format(LocalDateTime.now());
            HashOperations<String, Object, Object> hash = redisTemplate.opsForHash();
            increment(hash, AGG_PREFIX + bucket, "allow:" + tenantId);
            increment(hash, AGG_PREFIX + bucket, "allow:" + tenantId + ":route:" + route(routeId));
            increment(hash, USER_ROUTE_PREFIX + bucket,
                    tenantId + ":" + route(routeId) + ":" + (userId == null ? 0L : userId));
        } catch (Exception e) {
            log.debug("forward auth allow counter failed: {}", e.getMessage());
        }
    }

    /** 拒绝计数（同时由调用方写审计）。 */
    public void recordDeny(long tenantId, Long routeId, String reasonCode) {
        try {
            String bucket = HOUR.format(LocalDateTime.now());
            HashOperations<String, Object, Object> hash = redisTemplate.opsForHash();
            increment(hash, AGG_PREFIX + bucket, "deny:" + tenantId);
            increment(hash, AGG_PREFIX + bucket, "deny:" + tenantId + ":route:" + route(routeId));
            increment(hash, AGG_PREFIX + bucket, "deny:" + tenantId + ":reason:"
                    + (reasonCode == null || reasonCode.isBlank() ? "UNKNOWN" : reasonCode));
        } catch (Exception e) {
            log.debug("forward auth deny counter failed: {}", e.getMessage());
        }
    }

    /** 首次创建桶时才设置 TTL，避免每次自增都多一次往返。 */
    private void increment(HashOperations<String, Object, Object> hash, String key, String field) {
        Long value = hash.increment(key, field, 1L);
        if (value != null && value == 1L) {
            redisTemplate.expire(key, TTL);
        }
    }

    private static long route(Long routeId) {
        return routeId == null ? NO_ROUTE : routeId;
    }

    // ============================== 读取 ==============================

    /**
     * Redis 可用性探测（真实往返一次）。
     * Redis 承载 Spring Session，其不可用即意味着无法登录，因此计入 {@code /forward-auth/ready}。
     */
    public boolean healthy() {
        try {
            redisTemplate.hasKey(AGG_PREFIX + HOUR.format(LocalDateTime.now()));
            return true;
        } catch (Exception e) {
            log.warn("forward auth stats redis probe failed: {}", e.getMessage());
            return false;
        }
    }

    /**
     * 汇总最近 {@code hours} 小时的放行 / 拒绝计数。
     *
     * @param tenantId 为 null 表示不限租户（仅平台管理员可用），否则只统计该租户
     */
    public ForwardAuthStatsVO stats(Long tenantId, int hours) {
        int window = hours < 1 ? 24 : Math.min(hours, MAX_WINDOW_HOURS);
        ForwardAuthStatsVO vo = new ForwardAuthStatsVO();
        vo.setWindowHours(window);
        vo.setRedisAvailable(true);

        Map<String, Bucket> buckets = new TreeMap<>(Comparator.reverseOrder());
        Map<String, long[]> byRoute = new LinkedHashMap<>();     // tenantId:routeId -> [allow, deny]
        Map<String, Long> byReason = new LinkedHashMap<>();
        Map<String, Long> bySubject = new LinkedHashMap<>();

        LocalDateTime now = LocalDateTime.now();
        try {
            for (int i = 0; i < window; i++) {
                String bucketKey = HOUR.format(now.minusHours(i));
                Bucket bucket = buckets.computeIfAbsent(bucketKey, key -> new Bucket());
                Map<Object, Object> aggregate = redisTemplate.<Object, Object>opsForHash()
                        .entries(AGG_PREFIX + bucketKey);
                aggregate.forEach((field, value) -> {
                    long count = parseCount(value);
                    if (count == 0) {
                        return;
                    }
                    consumeAggregate(String.valueOf(field), count, tenantId, bucket, byRoute, byReason);
                });
                scanUserRoutes(bucketKey, tenantId, bySubject);
            }
        } catch (Exception e) {
            log.warn("read forward auth stats failed, degrading to empty result: {}", e.getMessage());
            vo.setRedisAvailable(false);
            vo.setNote("Redis 不可用，统计暂不可读：" + e.getMessage());
        }

        buckets.forEach((key, bucket) -> {
            ForwardAuthStatsVO.BucketStat item = new ForwardAuthStatsVO.BucketStat();
            item.setHour(key);
            item.setAllowed(bucket.allowed);
            item.setDenied(bucket.denied);
            vo.getHourly().add(item);
        });

        byRoute.forEach((key, counts) -> {
            String[] parts = key.split(":");
            ForwardAuthStatsVO.RouteStat item = new ForwardAuthStatsVO.RouteStat();
            item.setTenantId(Long.parseLong(parts[0]));
            item.setRouteId(Long.parseLong(parts[1]) == NO_ROUTE ? null : Long.parseLong(parts[1]));
            item.setAllowed(counts[0]);
            item.setDenied(counts[1]);
            vo.getByRoute().add(item);
        });
        vo.getByRoute().sort(Comparator.comparingLong(
                (ForwardAuthStatsVO.RouteStat item) -> item.getAllowed() + item.getDenied()).reversed());

        byReason.forEach((reason, count) -> {
            ForwardAuthStatsVO.ReasonStat item = new ForwardAuthStatsVO.ReasonStat();
            int cut = reason.indexOf(':');
            item.setTenantId(cut > 0 ? Long.parseLong(reason.substring(0, cut)) : null);
            item.setReason(cut > 0 ? reason.substring(cut + 1) : reason);
            item.setCount(count);
            vo.getByDenyReason().add(item);
        });
        vo.getByDenyReason().sort(Comparator.comparingLong(ForwardAuthStatsVO.ReasonStat::getCount).reversed());

        bySubject.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .limit(TOP_SUBJECTS)
                .forEach(entry -> {
                    String[] parts = entry.getKey().split(":");
                    ForwardAuthStatsVO.SubjectStat item = new ForwardAuthStatsVO.SubjectStat();
                    item.setTenantId(Long.parseLong(parts[0]));
                    item.setRouteId(parts.length > 1 && Long.parseLong(parts[1]) != NO_ROUTE
                            ? Long.parseLong(parts[1]) : null);
                    item.setUserId(parts.length > 2 && Long.parseLong(parts[2]) != 0L
                            ? Long.parseLong(parts[2]) : null);
                    item.setAllowed(entry.getValue());
                    vo.getTopSubjects().add(item);
                });

        vo.setAllowed(buckets.values().stream().mapToLong(bucket -> bucket.allowed).sum());
        vo.setDenied(buckets.values().stream().mapToLong(bucket -> bucket.denied).sum());
        return vo;
    }

    private void consumeAggregate(String field, long count, Long tenantId, Bucket bucket,
                                  Map<String, long[]> byRoute, Map<String, Long> byReason) {
        String[] parts = field.split(":");
        if (parts.length < 2) {
            return;
        }
        boolean allow = "allow".equals(parts[0]);
        boolean deny = "deny".equals(parts[0]);
        if (!allow && !deny) {
            return;
        }
        long owner = parseLongOr(parts[1], -1L);
        if (owner < 0 || (tenantId != null && owner != tenantId)) {
            return;
        }
        if (parts.length == 2) {
            // 只有租户总量字段计入小时汇总，否则会与各维度明细重复计数
            if (allow) {
                bucket.allowed += count;
            } else {
                bucket.denied += count;
            }
            return;
        }
        if (parts.length >= 4 && "route".equals(parts[2])) {
            long[] counts = byRoute.computeIfAbsent(owner + ":" + parts[3], key -> new long[2]);
            if (allow) {
                counts[0] += count;
            } else {
                counts[1] += count;
            }
        } else if (parts.length >= 4 && deny && "reason".equals(parts[2])) {
            byReason.merge(owner + ":" + parts[3], count, Long::sum);
        }
    }

    /** 有界扫描「用户+路由」明细桶，最多扫描 MAX_USER_ROUTE_FIELDS 个字段。 */
    private void scanUserRoutes(String bucketKey, Long tenantId, Map<String, Long> bySubject) {
        ScanOptions options = ScanOptions.scanOptions().count(500).build();
        int processed = 0;
        try (Cursor<Map.Entry<Object, Object>> cursor =
                     redisTemplate.<Object, Object>opsForHash().scan(USER_ROUTE_PREFIX + bucketKey, options)) {
            while (cursor.hasNext() && processed < MAX_USER_ROUTE_FIELDS) {
                Map.Entry<Object, Object> entry = cursor.next();
                processed++;
                String field = String.valueOf(entry.getKey());
                if (tenantId != null) {
                    int cut = field.indexOf(':');
                    if (cut <= 0 || parseLongOr(field.substring(0, cut), -1L) != tenantId) {
                        continue;
                    }
                }
                bySubject.merge(field, parseCount(entry.getValue()), Long::sum);
            }
        } catch (Exception e) {
            log.debug("scan forward auth user-route bucket {} failed: {}", bucketKey, e.getMessage());
        }
    }

    private static long parseCount(Object value) {
        if (value == null) {
            return 0L;
        }
        return parseLongOr(String.valueOf(value).trim(), 0L);
    }

    private static long parseLongOr(String value, long fallback) {
        if (value == null || value.isBlank()) {
            return fallback;
        }
        try {
            return Long.parseLong(value.trim().toLowerCase(Locale.ROOT));
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static final class Bucket {
        private long allowed;
        private long denied;
    }

    /** {@code GET /forward-auth/stats} 的返回结构。 */
    @Data
    public static class ForwardAuthStatsVO {

        private int windowHours;
        private boolean redisAvailable;
        private String note;
        private long allowed;
        private long denied;
        private List<RouteStat> byRoute = new ArrayList<>();
        private List<ReasonStat> byDenyReason = new ArrayList<>();
        private List<SubjectStat> topSubjects = new ArrayList<>();
        /** 按小时倒序（最近的桶在前） */
        private List<BucketStat> hourly = new ArrayList<>();

        @Data
        public static class RouteStat {
            private Long tenantId;
            private Long routeId;
            private String routeName;
            private long allowed;
            private long denied;
        }

        @Data
        public static class ReasonStat {
            private Long tenantId;
            private String reason;
            private long count;
        }

        @Data
        public static class SubjectStat {
            private Long tenantId;
            private Long routeId;
            private Long userId;
            private long allowed;
        }

        @Data
        public static class BucketStat {
            private String hour;
            private long allowed;
            private long denied;
        }
    }
}
