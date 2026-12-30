package com.nexusiam.nhi.service;

import com.nexusiam.common.util.IpUtils;
import com.nexusiam.config.AsyncConfig;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.nhi.entity.NhiApiKeyEntity;
import com.nexusiam.nhi.entity.NhiApiKeyUsageEntity;
import com.nexusiam.nhi.mapper.NhiApiKeyMapper;
import com.nexusiam.nhi.mapper.NhiApiKeyUsageMapper;
import com.nexusiam.nhi.support.NhiConstants;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.LocalDateTime;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * API Key 用量记录器。
 *
 * <p>{@code nxi_api_key_usage} 是「一次调用一行」的明细表，高频写。两项操作必须移出业务线程：</p>
 * <ol>
 *   <li>明细行落库：走 {@link AsyncConfig#EXECUTOR_AUDIT} 异步线程池，队列满时由
 *       CallerRunsPolicy 兜底（降低吞吐优于丢失用量证据）；</li>
 *   <li>{@code nxi_api_key} 上 last_used_at / last_used_ip / use_count 的回写：
 *       这行是热点行，每次调用都更新会使同一把 Key 的并发请求在行锁上排队。
 *       这里按 Key 做一分钟节流，把期间的次数累积为一个增量，一次性 {@code use_count = use_count + ?}。</li>
 * </ol>
 *
 * <p>请求维度（method / path / ip / user-agent）一律由调用方在请求线程上通过
 * {@link #currentRequest()} 同步捕获后传入：{@code RequestContextHolder} 是 ThreadLocal，
 * 不会被 {@code AsyncConfig} 的 TaskDecorator 带到异步线程里。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class NhiUsageRecorder {

    /** last_used 回写节流窗口 */
    private static final long TOUCH_THROTTLE_MILLIS = 60_000L;

    /** 节流状态最多跟踪多少把 Key，超出后清理陈旧条目，防止内存随 Key 数量无界增长 */
    private static final int MAX_TRACKED_KEYS = 20_000;

    private static final String UNKNOWN_METHOD = "UNKNOWN";
    private static final String UNKNOWN_PATH = "/";

    private final NhiApiKeyUsageMapper usageMapper;
    private final NhiApiKeyMapper apiKeyMapper;

    private final ConcurrentHashMap<Long, Long> lastTouchAt = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<Long, Long> pendingDelta = new ConcurrentHashMap<>();

    /** 请求维度快照，必须在请求线程上捕获。 */
    public record RequestInfo(String method, String path, String ip, String userAgent) {

        public static RequestInfo unknown() {
            return new RequestInfo(UNKNOWN_METHOD, UNKNOWN_PATH, null, null);
        }
    }

    /**
     * 读取当前 HTTP 请求维度。非 HTTP 线程（定时任务、内部调用）回落到占位值 ——
     * {@code method} / {@code path} 在表里是 NOT NULL，必须有值可写。
     */
    public static RequestInfo currentRequest() {
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        if (!(attributes instanceof ServletRequestAttributes servletAttributes)) {
            return RequestInfo.unknown();
        }
        HttpServletRequest request = servletAttributes.getRequest();
        String userAgent = request.getHeader("User-Agent");
        return new RequestInfo(
                request.getMethod(),
                truncate(request.getRequestURI(), 512),
                IpUtils.clientIp(request),
                userAgent == null ? null : truncate(userAgent, 512));
    }

    /**
     * 过滤器回调入口：一次已认证调用的用量。
     * 只有经 API Key 认证的主体才计入 —— 服务账号密钥、JWT 断言、mTLS 都不属于任何一把 Key。
     */
    @Async(AsyncConfig.EXECUTOR_AUDIT)
    public void recordUsage(UserPrincipal principal, String path, String method, int status,
                            long durationMs, RequestInfo request) {
        if (principal == null) {
            return;
        }
        Map<String, Object> attributes = principal.safeAttributes();
        Object pk = attributes.get(NhiConstants.ATTR_API_KEY_PK);
        if (!(pk instanceof Number number)) {
            return;
        }
        Object ref = attributes.get(NhiConstants.ATTR_API_KEY_REF);
        String resolvedPath = path == null ? request.path() : path;
        String resolvedMethod = method == null ? request.method() : method;
        persist(principal.getTenantId(), number.longValue(),
                ref == null ? null : String.valueOf(ref),
                classify(status), truncate(resolvedMethod, 8), truncate(resolvedPath, 512),
                status, request.ip(), request.userAgent(), durationMs);
    }

    /**
     * 认证阶段就地终结的调用（被限流、被拒绝），过滤器不会回调 {@link #recordUsage}，
     * 因此由认证服务主动记一笔，保证 {@code RATE_LIMITED} / {@code DENY} 也有据可查。
     */
    @Async(AsyncConfig.EXECUTOR_AUDIT)
    public void recordOutcome(NhiApiKeyEntity key, String result, int statusCode, long durationMs,
                              RequestInfo request) {
        if (key == null || key.getId() == null) {
            return;
        }
        persist(key.getTenantId(), key.getId(), key.getKeyId(), result,
                truncate(request.method(), 8), truncate(request.path(), 512),
                statusCode, request.ip(), request.userAgent(), durationMs);
    }

    private void persist(Long tenantId, Long apiKeyId, String keyId, String result, String method,
                         String path, int statusCode, String ip, String userAgent, long durationMs) {
        try {
            usageMapper.insert(NhiApiKeyUsageEntity.builder()
                    .tenantId(tenantId == null ? 0L : tenantId)
                    .apiKeyId(apiKeyId)
                    .keyId(keyId == null ? "" : keyId)
                    .method(method == null ? UNKNOWN_METHOD : method)
                    .path(path == null ? UNKNOWN_PATH : path)
                    .statusCode(statusCode)
                    .ip(ip)
                    .userAgent(userAgent)
                    .durationMs(durationMs < 0 ? 0 : (int) Math.min(durationMs, Integer.MAX_VALUE))
                    .result(result)
                    .build());
            touchThrottled(apiKeyId, ip);
        } catch (RuntimeException e) {
            // 用量流水写失败不能影响业务，但必须留痕：丢失用量证据本身就是可观测性事故
            log.error("写入 API Key 用量失败 apiKeyId={} result={}: {}", apiKeyId, result, e.getMessage());
        }
    }

    /**
     * 节流回写 {@code nxi_api_key} 的使用信息。
     *
     * <p>{@code use_count = use_count + ?} 由数据库原子完成，节流只影响 last_used_at 的精度
     * （最多滞后一个窗口），不会丢次数。</p>
     */
    private void touchThrottled(Long apiKeyId, String ip) {
        long now = System.currentTimeMillis();
        Long previous = lastTouchAt.putIfAbsent(apiKeyId, now);
        if (previous != null && now - previous < TOUCH_THROTTLE_MILLIS) {
            pendingDelta.merge(apiKeyId, 1L, Long::sum);
            return;
        }
        lastTouchAt.put(apiKeyId, now);
        Long backlog = pendingDelta.remove(apiKeyId);
        long delta = 1L + (backlog == null ? 0L : backlog);
        try {
            apiKeyMapper.touchUsage(apiKeyId, LocalDateTime.now(), ip, delta);
        } catch (RuntimeException e) {
            log.error("回写 API Key 使用信息失败 apiKeyId={}: {}", apiKeyId, e.getMessage());
        }
    }

    /**
     * 清理长时间不再出现的 Key 的节流状态。
     *
     * <p>丢条目之前必须先把攒下的增量落库：那些次数还没写进 use_count，
     * 直接 remove/clear 等于把「不会丢次数」这句承诺在这条路径上作废。</p>
     */
    @Scheduled(fixedDelay = 300_000L, initialDelay = 300_000L)
    void purgeThrottleState() {
        long deadline = System.currentTimeMillis() - TOUCH_THROTTLE_MILLIS * 2;
        Iterator<Map.Entry<Long, Long>> iterator = lastTouchAt.entrySet().iterator();
        while (iterator.hasNext()) {
            Map.Entry<Long, Long> entry = iterator.next();
            if (entry.getValue() < deadline) {
                flushPending(entry.getKey());
                iterator.remove();
            }
        }
        if (lastTouchAt.size() > MAX_TRACKED_KEYS) {
            log.warn("API Key 节流状态条目过多（{}），本轮全部重置", lastTouchAt.size());
            pendingDelta.keySet().forEach(this::flushPending);
            lastTouchAt.clear();
            pendingDelta.clear();
        }
    }

    /** 把节流窗口里攒下的次数补写进 use_count。失败只留痕，与 {@link #touchThrottled} 同一口径。 */
    private void flushPending(Long apiKeyId) {
        Long delta = pendingDelta.remove(apiKeyId);
        if (delta == null || delta == 0L) {
            return;
        }
        try {
            apiKeyMapper.addUsageCount(apiKeyId, LocalDateTime.now(), delta);
        } catch (RuntimeException e) {
            log.error("补写 API Key 用量增量失败 apiKeyId={} delta={}: {}", apiKeyId, delta, e.getMessage());
        }
    }

    /**
     * 把 HTTP 状态码折算成用量结果。
     *
     * <p>4xx 里只有 401/403/429 与凭证本身有关：404、400 说明凭证已经通过了认证，
     * 是业务层面的失败，记成 DENY 会把"Key 被拒"的统计口径彻底带偏。5xx 同理记 ALLOW。</p>
     */
    private static String classify(int statusCode) {
        if (statusCode == 429) {
            return NhiConstants.USAGE_RATE_LIMITED;
        }
        if (statusCode == 401 || statusCode == 403) {
            return NhiConstants.USAGE_DENY;
        }
        return NhiConstants.USAGE_ALLOW;
    }

    private static String truncate(String value, int max) {
        if (value == null || value.length() <= max) {
            return value;
        }
        return value.substring(0, max);
    }
}
