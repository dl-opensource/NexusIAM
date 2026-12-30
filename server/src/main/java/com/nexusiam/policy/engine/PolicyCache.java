package com.nexusiam.policy.engine;

import com.nexusiam.mfa.impl.RedisKeys;
import com.nexusiam.policy.entity.PolicyEntity;
import com.nexusiam.policy.mapper.PolicyMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 策略缓存：本地 ConcurrentHashMap + 数据库版本签名 + TTL + 跨节点变更信号四重失效。
 *
 * <p>版本签名取 {@code COUNT(*) : MAX(updated_at)}，签名未变则仅续期不重新编译；
 * 本进程内的写操作调用 {@link #invalidate(Long)} 立即失效。</p>
 *
 * <p>签名与 TTL 只在本节点缓存过期后才查库，其他节点最迟需等待
 * {@code nexusiam.policy.engine.cache-seconds}（默认 60 秒）才能感知策略变更；策略是授权决策的依据，
 * 撤销一条放行规则后其它节点仍会放行一分钟。因此写操作向 Redis 写入一个变更信号，各节点定时读取，
 * 将窗口压缩到 {@code nexusiam.policy.engine.revision-poll-ms}（默认 2 秒）。
 *
 * <p><b>轮询一个 key，不使用 Redis pub/sub</b>：本仓 Redis 一律按类型注入
 * {@code StringRedisTemplate} / {@code RedisTemplate}，没有一处直接取 {@code RedisConnectionFactory}，
 * 集成测试正是依靠这一点把两个模板换成进程内实现（见 {@code testsupport.InMemoryCacheConfiguration}）。
 * pub/sub 的监听容器需要连接工厂，而测试排除了 {@code RedisAutoConfiguration}，该 Bean 不存在。
 * 轮询也不进入鉴权热路径：读策略仍是纯内存命中，一次 GET 只发生在调度线程上。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class PolicyCache {

    private final PolicyMapper policyMapper;
    private final PolicyEngineProperties properties;
    private final StringRedisTemplate redis;

    private final Map<Long, Entry> cache = new ConcurrentHashMap<>();
    private final AtomicLong localRevision = new AtomicLong();
    private final AtomicLong hitCount = new AtomicLong();
    private final AtomicLong missCount = new AtomicLong();

    /** 最近一次读取到的跨节点信号；null 表示尚未读到，首次读到只记录不失效。 */
    private volatile String seenRevision;

    private record Entry(List<CompiledPolicy> policies, String signature, long revision, long loadedAt) {
    }

    /** 取租户可见的全部启用策略（含平台级 tenant_id = 0），已按 priority 升序。 */
    public List<CompiledPolicy> policiesFor(Long tenantId) {
        long tenant = tenantId == null ? 0L : tenantId;
        Entry entry = cache.get(tenant);
        long ttlMillis = properties.safeCacheSeconds() * 1000L;
        if (entry != null && entry.revision() == localRevision.get()
                && System.currentTimeMillis() - entry.loadedAt() < ttlMillis) {
            hitCount.incrementAndGet();
            return entry.policies();
        }
        missCount.incrementAndGet();
        return reload(tenant, ttlMillis);
    }

    private List<CompiledPolicy> reload(long tenant, long ttlMillis) {
        synchronized (cache) {
            Entry existing = cache.get(tenant);
            if (existing != null && existing.revision() == localRevision.get()
                    && System.currentTimeMillis() - existing.loadedAt() < ttlMillis) {
                return existing.policies();
            }
            String signature = readSignature(tenant);
            long now = System.currentTimeMillis();
            if (existing != null && signature != null && signature.equals(existing.signature())) {
                Entry renewed = new Entry(existing.policies(), signature, localRevision.get(), now);
                cache.put(tenant, renewed);
                return renewed.policies();
            }
            try {
                List<PolicyEntity> entities = policyMapper.selectActivePolicies(tenant);
                List<CompiledPolicy> compiled = new ArrayList<>(entities.size());
                for (PolicyEntity entity : entities) {
                    compiled.add(PolicyCompiler.compile(entity));
                }
                compiled.sort(Comparator.comparingInt(CompiledPolicy::priority)
                        .thenComparing(p -> p.tenantId() == null ? 0L : p.tenantId())
                        .thenComparing(p -> p.id() == null ? 0L : p.id()));
                cache.put(tenant, new Entry(List.copyOf(compiled), signature, localRevision.get(), now));
                log.debug("policy cache reloaded for tenant {}: {} policies", tenant, compiled.size());
                return cache.get(tenant).policies();
            } catch (Exception e) {
                log.error("load policies for tenant {} failed: {}", tenant, e.getMessage());
                if (existing != null) {
                    cache.put(tenant, new Entry(existing.policies(), existing.signature(),
                            localRevision.get(), now));
                    return existing.policies();
                }
                return List.of();
            }
        }
    }

    private String readSignature(long tenant) {
        try {
            return policyMapper.selectRevisionSignature(tenant);
        } catch (Exception e) {
            log.debug("read policy revision signature failed: {}", e.getMessage());
            return null;
        }
    }

    /** 写操作后调用：租户级失效，并通知其它节点。tenantId 为 0 或 null 时清空全部（平台策略影响所有租户）。 */
    public void invalidate(Long tenantId) {
        invalidateLocal(tenantId);
        publish(tenantId == null || tenantId == 0L ? "*" : String.valueOf(tenantId));
    }

    public void invalidateAll() {
        invalidateLocal(null);
        publish("*");
    }

    /**
     * 只失效本进程，不发信号。
     *
     * <p>收到其他节点的广播时走这条路径：若走 {@link #invalidate(Long)} 会把信号再发一遍，
     * 各节点相互转发，缓存持续处于刚被清空的状态。</p>
     */
    private void invalidateLocal(Long tenantId) {
        localRevision.incrementAndGet();
        if (tenantId == null || tenantId == 0L) {
            cache.clear();
            return;
        }
        cache.remove(tenantId);
        cache.remove(0L);
    }

    private void publish(String scope) {
        String signal = scope + ":" + UUID.randomUUID();
        try {
            redis.opsForValue().set(RedisKeys.policyRevision(), signal);
            // 本节点刚写入的值不再作为「其他节点的变更」处理
            seenRevision = signal;
        } catch (Exception e) {
            // Redis 不可用时退回 TTL + 签名失效：授权不得因缓存广播失败而中断
            log.warn("广播策略变更失败，其它节点将在 TTL 到期后感知: {}", e.getMessage());
        }
    }

    /**
     * 读跨节点变更信号。首次读到只记录基线——那时本进程缓存还是空的，失效没有意义。
     */
    @Scheduled(fixedDelayString = "${nexusiam.policy.engine.revision-poll-ms:2000}")
    public void pollRemoteRevision() {
        String signal;
        try {
            signal = redis.opsForValue().get(RedisKeys.policyRevision());
        } catch (Exception e) {
            log.debug("读取策略变更信号失败: {}", e.getMessage());
            return;
        }
        if (signal == null || signal.equals(seenRevision)) {
            return;
        }
        boolean baseline = seenRevision == null;
        seenRevision = signal;
        if (baseline) {
            return;
        }
        int separator = signal.indexOf(':');
        String scope = separator < 0 ? signal : signal.substring(0, separator);
        if ("*".equals(scope)) {
            invalidateLocal(null);
            return;
        }
        try {
            invalidateLocal(Long.parseLong(scope));
        } catch (NumberFormatException e) {
            // 无法识别的信号按最保守方式处理：全量清空一次，代价仅为重新编译
            log.warn("无法识别的策略变更信号 {}，按全量失效处理", signal);
            invalidateLocal(null);
        }
    }

    public Map<String, Object> stats() {
        Map<String, Object> stats = new java.util.LinkedHashMap<>();
        stats.put("tenantsCached", cache.size());
        stats.put("policiesCached", cache.values().stream().mapToInt(e -> e.policies().size()).sum());
        stats.put("hitCount", hitCount.get());
        stats.put("missCount", missCount.get());
        stats.put("localRevision", localRevision.get());
        stats.put("cacheSeconds", properties.safeCacheSeconds());
        return stats;
    }
}
