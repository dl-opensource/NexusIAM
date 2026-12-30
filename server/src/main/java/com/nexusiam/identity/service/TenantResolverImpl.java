package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.mapper.TenantMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 租户解析实现。每个请求都会经过 TenantResolveFilter 调用，
 * 因此用本地 ConcurrentHashMap 做短 TTL 缓存（正/负结果都缓存），
 * 租户数据变更时由 TenantService 主动失效。
 */
@Service
@RequiredArgsConstructor
public class TenantResolverImpl implements TenantResolver {

    private static final long TTL_MILLIS = 60_000L;
    private static final long NEGATIVE_TTL_MILLIS = 15_000L;
    private static final int MAX_CACHE_SIZE = 10_000;

    private final TenantMapper tenantMapper;

    @Value("${nexusiam.base-url:}")
    private String baseUrl;

    /**
     * 额外允许的租户域名后缀，逗号分隔。{@code base-url} 的 host 与其直接父域已经隐式允许，
     * 只有「租户用的是另一个已登记域名」（如 {@code acme.corp.example}）时才需要补充。
     */
    @Value("${nexusiam.tenant.domain-suffixes:}")
    private String extraDomainSuffixes;

    private final Map<String, CacheEntry> cache = new ConcurrentHashMap<>();

    /** 配置在启动期就固定，没有失效语义，算一次即可。 */
    private volatile List<String> domainSuffixCache;

    private record CacheEntry(Optional<TenantInfo> value, long expireAt) {
    }

    @Override
    public Optional<TenantInfo> resolveByCode(String code) {
        if (code == null || code.isBlank()) {
            return Optional.empty();
        }
        return cached("code:" + code.toLowerCase(), () -> load(
                new LambdaQueryWrapper<TenantEntity>()
                        .eq(TenantEntity::getCode, code.trim().toLowerCase())
                        .last("LIMIT 1")));
    }

    @Override
    public Optional<TenantInfo> resolveByDomain(String host) {
        if (host == null || host.isBlank()) {
            return Optional.empty();
        }
        String normalized = host.trim().toLowerCase();
        int colon = normalized.indexOf(':');
        if (colon > 0) {
            normalized = normalized.substring(0, colon);
        }
        String domain = normalized;
        return cached("domain:" + domain, () -> {
            // 第一优先：租户在控制台里登记过的域名，精确匹配
            Optional<TenantInfo> exact = load(new LambdaQueryWrapper<TenantEntity>()
                    .eq(TenantEntity::getDomain, domain)
                    .last("LIMIT 1"));
            if (exact.isPresent()) {
                return exact;
            }
            // 第二优先：租户子域 {tenantCode}.{已登记的后缀}，边界见 tenantCodeFromHost
            return tenantCodeFromHost(domain, hostOf(baseUrl), domainSuffixes())
                    .flatMap(this::resolveByCode);
        });
    }

    /**
     * 从主机名里取出租户编码；不是租户子域时返回 empty。
     *
     * <p><b>不得取第一段直接查 code</b>：Host 头由调用方可控，任何解析到本服务的域名
     * （自建的 {@code hzy.evil.com}，或将测试域名指向生产 IP）只要首段等于某个租户编码，即可取得该
     * 租户的门户，租户名、品牌、登录页配置全部回显，而地址栏为攻击者的域名，构成仿冒登录页。
     * 子域回落必须先验证 host 落在本服务自身的域名下，再取前缀。</p>
     *
     * <p>三个边界：
     * <ol>
     *   <li>根域本身（{@code base-url} 的 host）不按子域拆分，它是平台入口，不是某个租户的子域；</li>
     *   <li>前缀只能是<b>单段</b>：{@code a.b.example.com} 不推断为租户 {@code a.b}，此类域名要求显式登记；</li>
     *   <li>后缀按长度降序匹配，{@code hzy.nxi.example.com} 按 {@code nxi.example.com} 剥一级得到 {@code hzy}，
     *       而不是按 {@code example.com} 剥为 {@code hzy.nxi}。</li>
     * </ol>
     * 纯函数，不访问数据库，边界因此可由单测直接固定。</p>
     */
    static Optional<String> tenantCodeFromHost(String domain, String baseHost, List<String> suffixes) {
        if (domain == null || domain.isBlank() || suffixes == null || suffixes.isEmpty()) {
            return Optional.empty();
        }
        if (baseHost != null && !baseHost.isBlank() && domain.equalsIgnoreCase(baseHost.trim())) {
            return Optional.empty();
        }
        for (String suffix : suffixes) {
            String dotted = "." + suffix;
            if (!domain.endsWith(dotted)) {
                continue;
            }
            String label = domain.substring(0, domain.length() - dotted.length());
            if (label.isEmpty() || label.indexOf('.') >= 0) {
                return Optional.empty();
            }
            return Optional.of(label);
        }
        return Optional.empty();
    }

    /**
     * 允许作为租户根域的后缀：{@code base-url} 的 host、它的直接父域，加上显式补充的项。
     *
     * <p>父域只取至少三段的：{@code example.com} 的父域是 {@code com}，属于公共后缀，
     * 作为租户根域等同于放行全网。{@code nxi.example.com} 的父域 {@code example.com} 仍属本服务自有域，
     * 放行该域才能使 {@code acme.example.com} 这类不带环境前缀的租户域名继续可用。</p>
     */
    private List<String> domainSuffixes() {
        List<String> cachedSuffixes = domainSuffixCache;
        if (cachedSuffixes != null) {
            return cachedSuffixes;
        }
        List<String> computed = suffixesOf(hostOf(baseUrl), extraDomainSuffixes);
        domainSuffixCache = computed;
        return computed;
    }

    static List<String> suffixesOf(String baseHost, String extra) {
        LinkedHashSet<String> suffixes = new LinkedHashSet<>();
        if (baseHost != null && !baseHost.isBlank()) {
            String base = baseHost.trim().toLowerCase();
            suffixes.add(base);
            int dot = base.indexOf('.');
            if (dot > 0 && base.indexOf('.', dot + 1) > 0) {
                suffixes.add(base.substring(dot + 1));
            }
        }
        if (extra != null) {
            for (String item : extra.split(",")) {
                String suffix = item.trim().toLowerCase();
                if (!suffix.isEmpty()) {
                    suffixes.add(suffix);
                }
            }
        }
        return suffixes.stream()
                .sorted(Comparator.comparingInt(String::length).reversed())
                .toList();
    }

    /** 从配置的绝对地址里取 host（小写）；配的不是 URL（或为空）时返回 null，子域回落随之关闭。 */
    static String hostOf(String url) {
        if (url == null || url.isBlank()) {
            return null;
        }
        try {
            String host = URI.create(url.trim()).getHost();
            return host == null ? null : host.toLowerCase();
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    @Override
    public Optional<TenantInfo> resolveById(Long tenantId) {
        if (tenantId == null || tenantId <= 0) {
            return Optional.empty();
        }
        return cached("id:" + tenantId, () -> load(
                new LambdaQueryWrapper<TenantEntity>()
                        .eq(TenantEntity::getId, tenantId)
                        .last("LIMIT 1")));
    }

    @Override
    public Optional<TenantInfo> resolveDefault() {
        return cached("default", () -> load(
                new LambdaQueryWrapper<TenantEntity>()
                        .eq(TenantEntity::getIsDefault, 1)
                        .orderByAsc(TenantEntity::getId)
                        .last("LIMIT 1")));
    }

    public void evictAll() {
        cache.clear();
        domainSuffixCache = null;
    }

    private Optional<TenantInfo> cached(String key, java.util.function.Supplier<Optional<TenantInfo>> loader) {
        long now = System.currentTimeMillis();
        CacheEntry entry = cache.get(key);
        if (entry != null && entry.expireAt() > now) {
            return entry.value();
        }
        Optional<TenantInfo> loaded = loader.get();
        if (cache.size() > MAX_CACHE_SIZE) {
            cache.clear();
        }
        cache.put(key, new CacheEntry(loaded,
                now + (loaded.isPresent() ? TTL_MILLIS : NEGATIVE_TTL_MILLIS)));
        return loaded;
    }

    private Optional<TenantInfo> load(LambdaQueryWrapper<TenantEntity> wrapper) {
        TenantEntity entity = tenantMapper.selectOne(wrapper);
        if (entity == null) {
            return Optional.empty();
        }
        return Optional.of(toInfo(entity));
    }

    /**
     * 到期时刻必须带出去：判定发生在每次请求（{@link TenantInfo#isActive()}），
     * 而不是在这里算一次布尔值——缓存的条目可以活 60 秒，租户可以在其中间过期。
     */
    private TenantInfo toInfo(TenantEntity entity) {
        return new TenantInfo(
                entity.getId(),
                entity.getCode(),
                entity.getName(),
                entity.getStatus(),
                Integer.valueOf(1).equals(entity.getFederationEnabled()),
                entity.getExpireAt(),
                // 接口速率配额随解析结果一起带出去：限流在请求过滤器里，不能再回查一次库（见 TenantInfo#apiRpm）
                entity.getMaxApiRpm());
    }
}
