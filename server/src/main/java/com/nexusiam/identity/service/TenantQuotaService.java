package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.service.AppService;
import com.nexusiam.asset.mapper.FileAssetMapper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantQuotaGuard;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.mapper.UserMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 租户配额：四类上限的唯一判定出处 —— 用户数、应用数、存储量、接口速率。统一口径：
 * <ul>
 *   <li><b>{@code 0} 表示不限</b>（负数在入参校验里已被拒，这里仍按 {@code <= 0} 兜一次）。</li>
 *   <li><b>平台租户（{@code tenant_id = 0}）不受限</b>，不靠特判：它在 {@code nxi_tenant} 里没有行，
 *       {@code selectById} 拿不到配额，四项一起放开。平台自己的应用、文件、请求不受客户套餐限制。</li>
 *   <li><b>超限一律抛 {@link ErrorCode#QUOTA_EXCEEDED}</b>，文案带上上限、当前用量与处置建议，
 *       便于直接找平台管理员扩容而不是排查权限或网络。</li>
 * </ul>
 *
 * <p>四类放在一个类里是为了对外表现一致：同一个错误码、同一种 {@code 0 = 不限}、同一个用量快照。
 * 分散到四个服务会出现语义不同的「不限」（0 / -1 / null）。
 *
 * <p>接口速率不落在业务动作上而落在每个请求上，因此实现 {@link TenantQuotaGuard}，由
 * {@code TenantRateLimitFilter} 每请求问一次。计数在 Redis（{@code INCR + EXPIRE} 固定窗口），
 * 多节点共享同一份计数；进程内计数器会把阈值乘以节点数。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class TenantQuotaService implements TenantQuotaGuard {

    /** 接口速率的窗口长度：固定窗口 60 秒。 */
    private static final int API_WINDOW_SECONDS = 60;
    /** 计数键的存活时间：比窗口多留一分钟，够跨过窗口边界，又不会在 Redis 里堆历史键。 */
    private static final Duration API_KEY_TTL = Duration.ofSeconds(API_WINDOW_SECONDS * 2L);
    /** Redis 不可用时「放行」的 WARN 最短间隔：整站流量不该把日志刷成一片。 */
    private static final long FAIL_OPEN_WARN_INTERVAL_MILLIS = 60_000L;
    /**
     * 应用上限的本地缓存时长，与 {@code TenantResolver} 的租户缓存同一量级。
     * 正常改动由 {@link #evictAppQuota} 立即失效，该 TTL 仅作为补充（例如其它位置直接修改数据库）。
     */
    private static final long APP_LIMIT_CACHE_MILLIS = 60_000L;

    private static final long MEBIBYTE = 1024L * 1024L;

    private final TenantMapper tenantMapper;
    private final UserMapper userMapper;
    private final AppMapper appMapper;
    private final FileAssetMapper fileAssetMapper;
    private final StringRedisTemplate redis;
    /** 接口速率读它的 60 秒本地缓存；取不到（模块未装配）时按不限处理。 */
    private final Optional<TenantResolver> tenantResolver;

    private volatile long lastFailOpenWarnAt;

    /**
     * client_id → (应用主键, 每分钟上限)。令牌端点是全站最热的路径，不能每个请求多查一次库。
     *
     * <p><b>只缓存查得到的应用</b>，所以条目数天然被注册应用数封顶。缓存未命中的 client_id
     * 会让任意字符串都变成一个新键——那是攻击者可控的输入，等于给了一个撑爆堆的把手。
     * 未注册 client_id 的代价与改动前一致：{@code TenantResolveFilter} 本来也要查一次。</p>
     */
    private final Map<String, AppLimit> appLimits = new ConcurrentHashMap<>();

    /** client_id → 应用主键与上限，带过期时刻。 */
    private record AppLimit(long appId, int limit, long expiresAt) {
    }

    // ============================== 写入路径的检查点 ==============================

    /**
     * 用户数配额。{@code UserService} 的建号与 CSV 导入两条路径都经过这里。
     *
     * <p>比较的是 {@code count >= max}：上限 100 表示「至多 100 个」，不是「第 101 个才拦」。</p>
     */
    public void checkUserQuota(Long tenantId) {
        TenantEntity tenant = quotaRow(tenantId);
        int limit = limitOf(tenant == null ? null : tenant.getMaxUsers());
        if (limit <= 0) {
            return;
        }
        long count = userMapper.countByTenant(tenantId);
        if (count >= limit) {
            throw new BizException(ErrorCode.QUOTA_EXCEEDED,
                    "租户用户数已达配额上限(" + limit + ")，请扩容或清理用户");
        }
    }

    /** 应用数配额。{@code AppService#create} 在落库之前调用。 */
    public void checkAppQuota(Long tenantId) {
        TenantEntity tenant = quotaRow(tenantId);
        int limit = limitOf(tenant == null ? null : tenant.getMaxApps());
        if (limit <= 0) {
            return;
        }
        long count = countApps(tenantId);
        if (count >= limit) {
            throw new BizException(ErrorCode.QUOTA_EXCEEDED,
                    "租户应用数已达配额上限(" + limit + ")，请扩容或删除不再使用的应用");
        }
    }

    /**
     * 存储量配额。{@code AssetService#upload} 在真正写存储之前调用。
     *
     * <p><b>先计算已有量与本次量之和再判定，而不是只判已有量。</b>只判已有量时，
     * 配额剩余 1 KB 仍可上传 10 MB 的文件，上限不具约束力。上传后再判定同样不可行：
     * 文件已落盘，能否删除取决于后续每一步是否成功。</p>
     *
     * <p><b>计入的是 {@code nxi_file_asset.size_bytes} 的合计</b>，即已登记的资产。
     * 图片变体（favicon / 导航 / 登录页 / 邮件四个尺寸）只写存储后端、不插入行，因此不计入，
     * 这是刻意的取舍：为其插入行会改变「文件资产」页的语义（该页一条资产对应一个用户上传的文件）。
     * 代价是极限情况下实际占用磁盘略高于配额值，量级为一个图片的几个缩略图。</p>
     */
    public void checkStorageQuota(Long tenantId, long incomingBytes) {
        TenantEntity tenant = quotaRow(tenantId);
        long limit = limitOf(tenant == null ? null : tenant.getMaxStorageBytes());
        if (limit <= 0) {
            return;
        }
        long used = sumStorageBytes(tenantId);
        if (used + Math.max(0L, incomingBytes) > limit) {
            throw new BizException(ErrorCode.QUOTA_EXCEEDED,
                    "租户存储用量已达配额上限(" + humanBytes(limit) + ")，当前已用 " + humanBytes(used)
                            + "，本次上传 " + humanBytes(Math.max(0L, incomingBytes))
                            + "；请扩容或清理文件资产");
        }
    }

    // ============================== 接口速率（每个请求） ==============================

    /**
     * 为一次请求计一次数并判阈值。
     *
     * <p><b>租户取自请求解析结果</b>（{@link TenantContext#tenantId()}），而非生效租户：
     * 该过滤器运行在 {@code ActAsTenantFilter} 之前，此时没有切换态。该维度也是正确维度：
     * 平台管理员切换到租户 B 操作时，请求本身仍解析在平台租户上（{@code tenant_id = 0}），
     * 因此不占用 B 的配额，B 自身的流量全部计入 B。</p>
     *
     * <p><b>Redis 不可用时放行（fail open），并限频记 WARN。</b>该策略与本工程
     * 失败即关闭的原则不同，是刻意设计：配额是<b>商业约束</b>，不是安全边界。登录限流
     * （{@code AuthRateLimiter}）采用 fail-closed，因为放行即构成无成本的爆破入口；此处放行
     * 的后果只是某个租户在一分钟内多调用几次 API。反之，将配额判定依赖上游存储时，
     * 一次 Redis 短暂异常会使整个平台的 API 全部返回 429，其代价大于一分钟的配额超出。
     * 由于处置是放行而非拒绝，此处只记 WARN，不写审计：一次存储故障不应在审计链上
     * 留下数万条超配额记录。</p>
     */
    @Override
    public ApiQuota acquireApiRequest(long tenantId) {
        int limit = apiLimitOf(tenantId);
        if (limit <= 0) {
            return ApiQuota.unlimited();
        }
        long bucket = Instant.now().getEpochSecond() / API_WINDOW_SECONDS;
        String key = apiKey(tenantId, bucket);
        long count;
        try {
            Long value = redis.opsForValue().increment(key);
            if (value == null) {
                return ApiQuota.unlimited();
            }
            if (value == 1L) {
                redis.expire(key, API_KEY_TTL);
            }
            count = value;
        } catch (RuntimeException e) {
            warnFailOpenOnce(tenantId, e);
            return ApiQuota.unlimited();
        }
        if (count > limit) {
            return ApiQuota.rejected(limit, count, retryAfterSeconds());
        }
        return ApiQuota.allowed(limit, count);
    }

    /**
     * 为一次协议端点请求按应用计数。与 {@link #acquireApiRequest} 是两道独立的闸门，同时生效。
     *
     * <p>上限存在应用的协议参数 JSON 里（{@code rateLimitRpm}），由 {@code AppService} 归一化；
     * 这里只负责读出来判阈值。查不到 client_id、平台租户的应用、上限 {@code <= 0} 一律不限——
     * 未注册的 client_id 是正常输入，该由授权服务器回 {@code invalid_client}，不该在这里变成 429。</p>
     */
    @Override
    public ApiQuota acquireAppRequest(String clientId) {
        if (clientId == null || clientId.isBlank()) {
            return ApiQuota.unlimited();
        }
        AppLimit target = appLimitOf(clientId.trim());
        if (target == null || target.limit() <= 0) {
            return ApiQuota.unlimited();
        }
        long bucket = Instant.now().getEpochSecond() / API_WINDOW_SECONDS;
        String key = appApiKey(target.appId(), bucket);
        long count;
        try {
            Long value = redis.opsForValue().increment(key);
            if (value == null) {
                return ApiQuota.unlimited();
            }
            if (value == 1L) {
                redis.expire(key, API_KEY_TTL);
            }
            count = value;
        } catch (RuntimeException e) {
            warnFailOpenOnce("clientId=" + clientId, e);
            return ApiQuota.unlimited();
        }
        if (count > target.limit()) {
            return ApiQuota.rejected(target.limit(), count, retryAfterSeconds());
        }
        return ApiQuota.allowed(target.limit(), count);
    }

    /**
     * 应用协议参数改动后立即移除缓存条目。缺少该步骤时，管理员将失控的接入方限制到 60 次/分钟
     * 需等待缓存自然过期才生效，而立即生效正是该功能的目的。
     */
    public void evictAppQuota(String clientId) {
        if (clientId != null && !clientId.isBlank()) {
            appLimits.remove(clientId.trim());
        }
    }

    /**
     * 某应用当前窗口的已计数与上限，供「应用管理 → 用量」抽屉显示。只读，不自增，
     * 读取用量不得消耗接入方的额度。
     *
     * <p>返回 {@code [limit, used]}；查不到应用或读不到计数时对应位置为 0。
     * 上限 0 表示不限，此时 used 仍是真实计数。</p>
     */
    public long[] appRateSnapshot(String clientId) {
        if (clientId == null || clientId.isBlank()) {
            return new long[]{0L, 0L};
        }
        AppLimit target = appLimitOf(clientId.trim());
        if (target == null) {
            return new long[]{0L, 0L};
        }
        long used = 0L;
        try {
            String value = redis.opsForValue()
                    .get(appApiKey(target.appId(), Instant.now().getEpochSecond() / API_WINDOW_SECONDS));
            if (value != null && !value.isBlank()) {
                used = Long.parseLong(value.trim());
            }
        } catch (RuntimeException e) {
            log.debug("读取应用接口速率计数失败: clientId={}, error={}", clientId, e.getMessage());
        }
        return new long[]{target.limit(), used};
    }

    // ============================== 用量快照 ==============================

    /**
     * 一次算齐四类配额的用量与上限，供「平台设置 → 租户」的用量抽屉使用。
     *
     * <p>键名一半是「用量」一半是「上限」（{@code userCount/maxUsers}、{@code appCount/maxApps}…），
     * 与既有的 {@code stats} 字段保持兼容：老前端只读 {@code userCount} / {@code maxUsers}，
     * 新增的三组它不认识也不会出错。</p>
     */
    public Map<String, Object> usage(Long tenantId) {
        TenantEntity tenant = quotaRow(tenantId);
        Map<String, Object> usage = new LinkedHashMap<>();
        usage.put("tenantId", tenantId);
        usage.put("userCount", userMapper.countByTenant(tenantId));
        usage.put("maxUsers", limitOf(tenant == null ? null : tenant.getMaxUsers()));
        usage.put("appCount", countApps(tenantId));
        usage.put("maxApps", limitOf(tenant == null ? null : tenant.getMaxApps()));
        usage.put("storageBytes", sumStorageBytes(tenantId));
        usage.put("maxStorageBytes", limitOf(tenant == null ? null : tenant.getMaxStorageBytes()));
        usage.put("apiRpmCount", currentApiCount(tenantId));
        usage.put("maxApiRpm", limitOf(tenant == null ? null : tenant.getMaxApiRpm()));
        return usage;
    }

    // ============================== 内部 ==============================

    /** 配额行。查不到（平台租户、已删除的租户）返回 null，调用方一律按「不限」处理。 */
    private TenantEntity quotaRow(Long tenantId) {
        return tenantId == null || tenantId <= TenantContext.PLATFORM_TENANT_ID
                ? null
                : tenantMapper.selectById(tenantId);
    }

    /**
     * 接口速率的上限。走解析器的缓存而不是查库：这条路径每个请求都要走一遍。
     * 解析不到（平台租户、不存在）一律不限。
     */
    private int apiLimitOf(long tenantId) {
        if (tenantId <= TenantContext.PLATFORM_TENANT_ID) {
            return 0;
        }
        TenantResolver resolver = tenantResolver.orElse(null);
        if (resolver == null) {
            return 0;
        }
        try {
            return resolver.resolveById(tenantId).map(TenantResolver.TenantInfo::apiRpm).orElse(0);
        } catch (RuntimeException e) {
            // 解析器自己出问题不该变成一次全站 429：与 Redis 不可用同一口径
            warnFailOpenOnce(tenantId, e);
            return 0;
        }
    }

    /**
     * 应用的上限。查库走 client_id 的唯一键，与 {@code AppService#findByClientId} 同一条查询
     * （刻意跨租户：client_id 全局唯一，协议层此刻还不知道租户是谁）。
     * 查不到返回 null，查库本身出问题按不限处理——与 Redis 不可用同一口径。
     */
    private AppLimit appLimitOf(String clientId) {
        long now = System.currentTimeMillis();
        AppLimit cached = appLimits.get(clientId);
        if (cached != null && cached.expiresAt() > now) {
            return cached;
        }
        AppEntity app;
        try {
            app = appMapper.selectOne(new LambdaQueryWrapper<AppEntity>()
                    .eq(AppEntity::getClientId, clientId)
                    .orderByDesc(AppEntity::getId)
                    .last("LIMIT 1"));
        } catch (RuntimeException e) {
            warnFailOpenOnce("clientId=" + clientId, e);
            return null;
        }
        if (app == null || app.getId() == null) {
            appLimits.remove(clientId);
            return null;
        }
        // 平台租户的应用与租户配额同一口径：不受商业套餐约束
        int limit = app.getTenantId() != null && app.getTenantId() <= TenantContext.PLATFORM_TENANT_ID
                ? 0
                : AppService.rateLimitRpmOf(JsonUtils.toMap(app.getJwtConfig()));
        AppLimit entry = new AppLimit(app.getId(), limit, now + APP_LIMIT_CACHE_MILLIS);
        appLimits.put(clientId, entry);
        return entry;
    }

    /** 当前窗口已计数。只读，不自增；取不到时返回 0（界面显示 0，而不是「—」）。 */
    private long currentApiCount(long tenantId) {
        if (tenantId <= TenantContext.PLATFORM_TENANT_ID) {
            return 0;
        }
        try {
            String value = redis.opsForValue().get(apiKey(tenantId, Instant.now().getEpochSecond() / API_WINDOW_SECONDS));
            return value == null || value.isBlank() ? 0L : Long.parseLong(value.trim());
        } catch (RuntimeException e) {
            log.debug("读取租户接口速率计数失败: tenantId={}, error={}", tenantId, e.getMessage());
            return 0L;
        }
    }

    private long countApps(Long tenantId) {
        Long count = appMapper.selectCount(new LambdaQueryWrapper<AppEntity>()
                .eq(AppEntity::getTenantId, tenantId));
        return count == null ? 0L : count;
    }

    private long sumStorageBytes(Long tenantId) {
        return fileAssetMapper.sumSizeBytesByTenant(tenantId);
    }

    private static String apiKey(long tenantId, long bucket) {
        return "nxi:quota:api:" + tenantId + ":" + bucket;
    }

    /**
     * 按应用计数。键使用<b>应用主键</b>而非 client_id：client_id 可被管理员改写，
     * 改写后沿用旧键会使新旧标识的计数各计一半，阈值实际翻倍。
     */
    private static String appApiKey(long appId, long bucket) {
        return "nxi:quota:app:" + appId + ":" + bucket;
    }

    /** 距窗口结束还有几秒。不读 Redis 的 TTL：那是额外一次往返，而窗口边界本来就能算出来。 */
    private static long retryAfterSeconds() {
        long now = Instant.now().getEpochSecond();
        return Math.max(1L, API_WINDOW_SECONDS - (now % API_WINDOW_SECONDS));
    }

    private void warnFailOpenOnce(long tenantId, RuntimeException e) {
        warnFailOpenOnce("tenantId=" + tenantId, e);
    }

    private void warnFailOpenOnce(String subject, RuntimeException e) {
        long now = System.currentTimeMillis();
        if (now - lastFailOpenWarnAt < FAIL_OPEN_WARN_INTERVAL_MILLIS) {
            return;
        }
        lastFailOpenWarnAt = now;
        log.warn("接口速率配额无法判定，本次放行: {}, error={}", subject, e.getMessage());
    }

    /** 统一的 `null / 负数` 归一化：{@code 0} 是「不限」的唯一表示。 */
    private static int limitOf(Integer value) {
        return value == null ? 0 : Math.max(0, value);
    }

    private static long limitOf(Long value) {
        return value == null ? 0L : Math.max(0L, value);
    }

    /** 字节数的中文可读形式，只用在错误文案里（界面自己格式化）。 */
    static String humanBytes(long bytes) {
        if (bytes < 1024L) {
            return bytes + " B";
        }
        if (bytes < MEBIBYTE) {
            return String.format("%.1f KB", bytes / 1024.0);
        }
        if (bytes < MEBIBYTE * 1024L) {
            return String.format("%.1f MB", bytes / (double) MEBIBYTE);
        }
        return String.format("%.2f GB", bytes / (double) (MEBIBYTE * 1024L));
    }
}
