package com.nexusiam.sso.federation.service;

import com.nexusiam.common.util.CodecUtils;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

/**
 * 匿名可达的上游端点按<b>来源 IP</b> 限流。
 *
 * <p>{@code TenantRateLimitFilter} 的租户配额不覆盖这两个端点：
 * 该过滤器只对「解析得出租户」的请求计数（{@code tenantId <= 0} 直接放行），
 * 而 ACS 与 SP 元数据本来就是匿名可达的——请求里没有登录态、也没有可信的租户归属，
 * 把它们加进配额前缀也计不到任何一次调用。这两个端点各自都要执行高开销操作：
 * ACS 要解码 + DOM 解析（上限 512KB）+ 逐张候选证书做 RSA 验签，
 * 元数据要查库、解密配置、解析证书。匿名 + 无计数 + CPU 密集构成最低成本的服务耗尽路径。</p>
 *
 * <p><b>计数键按维度 + IP 的 SHA-256</b>，不留明文 IP：这是限流计数器，
 * 不应成为一份可被读取的访问日志。</p>
 *
 * <p><b>fail-close 是刻意的</b>：Redis 抛异常时直接上抛，而不是「拿不到计数就放行」。
 * 这条链路的 state 与断言重放表都只在 Redis 里，Redis 不可用时本来就无法完成任何登录，
 * 此时放开限流会使「服务被耗尽」与「Redis 短暂故障」两种故障无法区分。</p>
 *
 * <p>窗口在每次命中时顺延，而不是只在第一次设 TTL：{@code INCR} 与 {@code EXPIRE} 是两次命令，
 * 中间进程被打断会留下一个永不过期的计数键，该 IP 此后每被使用一次就更接近永久封禁。
 * 代价是持续高频的来源需静默满一整窗才会被放开，该取舍对安全控件是可接受的。</p>
 */
@Slf4j
@Component
public class FederationAnonymousRateLimiter {

    private static final String KEY_PREFIX = "nxi:sso:upstream:anon-rl:";
    private static final Duration WINDOW = Duration.ofMinutes(1);

    private final StringRedisTemplate redis;
    private final int acsLimitPerMinute;
    private final int authorizeLimitPerMinute;
    private final int metadataLimitPerMinute;

    public FederationAnonymousRateLimiter(StringRedisTemplate redis,
                                          @Value("${nexusiam.federation.anonymous-acs-limit-per-minute:60}")
                                          int acsLimitPerMinute,
                                          @Value("${nexusiam.federation.anonymous-authorize-limit-per-minute:60}")
                                          int authorizeLimitPerMinute,
                                          @Value("${nexusiam.federation.anonymous-metadata-limit-per-minute:30}")
                                          int metadataLimitPerMinute) {
        this.redis = redis;
        this.acsLimitPerMinute = acsLimitPerMinute;
        this.authorizeLimitPerMinute = authorizeLimitPerMinute;
        this.metadataLimitPerMinute = metadataLimitPerMinute;
    }

    /** 断言消费地址（匿名 POST）；一次登录只会提交一次，阈值按登录并发量给。 */
    public void acquireAssertionConsumer(String clientIp) {
        acquire("acs", clientIp, acsLimitPerMinute);
    }

    /** 发起上游登录（匿名 GET）；它每一次都要往 Redis 写一条一次性 state。 */
    public void acquireAuthorize(String clientIp) {
        acquire("authorize", clientIp, authorizeLimitPerMinute);
    }

    /** SP 元数据（匿名 GET）；上游只在登记/轮换时拉一次，正常用量极低。 */
    public void acquireSpMetadata(String clientIp) {
        acquire("sp-metadata", clientIp, metadataLimitPerMinute);
    }

    private void acquire(String dimension, String clientIp, int limitPerMinute) {
        if (limitPerMinute <= 0) {
            return;
        }
        String key = KEY_PREFIX + dimension + ":"
                + CodecUtils.sha256Hex(clientIp == null ? "" : clientIp.trim());
        Long count = redis.opsForValue().increment(key);
        redis.expire(key, WINDOW);
        if (count != null && count > limitPerMinute) {
            Duration retryAfter = remaining(key);
            log.warn("[federation] 匿名端点限流命中: dimension={} count={} limit={}/min",
                    dimension, count, limitPerMinute);
            throw new FederationRateLimitedException(retryAfter, limitPerMinute);
        }
    }

    /** 计数键的剩余时间；拿不到（键刚被删或异常）时退回整窗，保证提示里不会出现 0 秒。 */
    private Duration remaining(String key) {
        Long ttl = redis.getExpire(key, TimeUnit.SECONDS);
        return ttl == null || ttl <= 0 ? WINDOW : Duration.ofSeconds(ttl);
    }
}
