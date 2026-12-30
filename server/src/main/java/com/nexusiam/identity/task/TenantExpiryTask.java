package com.nexusiam.identity.task;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.service.TenantResolverImpl;
import com.nexusiam.identity.service.TenantService;
import com.nexusiam.session.impl.RedisLockSupport;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 租户到期前的提醒、越过到期时刻时的一次性留痕，以及把租户置为「已挂起」。
 *
 * <p>请求期的 {@code TenantResolver.TenantInfo#isActive()} 只能事后拒绝过期租户的请求，
 * 而续期需要提前安排，因此由本任务提前提醒。
 *
 * <p>到期会被置为 SUSPENDED，但<b>可用性不依赖该步骤</b>：{@code TenantResolveFilter} 按时间实时计算，
 * 任务延迟执行或 Redis 标记写入失败时，到期租户的请求仍会被拒绝。状态位只用于在列表中直接显示租户已停用，
 * 不是拦截开关。
 *
 * <p><b>幂等依赖 Redis 标记，不依赖扫描条件</b>：最后一天内 {@code ChronoUnit.DAYS.between} 始终返回 0，
 * 每小时执行一次的任务会在 24 小时内命中 24 次。标记键包含租户、到期时刻与阈值三部分，日期延后后键随之变化、
 * 新节点会重新提醒，日期改回则因旧键仍存在而不重复发送。标记写入失败按「已提醒」处理，
 * 少发一条优于每次调度重复发送。
 *
 * <p>状态变更<b>不</b>受标记控制：其本身幂等（扫描到的必然是 ACTIVE），标记丢失只少一条审计。
 * 两者失败方向相反：提醒可以少发，拦截与列表状态必须准确。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class TenantExpiryTask {

    private static final String LOCK_CHECK = "tenant:expiry-check";
    private static final Duration LOCK_TTL = Duration.ofMinutes(10);

    /** 提醒标记的存活时间。必须明显长于最长提醒窗口，否则同一个阈值会在中途被重复触发。 */
    private static final Duration WARN_MARK_TTL = Duration.ofDays(30);
    private static final Duration EXPIRED_MARK_TTL = Duration.ofDays(90);

    private static final String MARK_PREFIX = "nexusiam:tenant:expiry:";

    private final TenantMapper tenantMapper;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final RedisLockSupport lockSupport;
    private final StringRedisTemplate redis;
    private final TenantResolverImpl tenantResolver;

    /**
     * 提醒节点（剩余天数）。升序，命中最近的一个即可，其余在同一天里不再发。
     * 配成空串等于关掉提醒，只剩到期留痕。
     */
    @Value("${nexusiam.tenant.expiry.warn-days:7,3,1,0}")
    private String warnDays;

    @Scheduled(fixedDelayString = "${nexusiam.tenant.expiry.check-interval-millis:3600000}",
            initialDelayString = "${nexusiam.tenant.expiry.initial-delay-millis:60000}")
    public void checkTenantExpiry() {
        boolean executed = lockSupport.runWithLock(LOCK_CHECK, LOCK_TTL, this::scan);
        if (!executed) {
            log.debug("其他节点正在检查租户到期，本次跳过");
        }
    }

    /**
     * 扫描范围只有「状态 ACTIVE 且设了到期时间」的租户：挂起与归档的租户本来就不通，提醒没有可执行
     * 的动作。{@code status} 仍是 ACTIVE 才算「到期导致不可用」，与 {@code TenantResolveFilter} 区分
     * {@code TENANT_EXPIRED} 与 {@code TENANT_FORBIDDEN} 的口径一致。
     */
    private void scan() {
        List<TenantEntity> candidates;
        try {
            candidates = tenantMapper.selectList(new LambdaQueryWrapper<TenantEntity>()
                    .eq(TenantEntity::getStatus, TenantService.STATUS_ACTIVE)
                    .isNotNull(TenantEntity::getExpireAt));
        } catch (Exception e) {
            log.error("扫描租户到期失败: {}", e.getMessage());
            return;
        }
        if (candidates == null || candidates.isEmpty()) {
            return;
        }
        LocalDateTime now = LocalDateTime.now();
        int warned = 0;
        int expired = 0;
        for (TenantEntity tenant : candidates) {
            try {
                // 逐租户切换上下文：到期留痕与续期提醒都归属该租户，调度线程没有请求上下文
                switch (TenantContext.runAs(tenant.getId(), true, true, () -> handle(tenant, now))) {
                    case WARNED -> warned++;
                    case EXPIRED -> expired++;
                    default -> {
                        // 未到期且本轮没撞上新节点：正常情况，无需计数
                    }
                }
            } catch (Exception e) {
                // 单个租户异常不得中断整轮：剩余租户的续期提醒继续发送
                log.error("处理租户到期失败 tenant={}: {}", tenant.getCode(), e.getMessage());
            }
        }
        if (warned > 0 || expired > 0) {
            log.info("租户到期检查完成 scanned={} warned={} expired={}", candidates.size(), warned, expired);
        }
    }

    /** 本轮对单个租户的处置结果，用于区分提醒、到期留痕与无动作，便于日志计数。 */
    private enum Outcome {
        NONE, WARNED, EXPIRED
    }

    private Outcome handle(TenantEntity tenant, LocalDateTime now) {
        LocalDateTime expireAt = tenant.getExpireAt();
        if (expireAt == null) {
            return Outcome.NONE;
        }
        String markBase = tenant.getId() + ":" + expireAt.toEpochSecond(ZoneOffset.UTC);

        if (!expireAt.isAfter(now)) {
            // 先改状态再写标记：标记落盘后不再重试，若改状态失败而标记已写，下一轮不会重试，
            // 库里那一行仍是 ACTIVE，列表会一直显示「活跃」
            if (!suspend(tenant, expireAt)) {
                return Outcome.NONE;
            }
            if (markOnce(MARK_PREFIX + "expired:" + markBase, EXPIRED_MARK_TTL)) {
                record(tenant, expireAt, null, true);
            }
            return Outcome.EXPIRED;
        }

        long days = ChronoUnit.DAYS.between(now, expireAt);
        for (long threshold : thresholds()) {
            if (days <= threshold && markOnce(MARK_PREFIX + "warn:" + markBase + ":" + threshold, WARN_MARK_TTL)) {
                record(tenant, expireAt, days, false);
                return Outcome.WARNED;
            }
        }
        return Outcome.NONE;
    }

    /**
     * 把到期租户置为「已挂起」，同时清掉解析缓存。
     *
     * <p><b>只用补丁对象，不提交整行</b>：整行提交会把本轮扫描读到、但期间已被管理员改过的字段
     * （配额、域名、联系人）覆写成旧值，这里要动的只有 {@code status}。
     *
     * <p>用 SUSPENDED 而不新造 EXPIRED：状态机只有 ACTIVE / SUSPENDED / ARCHIVED，加第四种要同步改
     * 状态机、前端迁移按钮与所有按状态过滤的查询；SUSPENDED 的语义「停止服务、数据保留、可恢复」
     * 与到期一致，到期本身由 {@code expireAt} 表达并在列表单列展示。
     *
     * <p>失败不抛：单个租户写库失败不应中断本轮其余租户的提醒，返回值让调用方本轮不记事件、
     * 下一轮重试。</p>
     */
    private boolean suspend(TenantEntity tenant, LocalDateTime expireAt) {
        if (!TenantService.STATUS_ACTIVE.equals(tenant.getStatus())) {
            // 扫描条件已是 ACTIVE，走到这里只可能是读到之后被人改了。不动它也不返回 true，
            // 否则调用方会记一条「已到期」，而自动挂起并未发生，审计与状态变更对不上
            return false;
        }
        TenantEntity patch = new TenantEntity();
        patch.setId(tenant.getId());
        patch.setStatus(TenantService.STATUS_SUSPENDED);
        try {
            tenantMapper.updateById(patch);
        } catch (Exception e) {
            log.error("把到期租户置为已挂起失败 tenant={}: {}", tenant.getCode(), e.getMessage());
            return false;
        }
        tenant.setStatus(TenantService.STATUS_SUSPENDED);
        // 缓存中仍是 ACTIVE 与同一个 expireAt，不清除则列表持续显示「活跃」
        tenantResolver.evictAll();

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("from", TenantService.STATUS_ACTIVE);
        detail.put("to", TenantService.STATUS_SUSPENDED);
        detail.put("reason", "到期自动挂起");
        detail.put("auto", true);
        detail.put("expireAt", expireAt.toString());
        auditService.record(AuditEvent.builder()
                .tenantId(TenantContext.PLATFORM_TENANT_ID)
                .category(AuditCategory.CONFIG)
                .eventType("tenant.status_changed")
                .targetType("TENANT")
                .targetId(String.valueOf(tenant.getId()))
                .targetName(tenant.getName())
                .detail(detail)
                .build());
        eventPublisher.publish(IdentityEvent.of("tenant.status_changed", tenant.getId())
                .with("from", TenantService.STATUS_ACTIVE)
                .with("to", TenantService.STATUS_SUSPENDED)
                .with("auto", true));
        log.warn("租户已到期，自动置为已挂起 tenant={} expireAt={}", tenant.getCode(), expireAt);
        return true;
    }

    /**
     * 逐条写审计与事件。审计落在<b>平台租户</b>（{@code tenant_id = 0}），与 {@code TenantService}
     * 的租户管理动作同口径：这是平台级动作，平台审计员要能在一张表里看到所有租户的到期情况；
     * 写进目标租户会把通知藏进那个即将没人能登录的租户里。
     */
    private void record(TenantEntity tenant, LocalDateTime expireAt, Long daysRemaining, boolean expiredNow) {
        String eventType = expiredNow ? "tenant.expired" : "tenant.expiring";
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("tenantCode", tenant.getCode());
        detail.put("expireAt", expireAt.toString());
        detail.put("daysRemaining", daysRemaining);
        if (expiredNow) {
            // 与状态变更那条对齐：告警聚合时能直接把「到期」与「自动挂起」对上一行
            detail.put("autoSuspended", true);
        }

        auditService.record(AuditEvent.builder()
                .tenantId(TenantContext.PLATFORM_TENANT_ID)
                .category(AuditCategory.CONFIG)
                .eventType(eventType)
                .targetType("TENANT")
                .targetId(String.valueOf(tenant.getId()))
                .targetName(tenant.getName())
                .detail(detail)
                .build());

        IdentityEvent event = IdentityEvent.of(eventType, tenant.getId())
                .with("tenantCode", tenant.getCode())
                .with("expireAt", expireAt.toString());
        if (daysRemaining != null) {
            event.with("daysRemaining", daysRemaining);
        }
        eventPublisher.publish(event);

        if (expiredNow) {
            log.warn("租户已到期，所有请求将被拒绝访问 tenant={} expireAt={}", tenant.getCode(), expireAt);
        } else {
            log.info("租户即将到期 tenant={} expireAt={} daysRemaining={}", tenant.getCode(), expireAt, daysRemaining);
        }
    }

    /** 阈值解析：非法项忽略，按升序去重，避免一项配错就让整个提醒静默失效。 */
    private List<Long> thresholds() {
        if (warnDays == null || warnDays.isBlank()) {
            return List.of();
        }
        return Arrays.stream(warnDays.split(","))
                .map(String::trim)
                .filter(item -> !item.isEmpty())
                .map(item -> {
                    try {
                        return Long.parseLong(item);
                    } catch (NumberFormatException e) {
                        log.warn("忽略非法的租户到期提醒节点: {}", item);
                        return null;
                    }
                })
                .filter(value -> value != null && value >= 0)
                .distinct()
                .sorted()
                .toList();
    }

    /**
     * 一次性标记。写入失败按「不可执行」处理：少发一条提醒优于在 Redis 异常期间每个调度周期
     * 向审计写入同一条记录。
     */
    private boolean markOnce(String key, Duration ttl) {
        try {
            return Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(key, "1", ttl));
        } catch (Exception e) {
            log.warn("租户到期提醒去重标记写入失败，本次跳过: key={}, err={}", key, e.getMessage());
            return false;
        }
    }
}
