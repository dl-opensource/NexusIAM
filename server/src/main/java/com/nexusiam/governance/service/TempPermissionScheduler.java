package com.nexusiam.governance.service;

import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.governance.entity.TempPermissionEntity;
import com.nexusiam.governance.mapper.TempPermissionMapper;
import com.nexusiam.session.impl.RedisLockSupport;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;
import java.util.function.BiFunction;
import java.util.function.Supplier;

/**
 * 临时权限的三条定时链路：到期回收、到期前提醒、与审批实例的状态对账。
 *
 * <p>时限授权的核心约束是到期必须回收，因此回收必须独立于任何用户请求：
 * 扫描 → 逐单在工单所属租户的上下文里执行 → 每单独立事务，一张工单失败不影响其余。</p>
 *
 * <p>扫描刻意不带租户条件（本工程未启用 {@code TenantLineInnerInterceptor}，租户过滤靠手写）：
 * 这是系统级清扫，必须先跨租户取出候选，再用 {@link TenantContext#runAs} 切到工单自身的租户处理，
 * 服务层的租户校验、审计兜底与授权撤销都依赖这个上下文。</p>
 *
 * <p>审批超时本身由 {@code ApprovalTaskService#handleTimeouts} 按 {@code TIMEOUT_REJECT /
 * TIMEOUT_ESCALATE / TIMEOUT_AUTO_APPROVE} 处置，这里不重复实现；对账链路只负责补齐
 * 「审批已终结但工单状态未同步」（回调失败）与「工单停留在 APPROVED」（授权落地失败）两类不一致。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class TempPermissionScheduler {

    /**
     * 三条链路各自的锁名，<b>不能共用一个</b>：{@code RedisLockSupport} 是"抢不到就跳过本轮"，
     * 共用锁名会让最先跑完的那条链路把锁释放掉之前，另外两条在每个节点上都判定为"别人在跑"而整轮空转——
     * 到期回收因此可能长时间不执行，而"到点一定收回来"正是时限授权的全部价值。
     */
    private static final String LOCK_EXPIRE = "governance:temp-permission-expire";
    private static final String LOCK_REMIND = "governance:temp-permission-remind";
    private static final String LOCK_RECONCILE = "governance:temp-permission-reconcile";

    /**
     * 单轮最多 {@code batch-size}（默认 200）张工单，每张都要在自身租户上下文里同步发通知
     * （{@code GovNotifier} 不是 {@code @Async}），因此 TTL 按"200 张工单串行发通知"来留。
     */
    private static final Duration LOCK_TTL = Duration.ofMinutes(15);

    private final TempPermissionMapper mapper;
    private final TempPermissionService tempPermissionService;
    private final RedisLockSupport lockSupport;

    /** 单轮扫描的工单上限，防止积压时一次取出过多行导致内存与事务超限。 */
    @Value("${nexusiam.governance.temp-permission.batch-size:200}")
    private int batchSize;

    /** 到期前多少分钟提醒一次；每张工单只提醒一次（notified_before 置位）。 */
    @Value("${nexusiam.governance.temp-permission.expiry-remind-minutes:60}")
    private long expiryRemindMinutes;

    /** PENDING 工单多久没动静就参与对账，必须大于最长审批时限，否则会抢在引擎超时处置之前动手。 */
    @Value("${nexusiam.governance.temp-permission.stale-pending-hours:72}")
    private long stalePendingHours;

    /** APPROVED（落地失败）工单的重试间隔。 */
    @Value("${nexusiam.governance.temp-permission.activation-retry-minutes:5}")
    private long activationRetryMinutes;

    /** 到期回收：真实授权与工单状态必须一起回收，只处理其一会使授权在显示已回收后仍然生效。 */
    @Scheduled(fixedDelayString = "${nexusiam.governance.temp-permission.expire-scan-ms:60000}",
            initialDelayString = "${nexusiam.governance.temp-permission.expire-initial-delay-ms:60000}")
    public void expireDueTickets() {
        boolean executed = lockSupport.runWithLock(LOCK_EXPIRE, LOCK_TTL, () -> {
            LocalDateTime now = LocalDateTime.now();
            List<TempPermissionEntity> due = scan("到期回收", () -> mapper.selectExpiredActive(now, batchSize));
            if (due.isEmpty()) {
                return;
            }
            int revoked = each("到期回收", due,
                    (tenantId, ticket) -> tempPermissionService.expireTicket(tenantId, ticket.getId(), now));
            log.info("临时授权到期回收完成 scanned={} revoked={}", due.size(), revoked);
        });
        if (!executed) {
            log.debug("其他节点正在回收到期临时授权，本次跳过");
        }
    }

    /** 到期前提醒，给使用者留出续期窗口。 */
    @Scheduled(fixedDelayString = "${nexusiam.governance.temp-permission.remind-scan-ms:300000}",
            initialDelayString = "${nexusiam.governance.temp-permission.remind-initial-delay-ms:90000}")
    public void remindExpiringSoon() {
        boolean executed = lockSupport.runWithLock(LOCK_REMIND, LOCK_TTL, () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDateTime until = now.plusMinutes(Math.max(1L, expiryRemindMinutes));
            List<TempPermissionEntity> expiring =
                    scan("到期提醒", () -> mapper.selectExpiringSoon(now, until, batchSize));
            if (expiring.isEmpty()) {
                return;
            }
            int notified = each("到期提醒", expiring,
                    (tenantId, ticket) -> tempPermissionService.remindTicket(tenantId, ticket.getId(), now));
            log.info("临时授权到期提醒完成 scanned={} notified={}", expiring.size(), notified);
        });
        if (!executed) {
            log.debug("其他节点正在发送临时授权到期提醒，本次跳过");
        }
    }

    /** 状态对账：补齐回调失败留下的不一致，并重试落地失败的授权。 */
    @Scheduled(fixedDelayString = "${nexusiam.governance.temp-permission.reconcile-scan-ms:300000}",
            initialDelayString = "${nexusiam.governance.temp-permission.reconcile-initial-delay-ms:120000}")
    public void reconcileTickets() {
        boolean executed = lockSupport.runWithLock(LOCK_RECONCILE, LOCK_TTL, () -> {
            LocalDateTime now = LocalDateTime.now();
            List<TempPermissionEntity> stalePending =
                    scan("超时对账", () -> mapper.selectStalePending(now.minusHours(Math.max(1L, stalePendingHours)),
                            batchSize));
            List<TempPermissionEntity> stuckApproved =
                    scan("落地重试", () -> tempPermissionService.listStuckApproved(
                            now.minusMinutes(Math.max(1L, activationRetryMinutes)), batchSize));
            if (stalePending.isEmpty() && stuckApproved.isEmpty()) {
                return;
            }
            int pendingFixed = each("超时对账", stalePending,
                    (tenantId, ticket) -> tempPermissionService.reconcile(tenantId, ticket.getId()));
            int activationFixed = each("落地重试", stuckApproved,
                    (tenantId, ticket) -> tempPermissionService.reconcile(tenantId, ticket.getId()));
            log.info("临时权限工单对账完成 stalePending={}/{} stuckApproved={}/{}",
                    pendingFixed, stalePending.size(), activationFixed, stuckApproved.size());
        });
        if (!executed) {
            log.debug("其他节点正在对账临时权限工单，本次跳过");
        }
    }

    /** 跨租户扫描：查询失败只记日志，不能让异常打断后续的调度轮次。 */
    private List<TempPermissionEntity> scan(String job, Supplier<List<TempPermissionEntity>> query) {
        try {
            List<TempPermissionEntity> found = query.get();
            return found == null ? List.of() : found;
        } catch (Exception e) {
            log.error("扫描{}工单失败: {}", job, e.getMessage());
            return List.of();
        }
    }

    /** 逐单处理：每单独立事务、独立租户上下文，一单失败不影响其余。 */
    private int each(String job, List<TempPermissionEntity> tickets,
                     BiFunction<Long, TempPermissionEntity, Boolean> action) {
        int done = 0;
        for (TempPermissionEntity ticket : tickets) {
            try {
                Boolean ok = TenantContext.runAs(ticket.getTenantId(), true, true,
                        () -> action.apply(ticket.getTenantId(), ticket));
                if (Boolean.TRUE.equals(ok)) {
                    done++;
                }
            } catch (Exception e) {
                log.error("{}失败 ticket={} tenant={}: {}", job, ticket.getTicketNo(), ticket.getTenantId(),
                        e.getMessage());
            }
        }
        return done;
    }
}
