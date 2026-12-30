package com.nexusiam.governance.service;

import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.governance.dto.AccessReviewSaveRequest;
import com.nexusiam.governance.dto.GovRoleReviewCandidate;
import com.nexusiam.governance.mapper.GovDirectoryMapper;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.session.impl.RedisLockSupport;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;

/**
 * 把角色上的「审查间隔（天）」落实为按期发起的访问审查活动。
 *
 * <p>缺少本类时，控制台配置的间隔只是存进 {@code nxi_role.review_interval_days} 的一个数字：
 * {@link GovDirectoryMapper#selectRolesDueForReview} 没有任何调用方，配置 90 天也不产生任何动作。
 * 本类补上该链路：扫描到期角色 → 逐个在角色所属租户的上下文里调用
 * {@link AccessReviewService#create} 创建活动并生成快照 → 审查人收到待办。</p>
 *
 * <p><b>刻意复用 create 而不是自行插入活动行。</b>快照、审查人分派、通知、审计与领域事件都在那条路径上，
 * 绕过它创建的活动缺少这些内容。也正因为要复用，本类是独立的 {@code @Component}：
 * {@code create} 上的 {@code @Transactional} 只有经 Spring 代理调用才生效，
 * 放在 {@code AccessReviewService} 内部自调用会使创建活动与生成快照不在同一个事务里。</p>
 *
 * <p><b>幂等落在 SQL 上，锁只用于避免两轮重叠。</b>到期判定与「已有在途活动就不再创建」都由
 * {@code selectRolesDueForReview} 的 {@code NOT EXISTS} 表达，因此即使锁在一轮中途过期、
 * 另一个节点接着扫描，已经创建过活动的角色也不会被重复创建。{@code nxi_role} 上没有可认领的租约列
 * （本工程不做运行期加列），因此不像 {@code WebhookRetryScheduler} 那样再加一层条件更新。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class RoleReviewScheduler {

    private static final String LOCK_ROLE_REVIEW = "governance:access-review-role-schedule";

    /**
     * 单轮最多 {@link #DUE_ROLE_BATCH} 个角色，每个角色都要拍一次授权快照（上限两万条明细）
     * 并同步给审查人发通知，比超期扫描更重，TTL 按这个量级留。
     */
    private static final Duration LOCK_TTL = Duration.ofMinutes(30);

    /** 单轮建活动的角色上限，防止积压时一次拍下过多快照。 */
    private static final int DUE_ROLE_BATCH = 50;

    /** {@code nxi_access_review.name} 的列宽，超长在 MySQL 严格模式下直接报错。 */
    private static final int NAME_MAX = 128;

    private final GovDirectoryMapper directoryMapper;
    private final AccessReviewService accessReviewService;
    private final RedisLockSupport lockSupport;

    @Scheduled(fixedDelayString = "${nexusiam.governance.access-review.role-scan-ms:3600000}",
            initialDelayString = "${nexusiam.governance.access-review.role-initial-delay-ms:180000}")
    public void openDueRoleReviews() {
        boolean executed = lockSupport.runWithLock(LOCK_ROLE_REVIEW, LOCK_TTL, this::sweepDueRoles);
        if (!executed) {
            log.debug("其他节点正在按角色审查间隔建活动，本次跳过");
        }
    }

    /** 跨租户扫描：查询失败只记日志，不能让异常打断后续的调度轮次。 */
    private void sweepDueRoles() {
        List<GovRoleReviewCandidate> due;
        try {
            due = directoryMapper.selectRolesDueForReview(LocalDateTime.now(), DUE_ROLE_BATCH);
        } catch (Exception e) {
            log.error("扫描到期待审查角色失败: {}", e.getMessage());
            return;
        }
        if (due == null || due.isEmpty()) {
            return;
        }
        int opened = 0;
        for (GovRoleReviewCandidate role : due) {
            try {
                // 调度线程没有 SecurityContext：建活动时的租户校验、审计兜底与自动填充都依赖 TenantContext
                Long reviewId = TenantContext.runAs(role.getTenantId(), true, true,
                        () -> accessReviewService.create(role.getTenantId(), requestOf(role),
                                GovConstants.SYSTEM_OPERATOR));
                if (reviewId != null) {
                    opened++;
                }
            } catch (Exception e) {
                log.error("按角色审查间隔建活动失败 role={} tenant={}: {}",
                        role.getId(), role.getTenantId(), e.getMessage());
            }
        }
        log.info("角色定期审查建活动完成 scanned={} opened={}", due.size(), opened);
    }

    /** 一个角色一场 ROLE 范围的活动；窗口天数与超时动作沿用入参默认值，不由系统自行改成 fail-closed。 */
    private static AccessReviewSaveRequest requestOf(GovRoleReviewCandidate role) {
        AccessReviewSaveRequest request = new AccessReviewSaveRequest();
        request.setName(truncate("角色定期审查：" + displayName(role), NAME_MAX));
        request.setScopeType(GovConstants.SCOPE_ROLE);
        request.setScopeIds(List.of(role.getId()));
        request.setReviewerStrategy(GovConstants.REVIEWER_ROLE_OWNER);
        String risk = role.getRiskLevel() == null || role.getRiskLevel().isBlank()
                ? "" : "，风险等级 " + role.getRiskLevel();
        request.setDescription("系统按角色的审查间隔自动发起，间隔 " + role.getReviewIntervalDays() + " 天" + risk + "。");
        return request;
    }

    private static String displayName(GovRoleReviewCandidate role) {
        return role.getName() == null || role.getName().isBlank() ? role.getCode() : role.getName();
    }

    private static String truncate(String value, int max) {
        return value.length() <= max ? value : value.substring(0, max);
    }
}