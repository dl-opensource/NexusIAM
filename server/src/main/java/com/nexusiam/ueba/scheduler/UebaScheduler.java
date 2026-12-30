package com.nexusiam.ueba.scheduler;

import com.nexusiam.session.impl.RedisLockSupport;
import com.nexusiam.ueba.dto.DetectionRunRequest;
import com.nexusiam.ueba.service.AnomalyDetectionService;
import com.nexusiam.ueba.service.BaselineService;
import com.nexusiam.ueba.support.UebaProperties;
import com.nexusiam.ueba.vo.BaselineRebuildVO;
import com.nexusiam.ueba.vo.DetectionRunVO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.List;

/**
 * UEBA 夜间计算：基线重建 + 全租户批量异常检测。
 *
 * <p><b>cron 取自 {@code nexusiam.ueba.compute-cron}。</b>这里用 {@code @Scheduled} 的占位符形式
 * 而不是 {@code SyncScheduler} 那套 {@code TaskScheduler} + {@code CronTrigger} 动态注册，
 * 是因为两者要解决的问题不同：身份源的 cron 是租户在运行期通过接口增删改的<b>数据</b>，
 * 编译期无法确定；而 UEBA 的计算时刻是一条启动时读取的<b>配置</b>，全局只有一个值，
 * 占位符已使其生效（修改 {@code application.yml} 即改变行为），
 * 再加一层动态注册只会多出一个可被写坏的运行时状态。</p>
 *
 * <p>代价：占位符在启动时解析一次，运行期修改配置不会重新排程，需要重启；
 * 且表达式非法时 Spring 会在启动阶段直接报错而不是静默不执行。对一条极少变更的运维配置，
 * 启动失败优于静默不检测。</p>
 *
 * <p><b>先重建基线再检测。</b>顺序不能反：ANOMALY_HOUR / FREQ_DEVIATION / AGENT_ANOMALY 三项
 * 的判据就是基线本身，用昨天的基线判定今天的行为会使新入网的账号在第一夜全部不产出结果。</p>
 *
 * <p><b>阶段隔离。</b>两个阶段各自 try/catch：基线重建失败（例如某租户审计数据异常）
 * 不应连带取消当晚的检测，检测还有 BRUTE_FORCE、PRIVILEGE_ESCALATION、BULK_EXPORT
 * 这三项完全不依赖基线。租户级隔离由服务层负责
 * （{@link BaselineService#rebuildAll} 与 {@link AnomalyDetectionService#detectAllTenants}
 * 都是逐租户 try/catch），这里不重复实现。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class UebaScheduler {

    private static final String LOCK_NIGHTLY_COMPUTE = "ueba:nightly-compute";

    /**
     * 九个定时任务里 TTL 最长的一个：单轮要对每个租户回溯最多
     * {@code max-scan-records-per-tenant}（默认 50000）条审计重建基线，再执行一次全租户批量检测。
     * 任务一天只有一次，锁保留 4 小时不产生异常终止节点长期占锁的代价；
     * 反之 TTL 一旦短于真实耗时，锁会在计算途中过期，另一个节点重新开始执行，
     * 当晚的告警会成对出现。
     */
    private static final Duration LOCK_TTL = Duration.ofHours(4);

    private final BaselineService baselineService;
    private final AnomalyDetectionService detectionService;
    private final UebaProperties properties;
    private final RedisLockSupport lockSupport;

    @Scheduled(cron = "${nexusiam.ueba.compute-cron:0 15 2 * * ?}")
    public void nightlyCompute() {
        if (!properties.isEnabled()) {
            log.info("[ueba-scheduler] UEBA 已关闭（nexusiam.ueba.enabled=false），跳过本轮夜间计算");
            return;
        }
        boolean executed = lockSupport.runWithLock(LOCK_NIGHTLY_COMPUTE, LOCK_TTL, () -> {
            long startedAt = System.currentTimeMillis();
            log.info("[ueba-scheduler] 夜间计算开始 windowDays={}", properties.getBaselineWindowDays());

            int baselined = 0;
            int buckets = 0;
            int truncatedTenants = 0;
            try {
                List<BaselineRebuildVO> rebuilds = baselineService.rebuildAll();
                baselined = rebuilds.size();
                for (BaselineRebuildVO rebuild : rebuilds) {
                    buckets += rebuild.getBucketsWritten();
                    if (rebuild.isScanTruncated()) {
                        truncatedTenants++;
                    }
                }
            } catch (Exception e) {
                // 基线阶段整体崩了也要继续检测：不依赖基线的三项检测当晚仍有价值
                log.error("[ueba-scheduler] 基线重建阶段失败，继续执行异常检测：{}", e.getMessage(), e);
            }

            int tenants = 0;
            int findings = 0;
            int alerts = 0;
            int suppressed = 0;
            int capped = 0;
            try {
                List<DetectionRunVO> runs = detectionService.detectAllTenants(new DetectionRunRequest());
                tenants = runs.size();
                for (DetectionRunVO run : runs) {
                    findings += run.getFindings();
                    alerts += run.getAlertsRaised();
                    suppressed += run.getSuppressed();
                    capped += run.getTruncated();
                }
            } catch (Exception e) {
                log.error("[ueba-scheduler] 批量异常检测阶段失败：{}", e.getMessage(), e);
            }

            log.info("[ueba-scheduler] 夜间计算完成 baselines={} buckets={} truncatedBaselines={} "
                            + "detectionTenants={} findings={} alerts={} suppressed={} capped={} elapsedMs={}",
                    baselined, buckets, truncatedTenants, tenants, findings, alerts, suppressed, capped,
                    System.currentTimeMillis() - startedAt);
            if (truncatedTenants > 0) {
                log.warn("[ueba-scheduler] {} 个租户的审计回溯被 max-scan-records-per-tenant 截断，"
                        + "这些租户的基线与检测结论都不完整", truncatedTenants);
            }
            if (capped > 0) {
                log.warn("[ueba-scheduler] {} 条异常因单次扫描限额被丢弃，说明本轮异常成片，"
                        + "应收窄窗口分批处理或调大 max-alerts-per-scan", capped);
            }
        });
        if (!executed) {
            log.debug("[ueba-scheduler] 其他节点正在执行夜间计算，本次跳过");
        }
    }
}
