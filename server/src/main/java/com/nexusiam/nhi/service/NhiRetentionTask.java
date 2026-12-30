package com.nexusiam.nhi.service;

import com.nexusiam.nhi.mapper.NhiApiKeyUsageMapper;
import com.nexusiam.session.impl.RedisLockSupport;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 非人类身份两张流水表的保留期清理。
 *
 * <p><b>接上的是两个零调用方的死方法。</b>{@code NhiApiKeyUsageMapper.deleteBefore} 与
 * {@code NhiAgentCallLogService.purgeBefore} 都写着「保留期清理」，却从来没有任务调用过它们——
 * 于是 {@code nxi_api_key_usage} 与 {@code nxi_agent_call_log} 两张 append-only 流水表
 * 从上线第一天起就在无限增长。一把高频调用的 API Key 一天能写出几万行，
 * 而这两张表都有 {@code (tenant_id, created_at)} 之类的索引，行数上去之后索引本身就开始拖累写入。</p>
 *
 * <p>与 {@code OidcTokenCleanupTask} 分成两个任务而不是合成一个：两者的保留期语义不同
 * （令牌台账是治理证据、要留得久；调用流水是运维数据、可以更短），
 * 调度间隔也不同，合在一起就只能取一个折中值。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class NhiRetentionTask {

    private static final String LOCK_NAME = "nhi:retention";
    private static final Duration LOCK_TTL = Duration.ofMinutes(10);

    /** 分批删除的最大轮数，防止一次任务跑成全天任务。 */
    private static final int MAX_BATCH_LOOPS = 2000;

    private final NhiApiKeyUsageMapper apiKeyUsageMapper;
    private final NhiAgentCallLogService agentCallLogService;
    private final RedisLockSupport lockSupport;

    @Value("${nexusiam.nhi.usage-retention-days:90}")
    private int usageRetentionDays;

    @Value("${nexusiam.nhi.call-log-retention-days:90}")
    private int callLogRetentionDays;

    /** 单批删除行数。刻意不共用 OIDC 那边的同名配置：两个模块的保留期语义不同，调参也不该互相牵连。 */
    @Value("${nexusiam.nhi.retention-batch-size:500}")
    private int retentionBatchSize;

    @Scheduled(fixedDelayString = "${nexusiam.nhi.retention-interval-millis:86400000}", initialDelay = 120000)
    public void purge() {
        boolean executed = lockSupport.runWithLock(LOCK_NAME, LOCK_TTL, () -> {
            int batchSize = Math.max(1, retentionBatchSize);
            LocalDateTime now = LocalDateTime.now();
            Map<String, Integer> deleted = new LinkedHashMap<>();
            deleted.put("apiKeyUsage", purgeApiKeyUsage(now, batchSize));
            deleted.put("agentCallLog", purgeAgentCallLog(now, batchSize));
            int total = deleted.values().stream().mapToInt(Integer::intValue).sum();
            if (total > 0) {
                log.info("非人类身份流水保留期清理完成: {}", deleted);
            } else {
                log.debug("非人类身份流水保留期清理：无可清理数据");
            }
        });
        if (!executed) {
            log.debug("其他节点正在执行非人类身份流水清理，本次跳过");
        }
    }

    private int purgeApiKeyUsage(LocalDateTime now, int batchSize) {
        LocalDateTime cutoff = now.minusDays(Math.max(1, usageRetentionDays));
        int total = 0;
        for (int loop = 0; loop < MAX_BATCH_LOOPS; loop++) {
            int deleted;
            try {
                deleted = apiKeyUsageMapper.deleteBefore(cutoff, batchSize);
            } catch (RuntimeException e) {
                log.warn("清理 nxi_api_key_usage 失败，已删除 {} 行后中止: {}", total, e.getMessage());
                return total;
            }
            total += deleted;
            if (deleted < batchSize) {
                return total;
            }
        }
        log.info("nxi_api_key_usage 单轮清理达到 {} 行上限，剩余积压留给下一轮", total);
        return total;
    }

    private int purgeAgentCallLog(LocalDateTime now, int batchSize) {
        LocalDateTime cutoff = now.minusDays(Math.max(1, callLogRetentionDays));
        int total = 0;
        for (int loop = 0; loop < MAX_BATCH_LOOPS; loop++) {
            int deleted;
            try {
                deleted = agentCallLogService.purgeBefore(cutoff, batchSize);
            } catch (RuntimeException e) {
                log.warn("清理 nxi_agent_call_log 失败，已删除 {} 行后中止: {}", total, e.getMessage());
                return total;
            }
            total += deleted;
            if (deleted < batchSize) {
                return total;
            }
        }
        log.info("nxi_agent_call_log 单轮清理达到 {} 行上限，剩余积压留给下一轮", total);
        return total;
    }
}
