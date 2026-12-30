package com.nexusiam.auth.oidc;

import com.nexusiam.auth.oidc.mapper.OidcTokenEventMapper;
import com.nexusiam.auth.oidc.mapper.OidcTokenRecordMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * OIDC 令牌数据的保留期清理。
 *
 * <p><b>{@code oauth2_authorization} 今天无限增长</b>：全仓 13 个 {@code @Scheduled} 任务没有一个碰它，
 * 唯一会删它的是应用删除时 {@code OidcClientRegistrar} 那条 raw SQL。而 {@code client_credentials}
 * <b>每次授权都插一条全新行</b>（SAS 用 {@code withRegisteredClient(...)} 新建 authorization），
 * 一个高频 M2M 应用一天就能写出几万行，每行还带着一个 {@code attributes} BLOB。</p>
 *
 * <p>这也是本仓第一个真正接线的保留期任务——{@code NhiApiKeyUsageMapper.deleteBefore} 与
 * {@code NhiAgentCallLogService.purgeBefore} 都是零调用方的死方法，那两张表同样在无限增长。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class OidcTokenCleanupService {

    /** 分批删除的最大轮数，防止一次任务跑成全天任务。500 × 2000 = 一百万行，足够一次清空积压。 */
    private static final int MAX_BATCH_LOOPS = 2000;

    private final OidcTokenRecordMapper recordMapper;
    private final OidcTokenEventMapper eventMapper;
    private final OidcTokenProperties properties;
    private final JdbcTemplate jdbcTemplate;

    /**
     * 跑一轮清理，返回各表的删除行数。
     *
     * <p>顺序是刻意的：<b>先清流水，再清台账，最后清 {@code oauth2_authorization}</b>。
     * 台账是耐久记录、SAS 那张表只是运行时状态，反过来的话会出现「授权还在、台账已经没了」，
     * 管控页面上就查不到那些令牌的归属。</p>
     */
    public Map<String, Integer> cleanup() {
        LocalDateTime now = LocalDateTime.now();
        Map<String, Integer> result = new LinkedHashMap<>();
        result.put("events", purgeEvents(now));
        result.put("records", purgeRecords(now));
        result.put("authorizations", purgeAuthorizations(now));
        return result;
    }

    private int purgeEvents(LocalDateTime now) {
        LocalDateTime cutoff = now.minusDays(Math.max(1, properties.getEventRetentionDays()))
                .truncatedTo(ChronoUnit.MILLIS);
        return deleteInBatches("nxi_oidc_token_event",
                () -> eventMapper.deleteBefore(cutoff, properties.getCleanupBatchSize()));
    }

    private int purgeRecords(LocalDateTime now) {
        LocalDateTime cutoff = now.minusDays(Math.max(1, properties.getRecordRetentionDays()))
                .truncatedTo(ChronoUnit.MILLIS);
        return deleteInBatches("nxi_oidc_token_record",
                () -> recordMapper.deleteExpiredBefore(cutoff, properties.getCleanupBatchSize()));
    }

    /**
     * 清理 {@code oauth2_authorization} 里已经彻底过期的行。
     *
     * <p><b>条件必须保守，因为这是 Spring 自己的表。</b>判据是：六个 {@code *_expires_at} 列里
     * <b>至少一个非 NULL，且所有非 NULL 的都早于阈值</b>。</p>
     *
     * <p>「至少一个非 NULL」这半句是关键：它排除了只有 {@code state} 的同意态行。
     * 那种行是用户刚被重定向到同意页、还没点确认的中间态，而 {@code oauth2_authorization}
     * <b>没有 {@code created_at} 列</b>，无法给出这种行的存续时长；按「所有列都为 NULL 视为已过期」删除，
     * 会中断正在进行中的授权，用户确认同意后换不到令牌。</p>
     *
     * <p>{@code COALESCE(…, '1970-01-01')} 把 NULL 折算为极早时间，于是「所有非 NULL 的都早于阈值」
     * 可以写成六个同形的比较，不必为每一列各写一个 {@code (x IS NULL OR x < ?)}。</p>
     */
    private int purgeAuthorizations(LocalDateTime now) {
        LocalDateTime cutoff = now.minusDays(Math.max(0, properties.getAuthorizationRetentionDays()));
        String sql = "DELETE FROM oauth2_authorization WHERE "
                + "(access_token_expires_at IS NOT NULL OR refresh_token_expires_at IS NOT NULL "
                + " OR oidc_id_token_expires_at IS NOT NULL OR authorization_code_expires_at IS NOT NULL "
                + " OR user_code_expires_at IS NOT NULL OR device_code_expires_at IS NOT NULL) "
                + "AND COALESCE(access_token_expires_at, '1970-01-01 00:00:00') < ? "
                + "AND COALESCE(refresh_token_expires_at, '1970-01-01 00:00:00') < ? "
                + "AND COALESCE(oidc_id_token_expires_at, '1970-01-01 00:00:00') < ? "
                + "AND COALESCE(authorization_code_expires_at, '1970-01-01 00:00:00') < ? "
                + "AND COALESCE(user_code_expires_at, '1970-01-01 00:00:00') < ? "
                + "AND COALESCE(device_code_expires_at, '1970-01-01 00:00:00') < ? "
                + "LIMIT ?";
        int batchSize = Math.max(1, properties.getCleanupBatchSize());
        int total = 0;
        for (int loop = 0; loop < MAX_BATCH_LOOPS; loop++) {
            int deleted;
            try {
                deleted = jdbcTemplate.update(sql, cutoff, cutoff, cutoff, cutoff, cutoff, cutoff, batchSize);
            } catch (RuntimeException e) {
                // 这是 Spring 自己的表，删不动就该停下来说清楚，而不是把整个清理任务标记成失败
                log.warn("清理 oauth2_authorization 失败，已删除 {} 行后中止: {}", total, e.getMessage());
                return total;
            }
            total += deleted;
            if (deleted < batchSize) {
                return total;
            }
        }
        log.info("oauth2_authorization 单轮清理达到 {} 行上限，剩余积压留给下一轮", total);
        return total;
    }

    /** 分批删，避免一个大事务把 undo log 撑爆、也避免长时间持有行锁。 */
    private int deleteInBatches(String table, java.util.function.IntSupplier delete) {
        int batchSize = Math.max(1, properties.getCleanupBatchSize());
        int total = 0;
        for (int loop = 0; loop < MAX_BATCH_LOOPS; loop++) {
            int deleted;
            try {
                deleted = delete.getAsInt();
            } catch (RuntimeException e) {
                log.warn("清理 {} 失败，已删除 {} 行后中止: {}", table, total, e.getMessage());
                return total;
            }
            total += deleted;
            if (deleted < batchSize) {
                return total;
            }
        }
        log.info("{} 单轮清理达到 {} 行上限，剩余积压留给下一轮", table, total);
        return total;
    }
}
