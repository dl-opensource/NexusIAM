package com.nexusiam.ueba.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.ueba.entity.UebaBaselineEntity;
import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

/**
 * UEBA 行为基线 Mapper。
 *
 * <p>除 MyBatis-Plus 的通用 CRUD 外只提供 {@link #upsert}：基线重建要按唯一键
 * {@code (tenant_id, subject_type, subject_id, dimension, bucket_key)} 覆盖写入，
 * 用「先查后写」在多实例部署或手动重建与定时任务并发时会产生唯一键冲突，
 * 由数据库的 {@code ON DUPLICATE KEY UPDATE} 承担才是原子的。</p>
 */
@Mapper
public interface UebaBaselineMapper extends BaseMapper<UebaBaselineEntity> {

    /**
     * 按唯一键覆盖写入一行基线。
     *
     * <p>{@code first_seen_at} 用 {@code COALESCE(VALUES(...), first_seen_at)} 保留最早值——
     * 一个地点「第一次出现」的时间点是判定新地理位置登录的关键证据，不能因为重算就被刷成今天。
     * {@code updated_at} 显式置为当前时间，因为自定义 SQL 不会走 MyBatis-Plus 的自动填充。</p>
     *
     * @return 受影响行数，插入为 1，更新为 2（MySQL 的 ON DUPLICATE KEY UPDATE 语义）
     */
    @Insert("""
            INSERT INTO nxi_ueba_baseline
            (tenant_id, subject_type, subject_id, dimension, bucket_key, sample_count,
             mean, stddev, min_value, max_value, p50, p95, frequency_per_day,
             first_seen_at, last_seen_at, confidence, computed_at, updated_at)
            VALUES
            (#{e.tenantId}, #{e.subjectType}, #{e.subjectId}, #{e.dimension}, #{e.bucketKey}, #{e.sampleCount},
             #{e.mean}, #{e.stddev}, #{e.minValue}, #{e.maxValue}, #{e.p50}, #{e.p95}, #{e.frequencyPerDay},
             #{e.firstSeenAt}, #{e.lastSeenAt}, #{e.confidence}, #{e.computedAt}, #{e.computedAt})
            ON DUPLICATE KEY UPDATE
             sample_count = VALUES(sample_count),
             mean = VALUES(mean),
             stddev = VALUES(stddev),
             min_value = VALUES(min_value),
             max_value = VALUES(max_value),
             p50 = VALUES(p50),
             p95 = VALUES(p95),
             frequency_per_day = VALUES(frequency_per_day),
             first_seen_at = LEAST(COALESCE(first_seen_at, VALUES(first_seen_at)), VALUES(first_seen_at)),
             last_seen_at = GREATEST(COALESCE(last_seen_at, VALUES(last_seen_at)), VALUES(last_seen_at)),
             confidence = VALUES(confidence),
             computed_at = VALUES(computed_at),
             updated_at = VALUES(computed_at)
            """)
    int upsert(@Param("e") UebaBaselineEntity entity);
}
