package com.nexusiam.nhi.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.nhi.entity.NhiApiKeyUsageEntity;
import com.nexusiam.nhi.vo.ApiKeyUsageStatVO;
import org.apache.ibatis.annotations.Delete;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface NhiApiKeyUsageMapper extends BaseMapper<NhiApiKeyUsageEntity> {

    /** 总量与放行/拒绝/限流分布。别名一律用驼峰，交给 map-underscore-to-camel-case 自动映射。 */
    @Select("SELECT COUNT(*) AS totalCalls, "
            + "COALESCE(SUM(CASE WHEN result = 'ALLOW' THEN 1 ELSE 0 END), 0) AS allowedCalls, "
            + "COALESCE(SUM(CASE WHEN result = 'DENY' THEN 1 ELSE 0 END), 0) AS deniedCalls, "
            + "COALESCE(SUM(CASE WHEN result = 'RATE_LIMITED' THEN 1 ELSE 0 END), 0) AS rateLimitedCalls, "
            + "COALESCE(AVG(duration_ms), 0) AS avgDurationMs, "
            + "COALESCE(MAX(duration_ms), 0) AS maxDurationMs, "
            + "MIN(created_at) AS firstUsedAt, MAX(created_at) AS lastUsedAt "
            + "FROM nxi_api_key_usage WHERE tenant_id = #{tenantId} AND api_key_id = #{apiKeyId} "
            + "AND created_at >= #{from} AND created_at < #{to}")
    ApiKeyUsageStatVO statOfKey(@Param("tenantId") Long tenantId, @Param("apiKeyId") Long apiKeyId,
                                @Param("from") LocalDateTime from, @Param("to") LocalDateTime to);

    /** 按天聚合的调用趋势，用于控制台折线图。 */
    @Select("SELECT DATE(created_at) AS bucket, COUNT(*) AS totalCalls, "
            + "COALESCE(SUM(CASE WHEN result = 'ALLOW' THEN 1 ELSE 0 END), 0) AS allowedCalls, "
            + "COALESCE(SUM(CASE WHEN result = 'DENY' THEN 1 ELSE 0 END), 0) AS deniedCalls, "
            + "COALESCE(SUM(CASE WHEN result = 'RATE_LIMITED' THEN 1 ELSE 0 END), 0) AS rateLimitedCalls, "
            + "COALESCE(AVG(duration_ms), 0) AS avgDurationMs "
            + "FROM nxi_api_key_usage WHERE tenant_id = #{tenantId} AND api_key_id = #{apiKeyId} "
            + "AND created_at >= #{from} AND created_at < #{to} "
            + "GROUP BY DATE(created_at) ORDER BY bucket ASC")
    List<ApiKeyUsageStatVO> dailySeriesOfKey(@Param("tenantId") Long tenantId, @Param("apiKeyId") Long apiKeyId,
                                             @Param("from") LocalDateTime from, @Param("to") LocalDateTime to);

    /** 热点路径 Top N，帮助识别 Key 的实际用途与异常调用面。 */
    @Select("SELECT path AS bucket, method AS method, COUNT(*) AS totalCalls, "
            + "COALESCE(SUM(CASE WHEN result = 'ALLOW' THEN 1 ELSE 0 END), 0) AS allowedCalls, "
            + "COALESCE(SUM(CASE WHEN result <> 'ALLOW' THEN 1 ELSE 0 END), 0) AS deniedCalls "
            + "FROM nxi_api_key_usage WHERE tenant_id = #{tenantId} AND api_key_id = #{apiKeyId} "
            + "AND created_at >= #{from} AND created_at < #{to} "
            + "GROUP BY path, method ORDER BY totalCalls DESC LIMIT #{limit}")
    List<ApiKeyUsageStatVO> topPathsOfKey(@Param("tenantId") Long tenantId, @Param("apiKeyId") Long apiKeyId,
                                          @Param("from") LocalDateTime from, @Param("to") LocalDateTime to,
                                          @Param("limit") int limit);

    /** 租户维度的 Key 用量汇总（跨 Key），用于配额与巡检。 */
    @Select("SELECT key_id AS bucket, COUNT(*) AS totalCalls, "
            + "COALESCE(SUM(CASE WHEN result = 'ALLOW' THEN 1 ELSE 0 END), 0) AS allowedCalls, "
            + "COALESCE(SUM(CASE WHEN result <> 'ALLOW' THEN 1 ELSE 0 END), 0) AS deniedCalls "
            + "FROM nxi_api_key_usage WHERE tenant_id = #{tenantId} "
            + "AND created_at >= #{from} AND created_at < #{to} "
            + "GROUP BY key_id ORDER BY totalCalls DESC LIMIT #{limit}")
    List<ApiKeyUsageStatVO> topKeysOfTenant(@Param("tenantId") Long tenantId,
                                            @Param("from") LocalDateTime from, @Param("to") LocalDateTime to,
                                            @Param("limit") int limit);

    /**
     * 保留期清理：删除早于给定时间的调用流水，单次最多 {@code limit} 行，返回删除行数。
     *
     * <p>必须分批：无 LIMIT 的 DELETE 在积压很大时是一个巨型事务。调用方循环调用直到
     * 返回行数小于 limit。</p>
     */
    @Delete("DELETE FROM nxi_api_key_usage WHERE created_at < #{before} LIMIT #{limit}")
    int deleteBefore(@Param("before") LocalDateTime before, @Param("limit") int limit);
}
