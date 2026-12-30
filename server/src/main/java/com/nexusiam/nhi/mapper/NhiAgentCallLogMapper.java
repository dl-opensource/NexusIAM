package com.nexusiam.nhi.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.nhi.entity.NhiAgentCallLogEntity;
import com.nexusiam.nhi.vo.AgentCallStatVO;
import org.apache.ibatis.annotations.Delete;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface NhiAgentCallLogMapper extends BaseMapper<NhiAgentCallLogEntity> {

    /** 单个 Agent 的调用画像：裁决分布、结果分布、时延与被代表用户数。 */
    @Select("SELECT COUNT(*) AS totalCalls, "
            + "COALESCE(SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END), 0) AS allowedCalls, "
            + "COALESCE(SUM(CASE WHEN decision = 'DENY' THEN 1 ELSE 0 END), 0) AS deniedCalls, "
            + "COALESCE(SUM(CASE WHEN decision = 'STEP_UP' THEN 1 ELSE 0 END), 0) AS stepUpCalls, "
            + "COALESCE(SUM(CASE WHEN decision = 'APPROVAL_REQUIRED' THEN 1 ELSE 0 END), 0) AS approvalRequiredCalls, "
            + "COALESCE(SUM(CASE WHEN result_status = 'SUCCESS' THEN 1 ELSE 0 END), 0) AS successCalls, "
            + "COALESCE(SUM(CASE WHEN result_status IS NOT NULL AND result_status <> 'SUCCESS' THEN 1 ELSE 0 END), 0) AS failedCalls, "
            + "COALESCE(AVG(duration_ms), 0) AS avgDurationMs, "
            + "COALESCE(MAX(duration_ms), 0) AS maxDurationMs, "
            + "COUNT(DISTINCT tool_name) AS distinctTools, "
            + "COUNT(DISTINCT on_behalf_of_user_id) AS distinctUsers, "
            + "MIN(created_at) AS firstCalledAt, MAX(created_at) AS lastCalledAt "
            + "FROM nxi_agent_call_log WHERE tenant_id = #{tenantId} AND agent_id = #{agentId} "
            + "AND created_at >= #{from} AND created_at < #{to}")
    AgentCallStatVO statOfAgent(@Param("tenantId") Long tenantId, @Param("agentId") Long agentId,
                                @Param("from") LocalDateTime from, @Param("to") LocalDateTime to);

    /** 按天聚合的调用趋势。 */
    @Select("SELECT DATE(created_at) AS bucket, COUNT(*) AS totalCalls, "
            + "COALESCE(SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END), 0) AS allowedCalls, "
            + "COALESCE(SUM(CASE WHEN decision <> 'ALLOW' THEN 1 ELSE 0 END), 0) AS deniedCalls, "
            + "COALESCE(AVG(duration_ms), 0) AS avgDurationMs "
            + "FROM nxi_agent_call_log WHERE tenant_id = #{tenantId} AND agent_id = #{agentId} "
            + "AND created_at >= #{from} AND created_at < #{to} "
            + "GROUP BY DATE(created_at) ORDER BY bucket ASC")
    List<AgentCallStatVO> dailySeriesOfAgent(@Param("tenantId") Long tenantId, @Param("agentId") Long agentId,
                                             @Param("from") LocalDateTime from, @Param("to") LocalDateTime to);

    /** 工具维度排行：调用量、拒绝量与平均时延，命中 idx_agent_call_tool。 */
    @Select("SELECT tool_name AS bucket, COUNT(*) AS totalCalls, "
            + "COALESCE(SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END), 0) AS allowedCalls, "
            + "COALESCE(SUM(CASE WHEN decision <> 'ALLOW' THEN 1 ELSE 0 END), 0) AS deniedCalls, "
            + "COALESCE(AVG(duration_ms), 0) AS avgDurationMs "
            + "FROM nxi_agent_call_log WHERE tenant_id = #{tenantId} AND agent_id = #{agentId} "
            + "AND created_at >= #{from} AND created_at < #{to} "
            + "GROUP BY tool_name ORDER BY totalCalls DESC LIMIT #{limit}")
    List<AgentCallStatVO> topToolsOfAgent(@Param("tenantId") Long tenantId, @Param("agentId") Long agentId,
                                          @Param("from") LocalDateTime from, @Param("to") LocalDateTime to,
                                          @Param("limit") int limit);

    /** 租户维度各 Agent 调用量排行，用于全局态势与配额巡检。 */
    @Select("SELECT agent_id AS agentId, MAX(agent_name) AS bucket, COUNT(*) AS totalCalls, "
            + "COALESCE(SUM(CASE WHEN decision <> 'ALLOW' THEN 1 ELSE 0 END), 0) AS deniedCalls "
            + "FROM nxi_agent_call_log WHERE tenant_id = #{tenantId} "
            + "AND created_at >= #{from} AND created_at < #{to} "
            + "GROUP BY agent_id ORDER BY totalCalls DESC LIMIT #{limit}")
    List<AgentCallStatVO> topAgentsOfTenant(@Param("tenantId") Long tenantId,
                                            @Param("from") LocalDateTime from, @Param("to") LocalDateTime to,
                                            @Param("limit") int limit);

    /**
     * 保留期清理，单次最多删 {@code limit} 行。
     *
     * <p>必须分批：无 LIMIT 的 DELETE 在积压很大时是一个巨型事务，长时间持锁、undo log 撑大、
     * 主从延迟拉高。调用方循环调用直到返回行数小于 limit。</p>
     */
    @Delete("DELETE FROM nxi_agent_call_log WHERE created_at < #{before} LIMIT #{limit}")
    int deleteBefore(@Param("before") LocalDateTime before, @Param("limit") int limit);
}
