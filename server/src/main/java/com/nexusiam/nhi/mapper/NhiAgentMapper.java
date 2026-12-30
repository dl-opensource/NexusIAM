package com.nexusiam.nhi.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.nhi.entity.NhiAgentEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface NhiAgentMapper extends BaseMapper<NhiAgentEntity> {

    @Select("SELECT * FROM nxi_agent WHERE deleted = 0 AND tenant_id = #{tenantId} "
            + "AND agent_id = #{agentId} LIMIT 1")
    NhiAgentEntity selectByAgentId(@Param("tenantId") Long tenantId, @Param("agentId") String agentId);

    /**
     * 认证路径还不知道租户，必须跨租户按 agent_id 检索。
     * 平台默认生成的 agent_id 带随机后缀（全局唯一），运维自定义的短标识才可能跨租户重名，
     * 此时返回列表由调用方逐个校验凭证，绝不"取第一条"。
     */
    @Select("SELECT * FROM nxi_agent WHERE deleted = 0 AND agent_id = #{agentId} ORDER BY id")
    List<NhiAgentEntity> selectByAgentIdAnyTenant(@Param("agentId") String agentId);

    /** 认证命中后刷新活跃时间，节流由服务层控制。 */
    @Update("UPDATE nxi_agent SET last_active_at = #{now}, updated_at = #{now} "
            + "WHERE id = #{id} AND deleted = 0")
    int touchLastActive(@Param("id") Long id, @Param("now") LocalDateTime now);

    /** 审查到期（last_review_at + review_interval_days 已过）的在用 Agent，供巡检任务提醒。 */
    @Select("SELECT * FROM nxi_agent WHERE deleted = 0 AND status = 'ACTIVE' "
            + "AND lifecycle_stage = 'ACTIVE' AND review_interval_days > 0 "
            + "AND COALESCE(last_review_at, created_at) <= DATE_SUB(#{now}, INTERVAL review_interval_days DAY) "
            + "LIMIT #{limit}")
    List<NhiAgentEntity> selectReviewOverdue(@Param("now") LocalDateTime now, @Param("limit") int limit);
}
