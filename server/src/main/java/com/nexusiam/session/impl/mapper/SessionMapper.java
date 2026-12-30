package com.nexusiam.session.impl.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.session.impl.entity.SessionEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

@Mapper
public interface SessionMapper extends BaseMapper<SessionEntity> {

    /** 批量把已过期的活跃会话标记为 EXPIRED，返回影响行数。 */
    @Update("""
            UPDATE nxi_session SET status = 'EXPIRED', logout_at = #{now}, logout_reason = 'TIMEOUT'
            WHERE status = 'ACTIVE' AND (absolute_expire_at <= #{now} OR idle_expire_at <= #{now})
            LIMIT #{limit}
            """)
    int expireStale(@Param("now") LocalDateTime now, @Param("limit") int limit);

    @Select("""
            SELECT id, tenant_id, user_id, principal_name, last_access_at, login_at
            FROM nxi_session
            WHERE status = 'ACTIVE' AND (absolute_expire_at <= #{now} OR idle_expire_at <= #{now})
            LIMIT #{limit}
            """)
    List<Map<String, Object>> selectStaleIds(@Param("now") LocalDateTime now, @Param("limit") int limit);

    @Select("""
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN risk_level = 'CRITICAL' THEN 1 ELSE 0 END) AS criticalCount,
                   SUM(CASE WHEN risk_level = 'HIGH' THEN 1 ELSE 0 END) AS highCount,
                   SUM(CASE WHEN hijack_suspected = 1 THEN 1 ELSE 0 END) AS hijackCount
            FROM nxi_session WHERE status = 'ACTIVE' AND tenant_id = #{tenantId}
            """)
    Map<String, Object> statsByTenant(@Param("tenantId") Long tenantId);

    @Select("""
            SELECT COUNT(DISTINCT user_id) FROM nxi_session
            WHERE status = 'ACTIVE' AND tenant_id = #{tenantId}
            """)
    long countOnlineUsers(@Param("tenantId") Long tenantId);
}
