package com.nexusiam.authz.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.authz.entity.SubjectRoleEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface SubjectRoleMapper extends BaseMapper<SubjectRoleEntity> {

    /** 角色当前生效的绑定，用于权限变更后的缓存精准失效与 max_members 统计。 */
    @Select("SELECT * FROM nxi_subject_role WHERE deleted = 0 AND status = 'ACTIVE' AND role_id = #{roleId} "
            + "AND (expire_at IS NULL OR expire_at > #{now}) LIMIT 5000")
    List<SubjectRoleEntity> selectActiveByRoleId(@Param("roleId") Long roleId, @Param("now") LocalDateTime now);

    /** 即将到期的生效绑定（到期提醒与自动回收）。 */
    @Select("SELECT * FROM nxi_subject_role WHERE deleted = 0 AND status = 'ACTIVE' "
            + "AND tenant_id IN (0, #{tenantId}) AND expire_at IS NOT NULL "
            + "AND expire_at > #{now} AND expire_at <= #{until} ORDER BY expire_at ASC LIMIT #{limit}")
    List<SubjectRoleEntity> selectExpiringSoon(@Param("tenantId") Long tenantId,
                                               @Param("now") LocalDateTime now,
                                               @Param("until") LocalDateTime until,
                                               @Param("limit") int limit);

    /** 已过到期时间但仍标记为 ACTIVE 的绑定，用于定时回收。 */
    @Select("SELECT * FROM nxi_subject_role WHERE deleted = 0 AND status = 'ACTIVE' "
            + "AND expire_at IS NOT NULL AND expire_at <= #{now} LIMIT 1000")
    List<SubjectRoleEntity> selectExpired(@Param("now") LocalDateTime now);
}
