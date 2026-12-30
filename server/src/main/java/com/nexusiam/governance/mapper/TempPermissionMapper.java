package com.nexusiam.governance.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.governance.entity.TempPermissionEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface TempPermissionMapper extends BaseMapper<TempPermissionEntity> {

    /** 已到期但仍标记 ACTIVE 的工单，供定时回收；真实授权同步回收，二者不能只做一个。 */
    @Select("SELECT * FROM nxi_temp_permission WHERE deleted = 0 AND status = 'ACTIVE' "
            + "AND expire_at IS NOT NULL AND expire_at <= #{now} ORDER BY expire_at ASC LIMIT #{limit}")
    List<TempPermissionEntity> selectExpiredActive(@Param("now") LocalDateTime now, @Param("limit") int limit);

    /** 即将到期且尚未提醒过的工单（notified_before = 0），提醒一次后置位避免重复打扰。 */
    @Select("SELECT * FROM nxi_temp_permission WHERE deleted = 0 AND status = 'ACTIVE' "
            + "AND notified_before = 0 AND expire_at IS NOT NULL "
            + "AND expire_at > #{now} AND expire_at <= #{until} ORDER BY expire_at ASC LIMIT #{limit}")
    List<TempPermissionEntity> selectExpiringSoon(@Param("now") LocalDateTime now,
                                                  @Param("until") LocalDateTime until,
                                                  @Param("limit") int limit);

    /** 仍处于审批中的工单，用于撤回与超时兜底。 */
    @Select("SELECT * FROM nxi_temp_permission WHERE deleted = 0 AND status = 'PENDING' "
            + "AND updated_at <= #{before} ORDER BY id ASC LIMIT #{limit}")
    List<TempPermissionEntity> selectStalePending(@Param("before") LocalDateTime before, @Param("limit") int limit);
}
