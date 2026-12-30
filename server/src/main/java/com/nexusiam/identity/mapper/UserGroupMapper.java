package com.nexusiam.identity.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.identity.entity.UserGroupEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Select;

import java.util.List;

@Mapper
public interface UserGroupMapper extends BaseMapper<UserGroupEntity> {

    /** 查询到达刷新周期的启用动态组。 */
    @Select("SELECT * FROM nxi_user_group WHERE deleted = 0 AND status = 'ACTIVE' AND type = 'DYNAMIC' "
            + "AND (last_sync_at IS NULL OR last_sync_at <= DATE_SUB(NOW(), INTERVAL refresh_interval_minutes MINUTE)) "
            + "LIMIT 200")
    List<UserGroupEntity> selectDueDynamicGroups();
}
