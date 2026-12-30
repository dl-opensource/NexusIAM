package com.nexusiam.notify.impl.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.notify.impl.entity.InboxMessageEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

@Mapper
public interface InboxMessageMapper extends BaseMapper<InboxMessageEntity> {

    @Select("""
            SELECT COUNT(1) FROM nxi_inbox_message
            WHERE user_id = #{userId} AND tenant_id = #{tenantId} AND read_flag = 0 AND deleted = 0
            """)
    long countUnread(@Param("userId") Long userId, @Param("tenantId") Long tenantId);
}
