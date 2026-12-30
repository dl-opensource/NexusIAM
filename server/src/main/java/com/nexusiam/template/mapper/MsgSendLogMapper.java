package com.nexusiam.template.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.template.entity.MsgSendLogEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

@Mapper
public interface MsgSendLogMapper extends BaseMapper<MsgSendLogEntity> {

    @Select("SELECT status AS k, COUNT(*) AS c FROM nxi_msg_send_log "
            + "WHERE tenant_id = #{tenantId} AND created_at >= #{from} GROUP BY status")
    List<Map<String, Object>> countByStatus(@Param("tenantId") Long tenantId, @Param("from") LocalDateTime from);

    @Select("SELECT channel AS k, COUNT(*) AS c FROM nxi_msg_send_log "
            + "WHERE tenant_id = #{tenantId} AND created_at >= #{from} GROUP BY channel")
    List<Map<String, Object>> countByChannel(@Param("tenantId") Long tenantId, @Param("from") LocalDateTime from);
}
