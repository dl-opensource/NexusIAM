package com.nexusiam.device.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.device.entity.DeviceEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

@Mapper
public interface DeviceMapper extends BaseMapper<DeviceEntity> {

    @Select("""
            SELECT compliance_status AS k, COUNT(*) AS c FROM nxi_device
            WHERE tenant_id = #{tenantId} AND deleted = 0 GROUP BY compliance_status
            """)
    List<Map<String, Object>> countByCompliance(@Param("tenantId") long tenantId);

    @Select("""
            SELECT COUNT(*) FROM nxi_device
            WHERE tenant_id = #{tenantId} AND deleted = 0 AND trusted = 1
              AND trusted_until IS NOT NULL AND trusted_until > #{now}
            """)
    int countTrusted(@Param("tenantId") long tenantId, @Param("now") LocalDateTime now);
}
