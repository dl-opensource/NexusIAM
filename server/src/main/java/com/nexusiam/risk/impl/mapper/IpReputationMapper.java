package com.nexusiam.risk.impl.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.risk.impl.entity.IpReputationEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Update;

@Mapper
public interface IpReputationMapper extends BaseMapper<IpReputationEntity> {

    @Update("UPDATE nxi_ip_reputation SET hit_count = hit_count + 1 WHERE id = #{id}")
    int increaseHit(@Param("id") Long id);
}
