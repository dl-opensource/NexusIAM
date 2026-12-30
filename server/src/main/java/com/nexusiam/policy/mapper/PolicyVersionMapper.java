package com.nexusiam.policy.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.policy.entity.PolicyVersionEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

@Mapper
public interface PolicyVersionMapper extends BaseMapper<PolicyVersionEntity> {

    @Select("""
            SELECT * FROM nxi_policy_version
            WHERE policy_id = #{policyId} AND version = #{version} LIMIT 1
            """)
    PolicyVersionEntity selectByPolicyAndVersion(@Param("policyId") Long policyId,
                                                @Param("version") Integer version);

    @Select("SELECT COALESCE(MAX(version), 0) FROM nxi_policy_version WHERE policy_id = #{policyId}")
    Integer selectMaxVersion(@Param("policyId") Long policyId);
}
