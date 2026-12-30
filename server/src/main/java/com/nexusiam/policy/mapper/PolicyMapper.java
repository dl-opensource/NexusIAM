package com.nexusiam.policy.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.policy.entity.PolicyEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.util.List;

@Mapper
public interface PolicyMapper extends BaseMapper<PolicyEntity> {

    /**
     * 加载参与决策的策略：租户自有策略 + 平台级（tenant_id = 0）策略，
     * 按 priority 升序、id 升序排列。
     */
    @Select("""
            SELECT * FROM nxi_policy
            WHERE deleted = 0 AND enabled = 1 AND tenant_id IN (0, #{tenantId})
            ORDER BY priority ASC, tenant_id ASC, id ASC
            """)
    List<PolicyEntity> selectActivePolicies(@Param("tenantId") Long tenantId);

    /** 缓存版本签名：条数 + 最近更新时间戳，任一变化即失效。 */
    @Select("""
            SELECT CONCAT(COUNT(*), ':', COALESCE(UNIX_TIMESTAMP(MAX(updated_at)), 0))
            FROM nxi_policy WHERE deleted = 0 AND enabled = 1 AND tenant_id IN (0, #{tenantId})
            """)
    String selectRevisionSignature(@Param("tenantId") Long tenantId);

    @Select("SELECT * FROM nxi_policy WHERE deleted = 0 AND tenant_id = #{tenantId} AND code = #{code} LIMIT 1")
    PolicyEntity selectByCode(@Param("tenantId") Long tenantId, @Param("code") String code);
}
