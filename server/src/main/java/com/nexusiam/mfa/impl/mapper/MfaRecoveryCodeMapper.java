package com.nexusiam.mfa.impl.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.mfa.impl.entity.MfaRecoveryCodeEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

@Mapper
public interface MfaRecoveryCodeMapper extends BaseMapper<MfaRecoveryCodeEntity> {

    /** 原子消费：只有 used=0 且未过期的那一行会被更新，避免同一恢复码被并发使用两次。 */
    @Update("""
            UPDATE nxi_mfa_recovery_code
            SET used = 1, used_at = NOW()
            WHERE id = #{id} AND used = 0 AND (expire_at IS NULL OR expire_at > NOW())
            """)
    int consumeById(@Param("id") Long id);

    @Select("""
            SELECT COUNT(*) FROM nxi_mfa_recovery_code
            WHERE tenant_id = #{tenantId} AND user_id = #{userId} AND used = 0
              AND (expire_at IS NULL OR expire_at > NOW())
            """)
    int countRemaining(@Param("tenantId") Long tenantId, @Param("userId") Long userId);
}
