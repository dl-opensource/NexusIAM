package com.nexusiam.nhi.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.nhi.entity.NhiDelegationEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface NhiDelegationMapper extends BaseMapper<NhiDelegationEntity> {

    /** 委派标识全局唯一（uk_delegation_id），跨租户可直接定位。 */
    @Select("SELECT * FROM nxi_delegation WHERE deleted = 0 AND delegation_id = #{delegationId} LIMIT 1")
    NhiDelegationEntity selectByDelegationId(@Param("delegationId") String delegationId);

    /**
     * 消费一次委派额度：条件里带 used_count 上界，靠数据库行锁保证并发下不会超发。
     * max_uses = 0 表示不限次，此时只累加计数。
     *
     * @return 影响行数，0 表示额度已被其他请求抢占或委派已失效
     */
    @Update("UPDATE nxi_delegation SET used_count = used_count + 1, updated_at = #{now} "
            + "WHERE id = #{id} AND deleted = 0 AND status = 'ACTIVE' "
            + "AND effective_at <= #{now} AND expire_at > #{now} "
            + "AND (max_uses = 0 OR used_count < max_uses)")
    int consumeUse(@Param("id") Long id, @Param("now") LocalDateTime now);

    /** 受托方当前可用的委派（含尚未生效的，由服务层再判定），命中 idx_deleg_delegate。 */
    @Select("SELECT * FROM nxi_delegation WHERE deleted = 0 AND tenant_id = #{tenantId} "
            + "AND delegate_type = #{delegateType} AND delegate_id = #{delegateId} "
            + "AND status = 'ACTIVE' AND expire_at > #{now} ORDER BY expire_at ASC LIMIT #{limit}")
    List<NhiDelegationEntity> selectUsableByDelegate(@Param("tenantId") Long tenantId,
                                                     @Param("delegateType") String delegateType,
                                                     @Param("delegateId") Long delegateId,
                                                     @Param("now") LocalDateTime now,
                                                     @Param("limit") int limit);

    /** 已过 expire_at 但仍标记 ACTIVE 的委派，供定时任务收敛状态，命中 idx_deleg_expires。 */
    @Select("SELECT * FROM nxi_delegation WHERE deleted = 0 AND status = 'ACTIVE' "
            + "AND expire_at <= #{now} LIMIT #{limit}")
    List<NhiDelegationEntity> selectExpiredActive(@Param("now") LocalDateTime now, @Param("limit") int limit);

    /** 撤销某授权方名下全部在途委派（离职、账号停用等场景）。 */
    @Update("UPDATE nxi_delegation SET status = 'REVOKED', revoked_at = #{now}, revoked_by = #{operator}, "
            + "revoke_reason = #{reason}, updated_at = #{now} "
            + "WHERE deleted = 0 AND tenant_id = #{tenantId} AND status = 'ACTIVE' "
            + "AND delegator_type = #{delegatorType} AND delegator_id = #{delegatorId}")
    int revokeAllOfDelegator(@Param("tenantId") Long tenantId, @Param("delegatorType") String delegatorType,
                             @Param("delegatorId") Long delegatorId, @Param("now") LocalDateTime now,
                             @Param("operator") String operator, @Param("reason") String reason);
}
