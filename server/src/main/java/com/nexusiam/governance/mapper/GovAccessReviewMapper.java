package com.nexusiam.governance.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.governance.entity.GovAccessReviewEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface GovAccessReviewMapper extends BaseMapper<GovAccessReviewEntity> {

    /** 审查活动编码 → 活动（含平台级 tenant_id = 0，租户自有行优先）。 */
    @Select("SELECT * FROM nxi_access_review WHERE deleted = 0 AND code = #{code} "
            + "AND tenant_id IN (0, #{tenantId}) ORDER BY tenant_id DESC LIMIT 1")
    GovAccessReviewEntity selectByCode(@Param("tenantId") Long tenantId, @Param("code") String code);

    /**
     * 审查窗口已结束但仍未收尾的活动，供定时任务做超时处置
     * （auto_revoke_on_timeout=1 时把未决策明细按回收处理，否则按保留收尾）。
     */
    @Select("SELECT * FROM nxi_access_review WHERE deleted = 0 AND status = 'IN_PROGRESS' "
            + "AND started_at IS NOT NULL "
            + "AND DATE_ADD(started_at, INTERVAL duration_days DAY) <= #{now} "
            + "ORDER BY id ASC LIMIT #{limit}")
    List<GovAccessReviewEntity> selectOverdue(@Param("now") LocalDateTime now, @Param("limit") int limit);
}
