package com.nexusiam.governance.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.governance.entity.GovAccessReviewItemEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.util.List;
import java.util.Map;

@Mapper
public interface GovAccessReviewItemMapper extends BaseMapper<GovAccessReviewItemEntity> {

    /** 按决策结果分组统计，审查报告的主体数据（表无 deleted 列）。 */
    @Select("SELECT decision AS decision, COUNT(*) AS cnt FROM nxi_access_review_item "
            + "WHERE review_id = #{reviewId} GROUP BY decision")
    List<Map<String, Object>> selectDecisionGroup(@Param("reviewId") Long reviewId);

    /** 按审查人分组的进度：应收明细数与已决策数，用于报告里定位卡住的审查人。 */
    @Select("SELECT reviewer_id AS reviewerId, COUNT(*) AS total, "
            + "SUM(CASE WHEN decision <> 'PENDING' THEN 1 ELSE 0 END) AS decided, "
            + "SUM(CASE WHEN decision = 'REVOKE' THEN 1 ELSE 0 END) AS revoked "
            + "FROM nxi_access_review_item WHERE review_id = #{reviewId} GROUP BY reviewer_id")
    List<Map<String, Object>> selectReviewerProgress(@Param("reviewId") Long reviewId);

    /** 按授权类型分组统计，报告里区分角色 / 权限 / 应用授权的处置情况。 */
    @Select("SELECT grant_type AS grantType, COUNT(*) AS total, "
            + "SUM(CASE WHEN decision = 'REVOKE' THEN 1 ELSE 0 END) AS revoked "
            + "FROM nxi_access_review_item WHERE review_id = #{reviewId} GROUP BY grant_type")
    List<Map<String, Object>> selectGrantTypeGroup(@Param("reviewId") Long reviewId);
}
