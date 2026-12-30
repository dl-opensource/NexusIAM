package com.nexusiam.governance.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.governance.entity.GovApprovalTaskEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface GovApprovalTaskMapper extends BaseMapper<GovApprovalTaskEntity> {

    /** 已超当前节点截止时间但仍未结单的实例，供超时处理定时任务扫描（表无 deleted 列）。 */
    @Select("SELECT * FROM nxi_approval_task WHERE status = 'PENDING' "
            + "AND due_at IS NOT NULL AND due_at <= #{now} ORDER BY due_at ASC LIMIT #{limit}")
    List<GovApprovalTaskEntity> selectOverdue(@Param("now") LocalDateTime now, @Param("limit") int limit);

    /**
     * 业务单据对应的最新审批实例，撤回与状态回查用。
     *
     * <p>{@code business_id} 只是业务表主键，全局唯一却可枚举，不带租户条件就等于让调用方凭一个 id
     * 读到别的租户的审批实例。租户范围与 {@code ApprovalTaskService#requireTask} 同一口径
     * （本租户 + 平台下发），这样这里查得到的实例，紧接着的 withdraw / approve 也一定认。</p>
     */
    @Select("<script>"
            + "SELECT * FROM nxi_approval_task WHERE business_type = #{businessType} "
            + "AND business_id = #{businessId} "
            + "AND tenant_id IN "
            + "<foreach collection='tenantIds' item='tid' open='(' separator=',' close=')'>#{tid}</foreach> "
            + "ORDER BY id DESC LIMIT 1"
            + "</script>")
    GovApprovalTaskEntity selectLatestByBusiness(@Param("businessType") String businessType,
                                                 @Param("businessId") Long businessId,
                                                 @Param("tenantIds") List<Long> tenantIds);

    /** 引用了指定审批流且仍在运行的实例数，删除定义前的引用检查。 */
    @Select("SELECT COUNT(*) FROM nxi_approval_task WHERE flow_id = #{flowId} AND status = 'PENDING'")
    long countRunningByFlow(@Param("flowId") Long flowId);
}
