package com.nexusiam.governance.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.nexusiam.governance.entity.GovApprovalTodoEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;

@Mapper
public interface GovApprovalTodoMapper extends BaseMapper<GovApprovalTodoEntity> {

    /** 某审批人未处理的待办数，用于门户角标。 */
    @Select("SELECT COUNT(*) FROM nxi_approval_todo WHERE tenant_id = #{tenantId} "
            + "AND approver_id = #{approverId} AND status = 'PENDING'")
    long countPendingByApprover(@Param("tenantId") Long tenantId, @Param("approverId") Long approverId);

    /** 某实例某节点未处理的待办数，会签（ALL）判定用。 */
    @Select("SELECT COUNT(*) FROM nxi_approval_todo WHERE task_id = #{taskId} AND step = #{step} "
            + "AND status = 'PENDING'")
    long countPendingByStep(@Param("taskId") Long taskId, @Param("step") Integer step);

    /**
     * 「我的待办」分页。
     *
     * <p>业务类型与单号关键字都在 {@code nxi_approval_task} 上，因此必须 JOIN；
     * 用 JOIN 而不是先查任务 ID 再 IN，是因为在途任务可能上万，IN 子句会撑爆 SQL 长度。
     * 第一个参数是 {@link IPage}，由 {@code PaginationInnerInterceptor} 自动拼 LIMIT 与 COUNT。</p>
     */
    @Select("<script>"
            + "SELECT t.* FROM nxi_approval_todo t JOIN nxi_approval_task k ON k.id = t.task_id "
            + "WHERE t.tenant_id = #{tenantId} AND t.approver_id = #{approverId} AND t.status = #{status} "
            + "<if test='businessType != null and businessType != \"\"'>"
            + "AND k.business_type = #{businessType} "
            + "</if>"
            + "<if test='overdue != null and overdue'>"
            + "AND t.due_at IS NOT NULL AND t.due_at &lt;= #{now} "
            + "</if>"
            + "<if test='keyword != null and keyword != \"\"'>"
            + "AND k.business_no LIKE CONCAT('%', #{keyword}, '%') "
            + "</if>"
            + "ORDER BY t.due_at ASC, t.id DESC"
            + "</script>")
    IPage<GovApprovalTodoEntity> selectTodoPage(IPage<GovApprovalTodoEntity> page,
                                                @Param("tenantId") Long tenantId,
                                                @Param("approverId") Long approverId,
                                                @Param("status") String status,
                                                @Param("businessType") String businessType,
                                                @Param("overdue") Boolean overdue,
                                                @Param("now") LocalDateTime now,
                                                @Param("keyword") String keyword);
}
