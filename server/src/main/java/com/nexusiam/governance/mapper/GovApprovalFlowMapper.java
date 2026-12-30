package com.nexusiam.governance.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.governance.entity.GovApprovalFlowEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.util.List;

@Mapper
public interface GovApprovalFlowMapper extends BaseMapper<GovApprovalFlowEntity> {

    /** 审批流编码 → 定义（含平台级 tenant_id = 0，租户自有行优先），与 RoleMapper#selectByCode 一致。 */
    @Select("SELECT * FROM nxi_approval_flow WHERE deleted = 0 AND code = #{code} "
            + "AND tenant_id IN (0, #{tenantId}) ORDER BY tenant_id DESC LIMIT 1")
    GovApprovalFlowEntity selectByCode(@Param("tenantId") Long tenantId, @Param("code") String code);

    /** 某业务类型下启用中的审批流，按优先级升序；命中判定在服务层逐条做。 */
    @Select("SELECT * FROM nxi_approval_flow WHERE deleted = 0 AND status = 'ACTIVE' "
            + "AND tenant_id IN (0, #{tenantId}) AND business_type = #{businessType} "
            + "ORDER BY priority ASC, tenant_id DESC, id ASC")
    List<GovApprovalFlowEntity> selectActiveByBusinessType(@Param("tenantId") Long tenantId,
                                                           @Param("businessType") String businessType);
}
