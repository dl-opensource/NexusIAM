package com.nexusiam.governance.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.governance.entity.GovApprovalRecordEntity;
import org.apache.ibatis.annotations.Mapper;

/**
 * 审批记录只增不改，因此这里只有 BaseMapper 的插入与查询能力，服务层不提供任何更新入口。
 */
@Mapper
public interface GovApprovalRecordMapper extends BaseMapper<GovApprovalRecordEntity> {
}
