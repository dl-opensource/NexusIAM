package com.nexusiam.ueba.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.ueba.entity.AlertRuleEntity;
import org.apache.ibatis.annotations.Mapper;

/**
 * 告警规则 Mapper。
 *
 * <p>规则表带 {@code deleted} 逻辑删除列，删除与查询由 MyBatis-Plus 的 {@code @TableLogic}
 * 自动处理；但<b>租户隔离不在这里</b>——租户拦截器未启用，所有查询条件必须由 Service 层显式拼上
 * {@code tenant_id}，否则一次规则读取就能把别的租户的处置策略全部带出来。</p>
 */
@Mapper
public interface AlertRuleMapper extends BaseMapper<AlertRuleEntity> {
}
