package com.nexusiam.ueba.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.ueba.entity.AlertEntity;
import org.apache.ibatis.annotations.Mapper;

/**
 * 安全告警 Mapper。
 *
 * <p>告警表没有逻辑删除列，删除是物理的；租户隔离同样必须由 Service 层显式拼 {@code tenant_id}。</p>
 */
@Mapper
public interface AlertMapper extends BaseMapper<AlertEntity> {
}
