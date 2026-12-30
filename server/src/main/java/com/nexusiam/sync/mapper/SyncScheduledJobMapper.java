package com.nexusiam.sync.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.sync.entity.SyncScheduledJobEntity;
import org.apache.ibatis.annotations.Mapper;

/**
 * 定时任务注册表 Mapper。
 *
 * <p>类名刻意带 {@code Sync} 前缀：MyBatis-Plus 的 Mapper Bean 名由「首字母小写的简单类名」决定，
 * 实体类型别名也按简单类名注册，与别的模块撞名会直接抛
 * {@code ConflictingBeanDefinitionException} 让容器起不来。</p>
 */
@Mapper
public interface SyncScheduledJobMapper extends BaseMapper<SyncScheduledJobEntity> {
}
