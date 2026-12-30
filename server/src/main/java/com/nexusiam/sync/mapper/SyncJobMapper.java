package com.nexusiam.sync.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.sync.entity.SyncJobEntity;
import org.apache.ibatis.annotations.Mapper;

@Mapper
public interface SyncJobMapper extends BaseMapper<SyncJobEntity> {
}
