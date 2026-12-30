package com.nexusiam.app.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.app.entity.AppEntity;
import org.apache.ibatis.annotations.Mapper;

@Mapper
public interface AppMapper extends BaseMapper<AppEntity> {
}
