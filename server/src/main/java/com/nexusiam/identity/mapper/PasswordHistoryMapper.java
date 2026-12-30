package com.nexusiam.identity.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.identity.entity.PasswordHistoryEntity;
import org.apache.ibatis.annotations.Mapper;

@Mapper
public interface PasswordHistoryMapper extends BaseMapper<PasswordHistoryEntity> {
}
