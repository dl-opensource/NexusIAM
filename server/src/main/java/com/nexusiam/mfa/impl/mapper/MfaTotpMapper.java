package com.nexusiam.mfa.impl.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.mfa.impl.entity.MfaTotpEntity;
import org.apache.ibatis.annotations.Mapper;

@Mapper
public interface MfaTotpMapper extends BaseMapper<MfaTotpEntity> {
}
