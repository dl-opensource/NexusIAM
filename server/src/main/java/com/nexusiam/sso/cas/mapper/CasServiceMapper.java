package com.nexusiam.sso.cas.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.sso.cas.entity.CasServiceRecord;
import org.apache.ibatis.annotations.Mapper;

@Mapper
public interface CasServiceMapper extends BaseMapper<CasServiceRecord> {
}
