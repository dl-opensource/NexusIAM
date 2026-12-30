package com.nexusiam.sso.federation.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.sso.federation.entity.UpstreamIdpEntity;
import org.apache.ibatis.annotations.Mapper;

/**
 * 上游身份提供方 Mapper。本项目未启用租户拦截器，所有查询必须显式带 {@code tenant_id}。
 */
@Mapper
public interface UpstreamIdpMapper extends BaseMapper<UpstreamIdpEntity> {
}
