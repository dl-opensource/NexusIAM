package com.nexusiam.i18n.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.i18n.entity.I18nMessageEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.util.List;

@Mapper
public interface I18nMessageMapper extends BaseMapper<I18nMessageEntity> {

    @Select("SELECT DISTINCT locale FROM nxi_i18n_message WHERE deleted = 0 "
            + "AND (tenant_id = #{tenantId} OR tenant_id = 0)")
    List<String> selectLocales(@Param("tenantId") Long tenantId);
}
