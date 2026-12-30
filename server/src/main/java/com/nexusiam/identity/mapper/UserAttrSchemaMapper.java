package com.nexusiam.identity.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.identity.entity.UserAttrSchemaEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.util.List;

@Mapper
public interface UserAttrSchemaMapper extends BaseMapper<UserAttrSchemaEntity> {

    /**
     * 全部定义，<b>含已逻辑删除的</b>。
     *
     * <p>{@code deleted} 上有 {@code @TableLogic}，BaseMapper 的每个查询都会自动附加
     * {@code deleted = 0}，而「哪些键不能再编辑」与「哪些历史值仍需脱敏」两个判定必须读到
     * 已删除的定义：删除定义不会删除用户 attributes 中的值，读不到这些定义会将那些值视为拼写错误的键。
     * 因此此处绕开 BaseMapper 自行编写 SQL，先例见 {@code SubjectRoleMapper.selectActiveByRoleId}。</p>
     */
    @Select("SELECT * FROM nxi_user_attr_schema WHERE tenant_id = #{tenantId} ORDER BY sort_no ASC, id ASC")
    List<UserAttrSchemaEntity> selectAllIncludingDeleted(@Param("tenantId") Long tenantId);
}