package com.nexusiam.identity.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.identity.entity.GroupMemberEntity;
import org.apache.ibatis.annotations.Delete;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface GroupMemberMapper extends BaseMapper<GroupMemberEntity> {

    @Delete("DELETE FROM nxi_group_member WHERE group_id = #{groupId} AND source = 'RULE'")
    int deleteRuleMembers(@Param("groupId") Long groupId);
}
