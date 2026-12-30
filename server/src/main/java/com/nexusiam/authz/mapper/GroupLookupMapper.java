package com.nexusiam.authz.mapper;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.util.Collection;
import java.util.List;

/**
 * 用户组只读查询。组成员关系归属身份模块，授权层只需要"用户 → 组"的映射
 * 以展开组继承的角色与应用授权，故此处仅做只读 JOIN，不写入身份表。
 */
@Mapper
public interface GroupLookupMapper {

    @Select("SELECT g.code FROM nxi_group_member m "
            + "JOIN nxi_user_group g ON g.id = m.group_id AND g.deleted = 0 AND g.status = 'ACTIVE' "
            + "WHERE m.user_id = #{userId} AND g.tenant_id IN (0, #{tenantId}) "
            + "AND (m.expire_at IS NULL OR m.expire_at > NOW())")
    List<String> selectGroupCodesOfUser(@Param("tenantId") Long tenantId, @Param("userId") Long userId);

    @Select("SELECT g.id FROM nxi_group_member m "
            + "JOIN nxi_user_group g ON g.id = m.group_id AND g.deleted = 0 AND g.status = 'ACTIVE' "
            + "WHERE m.user_id = #{userId} AND g.tenant_id IN (0, #{tenantId}) "
            + "AND (m.expire_at IS NULL OR m.expire_at > NOW())")
    List<Long> selectGroupIdsOfUser(@Param("tenantId") Long tenantId, @Param("userId") Long userId);

    @Select("<script>"
            + "SELECT id FROM nxi_user_group WHERE deleted = 0 AND status = 'ACTIVE' "
            + "AND tenant_id IN (0, #{tenantId}) AND code IN "
            + "<foreach collection='codes' item='code' open='(' separator=',' close=')'>#{code}</foreach>"
            + "</script>")
    List<Long> selectGroupIdsByCodes(@Param("tenantId") Long tenantId, @Param("codes") Collection<String> codes);

    @Select("<script>"
            + "SELECT code FROM nxi_user_group WHERE deleted = 0 AND id IN "
            + "<foreach collection='ids' item='gid' open='(' separator=',' close=')'>#{gid}</foreach>"
            + "</script>")
    List<String> selectGroupCodesByIds(@Param("ids") Collection<Long> ids);
}
