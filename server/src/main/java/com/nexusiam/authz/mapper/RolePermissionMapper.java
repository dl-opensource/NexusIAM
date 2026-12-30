package com.nexusiam.authz.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.authz.entity.RolePermissionEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.util.Collection;
import java.util.List;

@Mapper
public interface RolePermissionMapper extends BaseMapper<RolePermissionEntity> {

    /** 角色直接绑定的权限 ID（含 DENY，供绑定关系回显）。 */
    @Select("<script>"
            + "SELECT permission_id FROM nxi_role_permission WHERE role_id IN "
            + "<foreach collection='roleIds' item='rid' open='(' separator=',' close=')'>#{rid}</foreach>"
            + "</script>")
    List<Long> selectPermissionIdsByRoleIds(@Param("roleIds") Collection<Long> roleIds);

    /** 引用了指定权限点的角色绑定数量，用于删除前的引用检查。 */
    @Select("SELECT COUNT(*) FROM nxi_role_permission WHERE permission_id = #{permissionId}")
    long countByPermissionId(@Param("permissionId") Long permissionId);
}
