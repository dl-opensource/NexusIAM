package com.nexusiam.authz.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.authz.entity.PermissionEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.util.Collection;
import java.util.List;

@Mapper
public interface PermissionMapper extends BaseMapper<PermissionEntity> {

    /**
     * 按角色集合展开权限编码（只取 ALLOW 且启用中的权限点，含平台级 tenant_id = 0）。
     *
     * <p>这是<b>所有控制台鉴权的唯一收敛点</b>：{@code AuthzQueryService.loadPermissionCodes} 与
     * {@code RoleService.permissionCodesOfRoles} 都走它，后者的唯一调用方是 NHI 委托主体装配，
     * 同样是 IAM 自身的授权判定。因此 {@code appId} 必须是显式入参——
     * 出厂的 166 个权限点全在 {@link com.nexusiam.authz.support.AppScopes#PLATFORM_APP_ID} 这一档，
     * 少一个应用维度过滤，租户为业务应用同步进来的同名权限码就会串进控制台鉴权。</p>
     *
     * <p>刻意用原始类型 {@code long}：漏传就是编译错误，而不是一个静默的 null。</p>
     */
    @Select("<script>"
            + "SELECT DISTINCT p.code FROM nxi_permission p "
            + "JOIN nxi_role_permission rp ON rp.permission_id = p.id AND rp.effect = 'ALLOW' "
            + "WHERE p.deleted = 0 AND p.status = 'ACTIVE' AND p.app_id = #{appId} "
            + "AND p.tenant_id IN (0, #{tenantId}) "
            + "AND rp.role_id IN "
            + "<foreach collection='roleIds' item='rid' open='(' separator=',' close=')'>#{rid}</foreach>"
            + "</script>")
    List<String> selectCodesByRoleIds(@Param("tenantId") Long tenantId,
                                      @Param("roleIds") Collection<Long> roleIds,
                                      @Param("appId") long appId);

    /**
     * 按角色集合展开权限点明细。
     *
     * <p><b>刻意不加 app_id 过滤</b>，与 {@link #selectCodesByRoleIds} 不同。它唯一的消费者是
     * {@code GET /api/v1/roles/{id}/permissions}，一个纯展示面板：限定平台档会使每一个业务应用角色的
     * 权限面板变成空白，而角色继承（{@code expandRoleIds}）跨应用展开时「该显示哪些」也没有确定答案。
     * 在安全界面上少报是危险方向，因此这里显示角色实际绑定的全部权限点，
     * 由 {@code PermissionVO.appId} 说明每条属于哪个应用。</p>
     */
    @Select("<script>"
            + "SELECT DISTINCT p.* FROM nxi_permission p "
            + "JOIN nxi_role_permission rp ON rp.permission_id = p.id AND rp.effect = 'ALLOW' "
            + "WHERE p.deleted = 0 AND p.tenant_id IN (0, #{tenantId}) "
            + "AND rp.role_id IN "
            + "<foreach collection='roleIds' item='rid' open='(' separator=',' close=')'>#{rid}</foreach>"
            + " ORDER BY p.category ASC, p.code ASC"
            + "</script>")
    List<PermissionEntity> selectByRoleIds(@Param("tenantId") Long tenantId,
                                           @Param("roleIds") Collection<Long> roleIds);
}
