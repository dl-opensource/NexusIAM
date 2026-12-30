package com.nexusiam.identity.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.identity.entity.OrgEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

@Mapper
public interface OrgMapper extends BaseMapper<OrgEntity> {

    /** 级联替换子孙组织的物化路径前缀与层级差。 */
    @Update("UPDATE nxi_org SET path = CONCAT(#{newPrefix}, SUBSTRING(path, CHAR_LENGTH(#{oldPrefix}) + 1)), "
            + "level = level + #{levelDelta} "
            + "WHERE tenant_id = #{tenantId} AND deleted = 0 AND path LIKE CONCAT(#{oldPrefix}, '%')")
    int updateSubtreePath(@Param("tenantId") Long tenantId,
                          @Param("oldPrefix") String oldPrefix,
                          @Param("newPrefix") String newPrefix,
                          @Param("levelDelta") int levelDelta);

    /**
     * 组织下的<b>在职</b>成员数：主组织或归属表任一命中、且用户状态为 ACTIVE。
     *
     * <p>为什么不是一条 {@code selectCount}：成员关系存在两处（{@code nxi_user.primary_org_id}
     * 与 {@code nxi_user_org}），同一个人完全可能两处都命中（主组织通常也写一行归属），
     * 两次数一加就会多算。{@code COUNT(DISTINCT u.id)} 才是「这个组织里还有几个活人」。</p>
     *
     * <p>只数 ACTIVE：源侧删部门时，同步链路会先把消失的人停用/软删，之后这个部门才会真空；
     * 反过来，只要还有人在职，调用方就会拦住停用——把人留在一个已停用的部门里，
     * 比留下一个多余的部门更难查。</p>
     */
    @Select("SELECT COUNT(DISTINCT u.id) FROM nxi_user u "
            + "WHERE u.tenant_id = #{tenantId} AND u.deleted = 0 AND u.status = 'ACTIVE' "
            + "AND (u.primary_org_id = #{orgId} OR EXISTS (SELECT 1 FROM nxi_user_org uo "
            + "WHERE uo.user_id = u.id AND uo.org_id = #{orgId} AND uo.tenant_id = #{tenantId}))")
    long countActiveMembers(@Param("tenantId") Long tenantId, @Param("orgId") Long orgId);
}
