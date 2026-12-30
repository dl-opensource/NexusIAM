package com.nexusiam.authz.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.authz.entity.RoleEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.util.List;

@Mapper
public interface RoleMapper extends BaseMapper<RoleEntity> {

    /**
     * 角色编码 → 角色（含平台级 tenant_id = 0，租户自有行优先）。
     *
     * <p>{@code app_id} 进了 {@code uk_role_code} 之后，同一租户下的同一个编码可以在不同应用里各有一行，
     * 所以必须带上应用维度。仅按 {@code ORDER BY tenant_id DESC LIMIT 1} 只有一列判据，
     * 遇到同租户同编码的两行时命中结果取决于存储顺序，即由插入顺序决定而非解析策略，
     * 这里补 {@code id ASC} 作为确定的兜底。</p>
     */
    @Select("SELECT * FROM nxi_role WHERE deleted = 0 AND code = #{code} AND app_id = #{appId} "
            + "AND tenant_id IN (0, #{tenantId}) ORDER BY tenant_id DESC, id ASC LIMIT 1")
    RoleEntity selectByCode(@Param("tenantId") Long tenantId, @Param("code") String code,
                            @Param("appId") long appId);

    /** 引用了指定角色的继承声明数量，用于删除前的引用检查。 */
    @Select("SELECT COUNT(*) FROM nxi_role WHERE deleted = 0 AND tenant_id IN (0, #{tenantId}) "
            + "AND FIND_IN_SET(#{roleId}, REPLACE(inherit_role_ids, ' ', '')) > 0")
    long countInheritReferences(@Param("tenantId") Long tenantId, @Param("roleId") Long roleId);
}
