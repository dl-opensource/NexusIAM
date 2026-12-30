package com.nexusiam.identity.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.identity.entity.UserEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

@Mapper
public interface UserMapper extends BaseMapper<UserEntity> {

    /** 扩展字段唯一性检查：统计 JSON attributes 中指定 key 等于给定值的用户数，excludeUserId 传 0 表示不排除。 */
    @Select("SELECT COUNT(*) FROM nxi_user WHERE tenant_id = #{tenantId} AND deleted = 0 "
            + "AND JSON_UNQUOTE(JSON_EXTRACT(attributes, CONCAT('$.\"', #{fieldKey}, '\"'))) = #{value} "
            + "AND id <> #{excludeUserId}")
    long countByAttributeValue(@Param("tenantId") Long tenantId,
                               @Param("fieldKey") String fieldKey,
                               @Param("value") String value,
                               @Param("excludeUserId") Long excludeUserId);

    @Update("UPDATE nxi_user SET failed_login_count = failed_login_count + 1 WHERE id = #{userId}")
    int incrFailedLoginCount(@Param("userId") Long userId);

    /**
     * 自增之后的失败次数。{@link #incrFailedLoginCount} 返回的是受影响行数不是新值，
     * 而阈值判定必须用新值——用自增前的快照会让并发的失败请求全都算成第一次。
     */
    @Select("SELECT failed_login_count FROM nxi_user WHERE id = #{userId}")
    Integer selectFailedLoginCount(@Param("userId") Long userId);

    @Update("UPDATE nxi_user SET failed_login_count = 0, locked_until = NULL WHERE id = #{userId}")
    int clearLoginLock(@Param("userId") Long userId);

    @Update("UPDATE nxi_user SET failed_login_count = 0, locked_until = NULL, "
            + "last_login_at = #{loginAt}, last_login_ip = #{ip} WHERE id = #{userId}")
    int markLoginSuccess(@Param("userId") Long userId,
                         @Param("loginAt") java.time.LocalDateTime loginAt,
                         @Param("ip") String ip);

    @Update("UPDATE nxi_user SET primary_org_id = NULL WHERE id = #{userId}")
    int clearPrimaryOrg(@Param("userId") Long userId);

    @Update("UPDATE nxi_user SET password_expired_at = NULL WHERE id = #{userId}")
    int clearPasswordExpiredAt(@Param("userId") Long userId);

    @Select("SELECT COUNT(*) FROM nxi_user WHERE tenant_id = #{tenantId} AND deleted = 0")
    long countByTenant(@Param("tenantId") Long tenantId);
}
