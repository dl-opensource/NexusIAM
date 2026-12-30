package com.nexusiam.auth.oidc.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.auth.oidc.entity.OidcTokenRecordEntity;
import com.nexusiam.auth.oidc.vo.OidcTokenStatVO;
import org.apache.ibatis.annotations.Delete;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 令牌台账。别名一律用驼峰，交给 {@code map-underscore-to-camel-case} 自动映射。
 *
 * <p><b>租户边界不在这里</b>：本 mapper 的每条语句都不带 {@code tenant_id} 条件，
 * 因为写入方（装饰器）在协议端点上拿到的 {@code TenantContext} 是 {@code TenantResolveFilter}
 * 按 {@code client_id} 解析出的<b>应用</b>租户（解析不到才回落域名/默认租户），那是「应用属于谁」
 * 而不是「这条授权属于谁」。租户由
 * {@code OidcTokenRecordService} 从令牌主体或应用显式推导后写进每一行，
 * 读取方（{@code OidcTokenGovernanceService}）负责按 {@code tenant_id} 收敛。
 * 项目没有 MyBatis-Plus 租户拦截器，这件事必须有人做，不能指望框架。</p>
 */
@Mapper
public interface OidcTokenRecordMapper extends BaseMapper<OidcTokenRecordEntity> {

    /**
     * 按 {@code authorization_id} 取台账行，走唯一索引。
     *
     * <p>装饰器在合并台账前调它。这一次读的是<b>本表的窄行</b>，
     * 不是 {@code JdbcOAuth2AuthorizationService.save} 内部那次
     * 「全行 SELECT + {@code attributes} BLOB 的 Jackson 反序列化（整个 {@code UserPrincipal} 图）」，
     * 两者成本不是一个量级。</p>
     */
    @Select("SELECT * FROM nxi_oidc_token_record WHERE authorization_id = #{authorizationId} LIMIT 1")
    OidcTokenRecordEntity selectByAuthorizationId(@Param("authorizationId") String authorizationId);

    /**
     * 按访问令牌的 SHA-256 哈希取台账行，供 {@code /userinfo} 的吊销校验使用。
     *
     * <p><b>刻意不带租户条件</b>：{@code /userinfo} 上只有一个 Bearer 令牌，没有任何租户线索，
     * 而哈希是 256 位的、不存在撞库风险。这里也<b>绝不能</b>改走
     * {@code OAuth2AuthorizationService.findByToken}——{@code access_token_value} 是不可索引的 BLOB，
     * 那是每次 {@code /userinfo} 调用一遍 {@code oauth2_authorization} 全表扫。</p>
     */
    @Select("SELECT * FROM nxi_oidc_token_record WHERE access_token_hash = #{hash} LIMIT 1")
    OidcTokenRecordEntity selectByAccessTokenHash(@Param("hash") String hash);

    /**
     * 应用被删除、或其 OIDC 注册客户端被注销时，把该应用名下所有还没终结的台账行标成已吊销。
     *
     * <p>{@code OidcClientRegistrar.remove} 用 {@code jdbcTemplate} 硬删三张 SAS 表，
     * 完全绕过装饰器。不补这一步，台账里就会留下大量 {@code status=ACTIVE} 的失效行：
     * 管控页面仍列出它们，{@code /userinfo} 继续放行它们。</p>
     *
     * <p>键用 {@code app_id} 而不是 {@code client_id}：应用删除事件带的就是 app_id，
     * 而此时 {@code nxi_app} 已被逻辑删除，按 client_id 反查应用反而查不到。</p>
     *
     * @return 受影响行数
     */
    @Update("UPDATE nxi_oidc_token_record SET status = #{status}, revoke_source = #{revokeSource}, "
            + "revoked_at = #{now}, revoked_by = #{revokedBy}, revoked_reason = #{reason} "
            + "WHERE app_id = #{appId} AND status NOT IN ('REVOKED', 'REMOVED')")
    int markRevokedByAppId(@Param("appId") Long appId,
                           @Param("status") String status,
                           @Param("revokeSource") String revokeSource,
                           @Param("now") LocalDateTime now,
                           @Param("revokedBy") String revokedBy,
                           @Param("reason") String reason);

    /** 按状态分组计数，管控页面顶部的概览。 */
    @Select("SELECT status AS bucket, COUNT(*) AS total, "
            + "COALESCE(SUM(CASE WHEN status = 'ACTIVE' THEN 1 ELSE 0 END), 0) AS activeTotal, "
            + "COALESCE(SUM(CASE WHEN status = 'REVOKED' THEN 1 ELSE 0 END), 0) AS revokedTotal, "
            + "MAX(created_at) AS lastAt "
            + "FROM nxi_oidc_token_record WHERE tenant_id = #{tenantId} "
            + "AND created_at >= #{from} AND created_at < #{to} "
            + "GROUP BY status ORDER BY total DESC")
    List<OidcTokenStatVO> countByStatus(@Param("tenantId") Long tenantId,
                                        @Param("from") LocalDateTime from,
                                        @Param("to") LocalDateTime to);

    /** 按授权类型分组计数。 */
    @Select("SELECT grant_type AS bucket, COUNT(*) AS total, "
            + "COALESCE(SUM(CASE WHEN status = 'ACTIVE' THEN 1 ELSE 0 END), 0) AS activeTotal, "
            + "COALESCE(SUM(CASE WHEN status = 'REVOKED' THEN 1 ELSE 0 END), 0) AS revokedTotal "
            + "FROM nxi_oidc_token_record WHERE tenant_id = #{tenantId} "
            + "AND created_at >= #{from} AND created_at < #{to} "
            + "GROUP BY grant_type ORDER BY total DESC")
    List<OidcTokenStatVO> countByGrantType(@Param("tenantId") Long tenantId,
                                           @Param("from") LocalDateTime from,
                                           @Param("to") LocalDateTime to);

    /** 按天聚合的签发趋势。 */
    @Select("SELECT DATE(created_at) AS bucket, COUNT(*) AS total, "
            + "COALESCE(SUM(CASE WHEN status = 'ACTIVE' THEN 1 ELSE 0 END), 0) AS activeTotal, "
            + "COALESCE(SUM(CASE WHEN status = 'REVOKED' THEN 1 ELSE 0 END), 0) AS revokedTotal "
            + "FROM nxi_oidc_token_record WHERE tenant_id = #{tenantId} "
            + "AND created_at >= #{from} AND created_at < #{to} "
            + "GROUP BY DATE(created_at) ORDER BY bucket ASC")
    List<OidcTokenStatVO> dailySeries(@Param("tenantId") Long tenantId,
                                      @Param("from") LocalDateTime from,
                                      @Param("to") LocalDateTime to);

    /**
     * 保留期清理：删掉足够老、且所有令牌都已过期的台账行。
     *
     * <p>{@code expires_at IS NULL} 的是从没拿到过令牌的行（只有同意态、或被 SAS remove 掉的），
     * 它们同样按台账保留期清理。<b>不 JOIN {@code oauth2_authorization}</b>——
     * 经 remove 或应用删除而消失的 SAS 行永远 JOIN 不上，那样这些行就再也清不掉了。</p>
     */
    @Delete("DELETE FROM nxi_oidc_token_record WHERE created_at < #{cutoff} "
            + "AND (expires_at IS NULL OR expires_at < #{cutoff}) LIMIT #{limit}")
    int deleteExpiredBefore(@Param("cutoff") LocalDateTime cutoff, @Param("limit") int limit);
}
