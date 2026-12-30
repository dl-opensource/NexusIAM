package com.nexusiam.auth.oidc.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.auth.oidc.entity.OidcTokenEventEntity;
import com.nexusiam.auth.oidc.vo.OidcTokenStatVO;
import org.apache.ibatis.annotations.Delete;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 授权链路流水。append-only，除了保留期清理之外没有任何 UPDATE。
 *
 * <p>租户边界同样不在这里，理由见 {@link OidcTokenRecordMapper} 的类注释：
 * 协议端点上拿不到可信租户，租户由服务层显式推导后写进每一行，读取方负责收敛。</p>
 */
@Mapper
public interface OidcTokenEventMapper extends BaseMapper<OidcTokenEventEntity> {

    /**
     * 一条授权的完整链路，按发生顺序。管控页面的详情抽屉读它。
     *
     * <p>按 {@code (authorization_id, id)} 索引排序：{@code created_at} 是 {@code DATETIME(3)}，
     * 同一次 save 里连写的两跳可能落在同一毫秒上，只有自增 id 能给出稳定次序。</p>
     */
    @Select("SELECT * FROM nxi_oidc_token_event WHERE tenant_id = #{tenantId} "
            + "AND authorization_id = #{authorizationId} ORDER BY id ASC LIMIT #{limit}")
    List<OidcTokenEventEntity> listByAuthorizationId(@Param("tenantId") Long tenantId,
                                                     @Param("authorizationId") String authorizationId,
                                                     @Param("limit") int limit);

    /**
     * 一次 HTTP 请求内的所有跳，按发生顺序。
     *
     * <p>与上一条互补：链路全程靠 {@code authorization_id} 串，单次请求内部靠 {@code trace_id} 串。
     * 授权端点那几跳共用一个 trace，而换令牌是应用后端发起的另一次请求，trace 必然不同。</p>
     */
    @Select("SELECT * FROM nxi_oidc_token_event WHERE tenant_id = #{tenantId} "
            + "AND trace_id = #{traceId} ORDER BY id ASC LIMIT #{limit}")
    List<OidcTokenEventEntity> listByTraceId(@Param("tenantId") Long tenantId,
                                             @Param("traceId") String traceId,
                                             @Param("limit") int limit);

    /**
     * 同意类事件按 {@code (client_id, principal_name)} 归档——它们没有授权行，
     * {@code authorization_id} 为空，只能靠这两列找回「这个用户对这个应用同意过什么」。
     */
    @Select("SELECT * FROM nxi_oidc_token_event WHERE tenant_id = #{tenantId} "
            + "AND client_id = #{clientId} AND principal_name = #{principalName} "
            + "ORDER BY id DESC LIMIT #{limit}")
    List<OidcTokenEventEntity> listConsentHistory(@Param("tenantId") Long tenantId,
                                                  @Param("clientId") String clientId,
                                                  @Param("principalName") String principalName,
                                                  @Param("limit") int limit);

    /** 按跳分组计数，含失败数，用于概览与「哪一跳最容易出问题」。 */
    @Select("SELECT phase AS bucket, COUNT(*) AS total, "
            + "COALESCE(SUM(CASE WHEN result <> 'SUCCESS' THEN 1 ELSE 0 END), 0) AS failureTotal, "
            + "MAX(created_at) AS lastAt "
            + "FROM nxi_oidc_token_event WHERE tenant_id = #{tenantId} "
            + "AND created_at >= #{from} AND created_at < #{to} "
            + "GROUP BY phase ORDER BY total DESC")
    List<OidcTokenStatVO> countByPhase(@Param("tenantId") Long tenantId,
                                       @Param("from") LocalDateTime from,
                                       @Param("to") LocalDateTime to);

    /** 按天聚合的失败趋势。协议端的失败往往成片出现，看趋势比看单条有用。 */
    @Select("SELECT DATE(created_at) AS bucket, COUNT(*) AS total, "
            + "COALESCE(SUM(CASE WHEN result <> 'SUCCESS' THEN 1 ELSE 0 END), 0) AS failureTotal "
            + "FROM nxi_oidc_token_event WHERE tenant_id = #{tenantId} "
            + "AND created_at >= #{from} AND created_at < #{to} "
            + "GROUP BY DATE(created_at) ORDER BY bucket ASC")
    List<OidcTokenStatVO> dailySeries(@Param("tenantId") Long tenantId,
                                      @Param("from") LocalDateTime from,
                                      @Param("to") LocalDateTime to);

    /** 保留期清理。流水一跳一行，量与协议调用次数成正比，是两张表里长得快的那一张。 */
    @Delete("DELETE FROM nxi_oidc_token_event WHERE created_at < #{cutoff} LIMIT #{limit}")
    int deleteBefore(@Param("cutoff") LocalDateTime cutoff, @Param("limit") int limit);
}
