package com.nexusiam.sso.proxy;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.util.List;

/**
 * 反向代理路由 Mapper。
 *
 * <p><b>租户隔离说明：</b>项目未启用 MyBatis-Plus 租户拦截器，因此这里的每条查询都显式处理 tenant_id。
 * {@link #selectActiveByTenant(long, int)} 是常规的租户内查询；
 * {@link #selectActiveAcrossTenants(int)} 是<b>唯一</b>一处刻意的跨租户读取，
 * 因为 Forward Auth 子请求可能在没有任何会话的情况下到达（浏览器还没登录），
 * 此时无法从会话主体确定租户，只能按 host / path 在全租户范围内寻找<b>唯一</b>命中的路由；
 * 命中多条时一律拒绝（不猜租户），由 {@code ForwardAuthEvaluator} 负责。</p>
 */
@Mapper
public interface ProxyRouteMapper extends BaseMapper<ProxyRouteEntity> {

    String ACTIVE_COLUMNS = "id, tenant_id, name, mode, match_path_prefix, match_host, upstream_url, "
            + "app_id, required_scopes, required_roles, cookie_domain, session_ttl_seconds, "
            + "pass_user_headers, header_mappings, strip_path, status";

    /** 租户内所有启用路由。路由数量级为几十条，整表取出后在内存里做最长前缀匹配。 */
    @Select("SELECT " + ACTIVE_COLUMNS + " FROM nxi_proxy_route "
            + "WHERE deleted = 0 AND status = 'ACTIVE' AND tenant_id = #{tenantId} "
            + "ORDER BY id LIMIT #{limit}")
    List<ProxyRouteEntity> selectActiveByTenant(@Param("tenantId") long tenantId, @Param("limit") int limit);

    /**
     * 跨租户取启用路由，仅用于「无会话」场景下的唯一命中判定与重定向域名白名单构建。
     * 只读取匹配与判定所需字段，不回传任何凭据类数据。
     */
    @Select("SELECT " + ACTIVE_COLUMNS + " FROM nxi_proxy_route "
            + "WHERE deleted = 0 AND status = 'ACTIVE' "
            + "ORDER BY id LIMIT #{limit}")
    List<ProxyRouteEntity> selectActiveAcrossTenants(@Param("limit") int limit);
}
