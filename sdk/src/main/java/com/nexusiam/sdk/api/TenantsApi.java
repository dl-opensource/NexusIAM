package com.nexusiam.sdk.api;

import com.nexusiam.sdk.http.HttpTransport;
import com.nexusiam.sdk.model.PageResult;
import com.nexusiam.sdk.model.TenantQuery;
import com.nexusiam.sdk.model.TenantVO;

/**
 * 租户管理，需要 {@code tenant:read}。
 *
 * <p>可见租户数量由令牌所属租户决定：平台租户（{@code tenant_id=0}）的应用可见全部，
 * 其余应用仅可见自身一条，且分页被收敛为 1/1。请求方无法声明其它租户。</p>
 */
public final class TenantsApi {

    private static final String BASE = "tenants";

    private final HttpTransport transport;

    public TenantsApi(HttpTransport transport) {
        this.transport = transport;
    }

    /** 分页查询租户。 */
    public PageResult<TenantVO> list(TenantQuery query) {
        return transport.getPage(BASE, transport.queryOf(query), TenantVO.class);
    }

    /** 查询租户详情。非平台租户查询其它租户返回 {@code 3005}。 */
    public TenantVO get(long tenantId) {
        return transport.get(BASE + '/' + HttpTransport.segment(tenantId), null, TenantVO.class);
    }
}
