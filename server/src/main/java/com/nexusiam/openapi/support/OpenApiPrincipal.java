package com.nexusiam.openapi.support;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * 开放 API 的调用主体：不是用户，而是持有有效访问令牌的应用。
 *
 * <p>租户由此处反查得出（{@code nxi_app.tenant_id}），不由请求头声明：
 * 请求头仅表示调用方意图，令牌签名绑定的应用才是权威来源。
 * 因此任何按租户过滤的查询都必须使用 {@link #tenantId()}，不读取 {@code X-Tenant-Id}。</p>
 */
public record OpenApiPrincipal(
        Long tenantId,
        String tenantCode,
        Long appId,
        String appCode,
        String appName,
        String clientId,
        String protocol,
        Set<String> scopes) {

    public OpenApiPrincipal {
        scopes = scopes == null ? Set.of() : Set.copyOf(new LinkedHashSet<>(scopes));
    }

    /** 审计与业务代码中的操作人标识。带 {@code app:} 前缀，与真实用户名区分。 */
    public String username() {
        return "app:" + clientId;
    }

    /** 是否属于平台租户（{@code tenant_id = 0}）的应用。 */
    public boolean platformTenant() {
        return tenantId != null && tenantId == 0L;
    }
}
