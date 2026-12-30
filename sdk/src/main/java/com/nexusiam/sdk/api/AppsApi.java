package com.nexusiam.sdk.api;

import com.nexusiam.sdk.http.HttpTransport;
import com.nexusiam.sdk.model.AppListVO;
import com.nexusiam.sdk.model.AppQuery;
import com.nexusiam.sdk.model.PageResult;

/**
 * 应用管理，需要 {@code app:read}。
 *
 * <p>只读：开放接口不提供应用的开通、配置修改与密钥轮换。这些操作必须通过控制台执行，
 * 因为它们会改变可获取令牌的主体范围。</p>
 */
public final class AppsApi {

    private static final String BASE = "apps";

    private final HttpTransport transport;

    public AppsApi(HttpTransport transport) {
        this.transport = transport;
    }

    /** 分页查询本租户的应用。租户由令牌决定，不受 {@code tenantId} 参数影响。 */
    public PageResult<AppListVO> list(AppQuery query) {
        return transport.getPage(BASE, transport.queryOf(query), AppListVO.class);
    }
}
