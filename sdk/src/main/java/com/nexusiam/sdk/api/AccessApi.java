package com.nexusiam.sdk.api;

import com.nexusiam.sdk.http.HttpTransport;
import com.nexusiam.sdk.model.GrantInfo;
import com.nexusiam.sdk.model.MeInfo;

/**
 * 接入与自检。
 *
 * <p>建议的联调顺序：先调用 {@link #me()} 确认令牌与租户正确，再调用 {@link #grants()}
 * 确认权限码齐备，最后调用业务接口。跳过前两步时，403 容易被误判为接口路径错误。</p>
 */
public final class AccessApi {

    private final HttpTransport transport;

    public AccessApi(HttpTransport transport) {
        this.transport = transport;
    }

    /** 当前令牌对应的应用与所属租户。该接口不需要任何权限码。 */
    public MeInfo me() {
        return transport.get("me", null, MeInfo.class);
    }

    /** 本应用实际获得的权限码全集。 */
    public GrantInfo grants() {
        return transport.get("me/grants", null, GrantInfo.class);
    }
}
