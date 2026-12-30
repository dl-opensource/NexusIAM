package com.nexusiam.sdk.model;

import java.util.List;

/**
 * {@code /me} 的返回：令牌背后是哪个应用、属于哪个租户。
 *
 * <p>建议作为联调的首个调用。全部接口返回 403 时，先检查此处 {@code scopes} 是否为空：
 * 空 scopes 表示换令牌时未携带 {@code scope} 参数，该令牌除 {@code /me} 外无法调用任何接口。</p>
 */
public record MeInfo(
        Long tenantId,
        String tenantCode,
        Long appId,
        String appCode,
        String appName,
        String clientId,
        String protocol,
        List<String> scopes) {

    public MeInfo {
        scopes = scopes == null ? List.of() : List.copyOf(scopes);
    }
}
