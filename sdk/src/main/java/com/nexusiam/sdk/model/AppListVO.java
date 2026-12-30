package com.nexusiam.sdk.model;

import java.time.LocalDateTime;

/**
 * 应用列表项（不含任何客户端密钥）。
 */
public record AppListVO(
        Long id,
        Long tenantId,
        String tenantCode,
        String code,
        String name,
        String protocol,
        String status,
        String logo,
        String homeUrl,
        String category,
        Integer sortNo,
        Boolean visibleInPortal,
        String clientId,
        String authorizationMode,
        String ssoInitiation,
        /** 是否开启了账号同步（下游 SCIM 开通）；控制台接口返回，开放 API 不回填时为 null */
        Boolean provisioningEnabled,
        LocalDateTime updatedAt) {
}
