package com.nexusiam.sdk.model;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 组织节点，{@code children} 只在树查询里被填充。
 *
 * <p>{@code tenantCode} 由服务端按 {@code tenantId} 回填；组织树仅查询本租户，
 * 因此同一棵树中各节点的编码相同。</p>
 */
public record OrgVO(
        Long id,
        Long tenantId,
        String tenantCode,
        Long parentId,
        String code,
        String name,
        String type,
        String path,
        Integer level,
        Integer sortNo,
        Long leaderUserId,
        String phone,
        String email,
        String status,
        String externalId,
        Long idSourceId,
        LocalDateTime createdAt,
        List<OrgVO> children) {

    public OrgVO {
        children = children == null ? List.of() : List.copyOf(children);
    }
}
