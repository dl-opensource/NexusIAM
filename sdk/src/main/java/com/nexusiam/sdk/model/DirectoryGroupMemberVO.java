package com.nexusiam.sdk.model;

import java.time.LocalDateTime;

/**
 * 用户组 ↔ 成员关系行，目录同步用。
 *
 * <p>{@code source} 取 {@code MANUAL} 或 {@code RULE}：动态组每次重算将规则命中的成员写为
 * {@code RULE}。{@code expireAt} 非空表示成员资格到期即失效，平台侧成员列表按该字段过滤。</p>
 */
public record DirectoryGroupMemberVO(
        Long id,
        Long tenantId,
        String tenantCode,
        Long groupId,
        Long userId,
        String source,
        LocalDateTime expireAt,
        LocalDateTime createdAt) {
}
