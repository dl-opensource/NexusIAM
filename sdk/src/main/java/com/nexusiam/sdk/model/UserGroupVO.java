package com.nexusiam.sdk.model;

import java.time.LocalDateTime;

/**
 * 用户组。
 *
 * <p>{@code ruleJson} 声明为 {@link Object}：动态组规则由控制台的可视化编辑器生成，
 * 结构随编辑器演进而变化。SDK 不做强类型反序列化，需要处理规则时自行
 * 用 Jackson 转换为调用方模型；硬编码为 record 会在服务端新增规则节点类型时反序列化失败。</p>
 */
public record UserGroupVO(
        Long id,
        Long tenantId,
        String tenantCode,
        String code,
        String name,
        String description,
        String type,
        String ruleExpression,
        Object ruleJson,
        Integer refreshIntervalMinutes,
        LocalDateTime lastSyncAt,
        Integer memberCount,
        String status,
        LocalDateTime createdAt,
        LocalDateTime updatedAt) {

    /** 组成员。{@code tenantCode} 与所属组相同，由服务端按成员行的 {@code tenantId} 回填。 */
    public record MemberVO(
            Long userId,
            Long tenantId,
            String tenantCode,
            String username,
            String displayName,
            String email,
            String status,
            String source,
            LocalDateTime expireAt,
            LocalDateTime joinedAt) {
    }
}
