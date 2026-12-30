package com.nexusiam.sync.connector;

import lombok.Builder;
import lombok.Data;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 归一化的源角色中间表示。只有 {@code capabilities().authorization()} 为真的连接器会产出它，
 * 目前只有 DATABASE：角色是关系型数据，LDAP、SCIM、企业 IM 这些协议里没有对应的权威结构。
 *
 * <p>刻意不携带权限点集合。角色与权限的关系由 {@link SourceRolePermission} 单独描述，
 * 因为上游通常把它放在第三张关联表里，并入角色行会强制连接器自行执行一次 JOIN。</p>
 */
@Data
@Builder
public class SourceRole {

    private String externalId;
    private String code;
    private String name;
    private String description;
    /** SYSTEM/CUSTOM/APP，空则由落库侧取 CUSTOM */
    private String type;
    /** LOW/MEDIUM/HIGH/CRITICAL */
    private String riskLevel;
    /** ACTIVE/DISABLED */
    private String status;
    private Map<String, Object> rawAttributes;

    public Map<String, Object> safeRawAttributes() {
        return rawAttributes == null ? new LinkedHashMap<>() : rawAttributes;
    }

    public String label() {
        return name == null ? externalId : name;
    }
}
