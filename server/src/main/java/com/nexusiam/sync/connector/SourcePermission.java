package com.nexusiam.sync.connector;

import lombok.Builder;
import lombok.Data;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 归一化的源权限点中间表示。字段与 {@code nxi_permission} 的可同名列一一对应，
 * 缺省值由落库侧补（{@code resourceType} → GENERIC、{@code action} → {@code *}、
 * {@code riskLevel} → LOW），连接器不做归一，避免同一逻辑在两处各写一遍。
 */
@Data
@Builder
public class SourcePermission {

    private String externalId;
    private String code;
    private String name;
    private String description;
    private String resourceType;
    private String resourcePattern;
    private String action;
    /** 权限所属模块，控制台权限树按它分组 */
    private String category;
    /** LOW/MEDIUM/HIGH/CRITICAL */
    private String riskLevel;
    /** ACTIVE/DISABLED */
    private String status;
    private Map<String, Object> rawAttributes;

    public Map<String, Object> safeRawAttributes() {
        return rawAttributes == null ? new LinkedHashMap<>() : rawAttributes;
    }

    public String label() {
        return name == null ? code : name;
    }
}
