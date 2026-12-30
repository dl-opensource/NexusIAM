package com.nexusiam.sync.connector;

import lombok.Builder;
import lombok.Data;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 归一化的源组织（部门）中间表示。parentExternalId 用于 SyncEngine 的拓扑排序。
 */
@Data
@Builder
public class SourceOrg {

    private String externalId;
    private String parentExternalId;
    private String code;
    private String name;
    /** COMPANY/DIVISION/DEPARTMENT/TEAM */
    private String type;
    private Integer sortNo;
    private String phone;
    private String email;
    private Map<String, Object> rawAttributes;

    public Map<String, Object> safeRawAttributes() {
        return rawAttributes == null ? new LinkedHashMap<>() : rawAttributes;
    }

    public String label() {
        return name == null ? externalId : name;
    }
}
