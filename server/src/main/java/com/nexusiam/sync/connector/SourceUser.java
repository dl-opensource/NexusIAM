package com.nexusiam.sync.connector;

import lombok.Builder;
import lombok.Data;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 归一化的源用户中间表示。各连接器只需产出此结构，
 * 由 FieldMapper / MatchKeyResolver 负责转成 UserUpsertRequest。
 */
@Data
@Builder
public class SourceUser {

    private String externalId;
    /** 源系统的 UUID；写入口只在创建用户时采用，已存在的用户不会被改写 */
    private String uuid;
    private String username;
    private String displayName;
    private String email;
    private String mobile;
    /** ACTIVE / SUSPENDED，由连接器按源系统语义归一 */
    private String status;
    private String nickname;
    private String realName;
    private String employeeNo;
    private String jobTitle;
    private String avatar;
    private String hireDate;
    private List<String> orgExternalIds;
    private List<String> groupExternalIds;
    /** 源系统的原始属性，供字段映射与扩展属性落地 */
    private Map<String, Object> rawAttributes;
    /** 源系统的最后修改时间，用于增量水位推进 */
    private Instant lastModified;

    public List<String> safeOrgExternalIds() {
        return orgExternalIds == null ? new ArrayList<>() : orgExternalIds;
    }

    public List<String> safeGroupExternalIds() {
        return groupExternalIds == null ? new ArrayList<>() : groupExternalIds;
    }

    public Map<String, Object> safeRawAttributes() {
        return rawAttributes == null ? new LinkedHashMap<>() : rawAttributes;
    }

    /** 用于日志与明细展示的名称，不含任何凭据。 */
    public String label() {
        if (displayName != null && !displayName.isBlank()) {
            return displayName;
        }
        if (username != null && !username.isBlank()) {
            return username;
        }
        return externalId;
    }
}
