package com.nexusiam.sdk.model;

import java.util.List;

/**
 * 创建或更新角色。
 *
 * <p>{@code code} 必须匹配 {@code ^[A-Za-z0-9_-]{1,64}$} 且在租户内唯一。
 * {@code permissionIds} 仅用于创建；更新角色权限使用 {@code roles().bindPermissions(...)}，
 * 该接口返回本次新增与回收的权限码，便于留痕。</p>
 */
public class RoleSaveRequest {

    private String code;
    private String name;
    private String description;
    /** SYSTEM / CUSTOM / APP。 */
    private String type;
    /** TENANT / ORG / APP。 */
    private String scopeType;
    private Long scopeId;
    private Long appId;
    private List<Long> inheritRoleIds;
    private List<String> mutuallyExclusive;
    private Integer maxMembers;
    /** LOW / MEDIUM / HIGH / CRITICAL。 */
    private String riskLevel;
    private Integer reviewIntervalDays;
    /** ACTIVE / DISABLED。 */
    private String status;
    private List<Long> permissionIds;

    public String getCode() {
        return code;
    }

    public RoleSaveRequest setCode(String code) {
        this.code = code;
        return this;
    }

    public String getName() {
        return name;
    }

    public RoleSaveRequest setName(String name) {
        this.name = name;
        return this;
    }

    public String getDescription() {
        return description;
    }

    public RoleSaveRequest setDescription(String description) {
        this.description = description;
        return this;
    }

    public String getType() {
        return type;
    }

    public RoleSaveRequest setType(String type) {
        this.type = type;
        return this;
    }

    public String getScopeType() {
        return scopeType;
    }

    public RoleSaveRequest setScopeType(String scopeType) {
        this.scopeType = scopeType;
        return this;
    }

    public Long getScopeId() {
        return scopeId;
    }

    public RoleSaveRequest setScopeId(Long scopeId) {
        this.scopeId = scopeId;
        return this;
    }

    public Long getAppId() {
        return appId;
    }

    public RoleSaveRequest setAppId(Long appId) {
        this.appId = appId;
        return this;
    }

    public List<Long> getInheritRoleIds() {
        return inheritRoleIds;
    }

    public RoleSaveRequest setInheritRoleIds(List<Long> inheritRoleIds) {
        this.inheritRoleIds = inheritRoleIds;
        return this;
    }

    public List<String> getMutuallyExclusive() {
        return mutuallyExclusive;
    }

    public RoleSaveRequest setMutuallyExclusive(List<String> mutuallyExclusive) {
        this.mutuallyExclusive = mutuallyExclusive;
        return this;
    }

    public Integer getMaxMembers() {
        return maxMembers;
    }

    public RoleSaveRequest setMaxMembers(Integer maxMembers) {
        this.maxMembers = maxMembers;
        return this;
    }

    public String getRiskLevel() {
        return riskLevel;
    }

    public RoleSaveRequest setRiskLevel(String riskLevel) {
        this.riskLevel = riskLevel;
        return this;
    }

    public Integer getReviewIntervalDays() {
        return reviewIntervalDays;
    }

    public RoleSaveRequest setReviewIntervalDays(Integer reviewIntervalDays) {
        this.reviewIntervalDays = reviewIntervalDays;
        return this;
    }

    public String getStatus() {
        return status;
    }

    public RoleSaveRequest setStatus(String status) {
        this.status = status;
        return this;
    }

    public List<Long> getPermissionIds() {
        return permissionIds;
    }

    public RoleSaveRequest setPermissionIds(List<Long> permissionIds) {
        this.permissionIds = permissionIds;
        return this;
    }
}
