package com.nexusiam.sdk.model;

/**
 * 创建或更新权限点。
 *
 * <p>{@code code} 必须匹配 {@code ^[A-Za-z0-9_:.*\-]{1,128}$}，形式为「资源:动作」，
 * 例如 {@code order:approve}。同一租户内不允许重复编码。</p>
 */
public class PermissionSaveRequest {

    private String code;
    private String name;
    private String description;
    private Long appId;
    private String resourceType;
    private String resourcePattern;
    private String action;
    private String category;
    private String riskLevel;
    private String status;

    public String getCode() {
        return code;
    }

    public PermissionSaveRequest setCode(String code) {
        this.code = code;
        return this;
    }

    public String getName() {
        return name;
    }

    public PermissionSaveRequest setName(String name) {
        this.name = name;
        return this;
    }

    public String getDescription() {
        return description;
    }

    public PermissionSaveRequest setDescription(String description) {
        this.description = description;
        return this;
    }

    public Long getAppId() {
        return appId;
    }

    public PermissionSaveRequest setAppId(Long appId) {
        this.appId = appId;
        return this;
    }

    public String getResourceType() {
        return resourceType;
    }

    public PermissionSaveRequest setResourceType(String resourceType) {
        this.resourceType = resourceType;
        return this;
    }

    public String getResourcePattern() {
        return resourcePattern;
    }

    public PermissionSaveRequest setResourcePattern(String resourcePattern) {
        this.resourcePattern = resourcePattern;
        return this;
    }

    public String getAction() {
        return action;
    }

    public PermissionSaveRequest setAction(String action) {
        this.action = action;
        return this;
    }

    public String getCategory() {
        return category;
    }

    public PermissionSaveRequest setCategory(String category) {
        this.category = category;
        return this;
    }

    public String getRiskLevel() {
        return riskLevel;
    }

    public PermissionSaveRequest setRiskLevel(String riskLevel) {
        this.riskLevel = riskLevel;
        return this;
    }

    public String getStatus() {
        return status;
    }

    public PermissionSaveRequest setStatus(String status) {
        this.status = status;
        return this;
    }
}
