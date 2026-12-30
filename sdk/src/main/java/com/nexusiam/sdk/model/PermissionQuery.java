package com.nexusiam.sdk.model;

/**
 * 权限点分页查询。
 *
 * <p>{@code includePlatform} 默认 {@code true}，同时返回平台内置权限点；
 * 这些权限点的 {@code builtin} 为 {@code true}，不可改码、不可删除。</p>
 */
public class PermissionQuery extends PageQuery {

    private String category;
    private Long appId;
    private String resourceType;
    private String action;
    private String riskLevel;
    private String status;
    private Boolean builtin;
    private Boolean includePlatform = true;

    public String getCategory() {
        return category;
    }

    public PermissionQuery setCategory(String category) {
        this.category = category;
        return this;
    }

    public Long getAppId() {
        return appId;
    }

    public PermissionQuery setAppId(Long appId) {
        this.appId = appId;
        return this;
    }

    public String getResourceType() {
        return resourceType;
    }

    public PermissionQuery setResourceType(String resourceType) {
        this.resourceType = resourceType;
        return this;
    }

    public String getAction() {
        return action;
    }

    public PermissionQuery setAction(String action) {
        this.action = action;
        return this;
    }

    public String getRiskLevel() {
        return riskLevel;
    }

    public PermissionQuery setRiskLevel(String riskLevel) {
        this.riskLevel = riskLevel;
        return this;
    }

    public String getStatus() {
        return status;
    }

    public PermissionQuery setStatus(String status) {
        this.status = status;
        return this;
    }

    public Boolean getBuiltin() {
        return builtin;
    }

    public PermissionQuery setBuiltin(Boolean builtin) {
        this.builtin = builtin;
        return this;
    }

    public Boolean getIncludePlatform() {
        return includePlatform;
    }

    public PermissionQuery setIncludePlatform(Boolean includePlatform) {
        this.includePlatform = includePlatform;
        return this;
    }

    // ---- 协变覆盖父类的链式 setter，保证子类字段可继续链式设置 ----

    @Override
    public PermissionQuery setPageNum(Integer pageNum) {
        super.setPageNum(pageNum);
        return this;
    }

    @Override
    public PermissionQuery setPageSize(Integer pageSize) {
        super.setPageSize(pageSize);
        return this;
    }

    @Override
    public PermissionQuery setKeyword(String keyword) {
        super.setKeyword(keyword);
        return this;
    }

    @Override
    public PermissionQuery setSortBy(String sortBy) {
        super.setSortBy(sortBy);
        return this;
    }

    @Override
    public PermissionQuery setAsc(Boolean asc) {
        super.setAsc(asc);
        return this;
    }
}
