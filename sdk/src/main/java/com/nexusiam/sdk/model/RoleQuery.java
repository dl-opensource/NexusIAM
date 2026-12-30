package com.nexusiam.sdk.model;

/**
 * 角色分页查询。
 *
 * <p>{@code includePlatform} 默认 {@code true}，连同平台层角色一起返回；
 * 仅需本租户自定义角色时设为 {@code false}。</p>
 */
public class RoleQuery extends PageQuery {

    private String type;
    private String scopeType;
    private Long appId;
    private String riskLevel;
    private String status;
    private Boolean builtin;
    private Boolean includePlatform = true;

    public String getType() {
        return type;
    }

    public RoleQuery setType(String type) {
        this.type = type;
        return this;
    }

    public String getScopeType() {
        return scopeType;
    }

    public RoleQuery setScopeType(String scopeType) {
        this.scopeType = scopeType;
        return this;
    }

    public Long getAppId() {
        return appId;
    }

    public RoleQuery setAppId(Long appId) {
        this.appId = appId;
        return this;
    }

    public String getRiskLevel() {
        return riskLevel;
    }

    public RoleQuery setRiskLevel(String riskLevel) {
        this.riskLevel = riskLevel;
        return this;
    }

    public String getStatus() {
        return status;
    }

    public RoleQuery setStatus(String status) {
        this.status = status;
        return this;
    }

    public Boolean getBuiltin() {
        return builtin;
    }

    public RoleQuery setBuiltin(Boolean builtin) {
        this.builtin = builtin;
        return this;
    }

    public Boolean getIncludePlatform() {
        return includePlatform;
    }

    public RoleQuery setIncludePlatform(Boolean includePlatform) {
        this.includePlatform = includePlatform;
        return this;
    }

    // ---- 协变覆盖父类的链式 setter，保证子类字段可继续链式设置 ----

    @Override
    public RoleQuery setPageNum(Integer pageNum) {
        super.setPageNum(pageNum);
        return this;
    }

    @Override
    public RoleQuery setPageSize(Integer pageSize) {
        super.setPageSize(pageSize);
        return this;
    }

    @Override
    public RoleQuery setKeyword(String keyword) {
        super.setKeyword(keyword);
        return this;
    }

    @Override
    public RoleQuery setSortBy(String sortBy) {
        super.setSortBy(sortBy);
        return this;
    }

    @Override
    public RoleQuery setAsc(Boolean asc) {
        super.setAsc(asc);
        return this;
    }
}
