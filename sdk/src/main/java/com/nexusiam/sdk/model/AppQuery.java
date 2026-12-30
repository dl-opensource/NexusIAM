package com.nexusiam.sdk.model;

/**
 * 应用分页查询。
 *
 * <p>{@code tenantId} 在 SDK 中保留但服务端强制清空：租户由令牌决定，
 * 调用方声明其它租户不生效，也不会产生「存在但不可见」的 403 差异。</p>
 */
public class AppQuery extends PageQuery {

    private String protocol;
    private String status;
    private String category;
    private String authorizationMode;
    private Boolean visibleInPortal;
    private Long tenantId;

    public String getProtocol() {
        return protocol;
    }

    public AppQuery setProtocol(String protocol) {
        this.protocol = protocol;
        return this;
    }

    public String getStatus() {
        return status;
    }

    public AppQuery setStatus(String status) {
        this.status = status;
        return this;
    }

    public String getCategory() {
        return category;
    }

    public AppQuery setCategory(String category) {
        this.category = category;
        return this;
    }

    public String getAuthorizationMode() {
        return authorizationMode;
    }

    public AppQuery setAuthorizationMode(String authorizationMode) {
        this.authorizationMode = authorizationMode;
        return this;
    }

    public Boolean getVisibleInPortal() {
        return visibleInPortal;
    }

    public AppQuery setVisibleInPortal(Boolean visibleInPortal) {
        this.visibleInPortal = visibleInPortal;
        return this;
    }

    public Long getTenantId() {
        return tenantId;
    }

    public AppQuery setTenantId(Long tenantId) {
        this.tenantId = tenantId;
        return this;
    }

    // ---- 协变覆盖父类的链式 setter，保证子类字段可继续链式设置 ----

    @Override
    public AppQuery setPageNum(Integer pageNum) {
        super.setPageNum(pageNum);
        return this;
    }

    @Override
    public AppQuery setPageSize(Integer pageSize) {
        super.setPageSize(pageSize);
        return this;
    }

    @Override
    public AppQuery setKeyword(String keyword) {
        super.setKeyword(keyword);
        return this;
    }

    @Override
    public AppQuery setSortBy(String sortBy) {
        super.setSortBy(sortBy);
        return this;
    }

    @Override
    public AppQuery setAsc(Boolean asc) {
        super.setAsc(asc);
        return this;
    }
}
