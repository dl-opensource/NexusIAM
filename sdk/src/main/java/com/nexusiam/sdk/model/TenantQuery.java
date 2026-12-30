package com.nexusiam.sdk.model;

/**
 * 租户分页查询。
 */
public class TenantQuery extends PageQuery {

    private String status;

    /** 租户类型，取值见 {@code TenantVO.tenantType} 的注释；留空表示全部。 */
    private String type;

    public String getStatus() {
        return status;
    }

    public TenantQuery setStatus(String status) {
        this.status = status;
        return this;
    }

    public String getType() {
        return type;
    }

    public TenantQuery setType(String type) {
        this.type = type;
        return this;
    }

    // ---- 协变覆盖父类的链式 setter，保证子类字段可继续链式设置 ----

    @Override
    public TenantQuery setPageNum(Integer pageNum) {
        super.setPageNum(pageNum);
        return this;
    }

    @Override
    public TenantQuery setPageSize(Integer pageSize) {
        super.setPageSize(pageSize);
        return this;
    }

    @Override
    public TenantQuery setKeyword(String keyword) {
        super.setKeyword(keyword);
        return this;
    }

    @Override
    public TenantQuery setSortBy(String sortBy) {
        super.setSortBy(sortBy);
        return this;
    }

    @Override
    public TenantQuery setAsc(Boolean asc) {
        super.setAsc(asc);
        return this;
    }
}
