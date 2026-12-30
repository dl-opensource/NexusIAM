package com.nexusiam.sdk.model;

/**
 * 用户组分页查询。
 */
public class UserGroupQuery extends PageQuery {

    /** STATIC 或 DYNAMIC，留空表示全部。 */
    private String type;

    public String getType() {
        return type;
    }

    public UserGroupQuery setType(String type) {
        this.type = type;
        return this;
    }

    // ---- 协变覆盖父类的链式 setter，保证子类字段可继续链式设置 ----

    @Override
    public UserGroupQuery setPageNum(Integer pageNum) {
        super.setPageNum(pageNum);
        return this;
    }

    @Override
    public UserGroupQuery setPageSize(Integer pageSize) {
        super.setPageSize(pageSize);
        return this;
    }

    @Override
    public UserGroupQuery setKeyword(String keyword) {
        super.setKeyword(keyword);
        return this;
    }

    @Override
    public UserGroupQuery setSortBy(String sortBy) {
        super.setSortBy(sortBy);
        return this;
    }

    @Override
    public UserGroupQuery setAsc(Boolean asc) {
        super.setAsc(asc);
        return this;
    }
}
