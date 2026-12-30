package com.nexusiam.sdk.model;

/**
 * 用户分页查询。
 *
 * <p>{@code unmasked} 在 SDK 中保留但服务端强制置为 {@code false}：
 * 开放接口不提供未脱敏的联系方式，设置该字段不生效。</p>
 */
public class UserQuery extends PageQuery {

    private Long orgId;
    /** 是否包含 {@code orgId} 的下级组织，默认包含。 */
    private Boolean includeSubOrgs = true;
    private String status;
    private String userType;
    private Boolean unmasked = false;

    public Long getOrgId() {
        return orgId;
    }

    public UserQuery setOrgId(Long orgId) {
        this.orgId = orgId;
        return this;
    }

    public Boolean getIncludeSubOrgs() {
        return includeSubOrgs;
    }

    public UserQuery setIncludeSubOrgs(Boolean includeSubOrgs) {
        this.includeSubOrgs = includeSubOrgs;
        return this;
    }

    public String getStatus() {
        return status;
    }

    public UserQuery setStatus(String status) {
        this.status = status;
        return this;
    }

    public String getUserType() {
        return userType;
    }

    public UserQuery setUserType(String userType) {
        this.userType = userType;
        return this;
    }

    public Boolean getUnmasked() {
        return unmasked;
    }

    public UserQuery setUnmasked(Boolean unmasked) {
        this.unmasked = unmasked;
        return this;
    }

    // ---- 协变覆盖父类的链式 setter ----
    // 父类 setter 返回 PageQuery，会使 new UserQuery().setPageNum(2).setStatus(...) 的链式调用中断。

    @Override
    public UserQuery setPageNum(Integer pageNum) {
        super.setPageNum(pageNum);
        return this;
    }

    @Override
    public UserQuery setPageSize(Integer pageSize) {
        super.setPageSize(pageSize);
        return this;
    }

    @Override
    public UserQuery setKeyword(String keyword) {
        super.setKeyword(keyword);
        return this;
    }

    @Override
    public UserQuery setSortBy(String sortBy) {
        super.setSortBy(sortBy);
        return this;
    }

    @Override
    public UserQuery setAsc(Boolean asc) {
        super.setAsc(asc);
        return this;
    }
}
