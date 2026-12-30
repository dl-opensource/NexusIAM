package com.nexusiam.sdk.model;

/**
 * 创建或更新组织。
 *
 * <p>{@code code} 必须匹配 {@code ^[A-Za-z0-9_-]{1,64}$} 且在租户内唯一。
 * {@code parentId} 为 0 或 {@code null} 表示根节点。更新是整节点覆盖。</p>
 */
public class OrgSaveRequest {

    private Long parentId;
    private String code;
    private String name;
    /** COMPANY / DIVISION / DEPARTMENT / TEAM。 */
    private String type;
    private Integer sortNo;
    private Long leaderUserId;
    private String phone;
    private String email;
    private String status;

    public Long getParentId() {
        return parentId;
    }

    public OrgSaveRequest setParentId(Long parentId) {
        this.parentId = parentId;
        return this;
    }

    public String getCode() {
        return code;
    }

    public OrgSaveRequest setCode(String code) {
        this.code = code;
        return this;
    }

    public String getName() {
        return name;
    }

    public OrgSaveRequest setName(String name) {
        this.name = name;
        return this;
    }

    public String getType() {
        return type;
    }

    public OrgSaveRequest setType(String type) {
        this.type = type;
        return this;
    }

    public Integer getSortNo() {
        return sortNo;
    }

    public OrgSaveRequest setSortNo(Integer sortNo) {
        this.sortNo = sortNo;
        return this;
    }

    public Long getLeaderUserId() {
        return leaderUserId;
    }

    public OrgSaveRequest setLeaderUserId(Long leaderUserId) {
        this.leaderUserId = leaderUserId;
        return this;
    }

    public String getPhone() {
        return phone;
    }

    public OrgSaveRequest setPhone(String phone) {
        this.phone = phone;
        return this;
    }

    public String getEmail() {
        return email;
    }

    public OrgSaveRequest setEmail(String email) {
        this.email = email;
        return this;
    }

    public String getStatus() {
        return status;
    }

    public OrgSaveRequest setStatus(String status) {
        this.status = status;
        return this;
    }
}
