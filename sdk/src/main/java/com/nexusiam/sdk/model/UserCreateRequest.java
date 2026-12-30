package com.nexusiam.sdk.model;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;

/**
 * 创建用户。
 *
 * <p>{@code username} 必须匹配 {@code ^[A-Za-z0-9._@-]{2,64}$} 且在租户内唯一。
 * 不传 {@code rawPassword} 时用户处于待激活状态，需通过平台的口令找回流程激活。</p>
 */
public class UserCreateRequest {

    private String username;
    private String email;
    private String mobile;
    private String mobileCountryCode;
    private String nickname;
    private String displayName;
    private String realName;
    private String avatar;
    private String gender;
    private LocalDate birthDate;
    private String locale;
    private String timezone;
    private String employeeNo;
    private String jobTitle;
    private LocalDate hireDate;
    private Long primaryOrgId;
    private List<Long> orgIds;
    private String status;
    private String userType;
    private String rawPassword;
    private Boolean mustChangePassword;
    private Map<String, Object> attributes;
    private String remark;

    public String getUsername() {
        return username;
    }

    public UserCreateRequest setUsername(String username) {
        this.username = username;
        return this;
    }

    public String getEmail() {
        return email;
    }

    public UserCreateRequest setEmail(String email) {
        this.email = email;
        return this;
    }

    public String getMobile() {
        return mobile;
    }

    public UserCreateRequest setMobile(String mobile) {
        this.mobile = mobile;
        return this;
    }

    public String getMobileCountryCode() {
        return mobileCountryCode;
    }

    public UserCreateRequest setMobileCountryCode(String mobileCountryCode) {
        this.mobileCountryCode = mobileCountryCode;
        return this;
    }

    public String getNickname() {
        return nickname;
    }

    public UserCreateRequest setNickname(String nickname) {
        this.nickname = nickname;
        return this;
    }

    public String getDisplayName() {
        return displayName;
    }

    public UserCreateRequest setDisplayName(String displayName) {
        this.displayName = displayName;
        return this;
    }

    public String getRealName() {
        return realName;
    }

    public UserCreateRequest setRealName(String realName) {
        this.realName = realName;
        return this;
    }

    public String getAvatar() {
        return avatar;
    }

    public UserCreateRequest setAvatar(String avatar) {
        this.avatar = avatar;
        return this;
    }

    public String getGender() {
        return gender;
    }

    public UserCreateRequest setGender(String gender) {
        this.gender = gender;
        return this;
    }

    public LocalDate getBirthDate() {
        return birthDate;
    }

    public UserCreateRequest setBirthDate(LocalDate birthDate) {
        this.birthDate = birthDate;
        return this;
    }

    public String getLocale() {
        return locale;
    }

    public UserCreateRequest setLocale(String locale) {
        this.locale = locale;
        return this;
    }

    public String getTimezone() {
        return timezone;
    }

    public UserCreateRequest setTimezone(String timezone) {
        this.timezone = timezone;
        return this;
    }

    public String getEmployeeNo() {
        return employeeNo;
    }

    public UserCreateRequest setEmployeeNo(String employeeNo) {
        this.employeeNo = employeeNo;
        return this;
    }

    public String getJobTitle() {
        return jobTitle;
    }

    public UserCreateRequest setJobTitle(String jobTitle) {
        this.jobTitle = jobTitle;
        return this;
    }

    public LocalDate getHireDate() {
        return hireDate;
    }

    public UserCreateRequest setHireDate(LocalDate hireDate) {
        this.hireDate = hireDate;
        return this;
    }

    public Long getPrimaryOrgId() {
        return primaryOrgId;
    }

    public UserCreateRequest setPrimaryOrgId(Long primaryOrgId) {
        this.primaryOrgId = primaryOrgId;
        return this;
    }

    public List<Long> getOrgIds() {
        return orgIds;
    }

    public UserCreateRequest setOrgIds(List<Long> orgIds) {
        this.orgIds = orgIds;
        return this;
    }

    public String getStatus() {
        return status;
    }

    public UserCreateRequest setStatus(String status) {
        this.status = status;
        return this;
    }

    public String getUserType() {
        return userType;
    }

    public UserCreateRequest setUserType(String userType) {
        this.userType = userType;
        return this;
    }

    public String getRawPassword() {
        return rawPassword;
    }

    public UserCreateRequest setRawPassword(String rawPassword) {
        this.rawPassword = rawPassword;
        return this;
    }

    public Boolean getMustChangePassword() {
        return mustChangePassword;
    }

    public UserCreateRequest setMustChangePassword(Boolean mustChangePassword) {
        this.mustChangePassword = mustChangePassword;
        return this;
    }

    public Map<String, Object> getAttributes() {
        return attributes;
    }

    public UserCreateRequest setAttributes(Map<String, Object> attributes) {
        this.attributes = attributes;
        return this;
    }

    public String getRemark() {
        return remark;
    }

    public UserCreateRequest setRemark(String remark) {
        this.remark = remark;
        return this;
    }
}
