package com.nexusiam.sdk.model;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;

/**
 * 更新用户。
 *
 * <p>SDK 序列化请求体时跳过所有 {@code null} 字段，未设置的字段不会出现在请求中，
 * 也不会被服务端视为显式提交空值。清空某个可选字段需显式传入空字符串。</p>
 */
public class UserUpdateRequest {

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
    private LocalDate leaveDate;
    private Long primaryOrgId;
    private List<Long> orgIds;
    private String userType;
    private Map<String, Object> attributes;
    private String remark;

    public String getEmail() {
        return email;
    }

    public UserUpdateRequest setEmail(String email) {
        this.email = email;
        return this;
    }

    public String getMobile() {
        return mobile;
    }

    public UserUpdateRequest setMobile(String mobile) {
        this.mobile = mobile;
        return this;
    }

    public String getMobileCountryCode() {
        return mobileCountryCode;
    }

    public UserUpdateRequest setMobileCountryCode(String mobileCountryCode) {
        this.mobileCountryCode = mobileCountryCode;
        return this;
    }

    public String getNickname() {
        return nickname;
    }

    public UserUpdateRequest setNickname(String nickname) {
        this.nickname = nickname;
        return this;
    }

    public String getDisplayName() {
        return displayName;
    }

    public UserUpdateRequest setDisplayName(String displayName) {
        this.displayName = displayName;
        return this;
    }

    public String getRealName() {
        return realName;
    }

    public UserUpdateRequest setRealName(String realName) {
        this.realName = realName;
        return this;
    }

    public String getAvatar() {
        return avatar;
    }

    public UserUpdateRequest setAvatar(String avatar) {
        this.avatar = avatar;
        return this;
    }

    public String getGender() {
        return gender;
    }

    public UserUpdateRequest setGender(String gender) {
        this.gender = gender;
        return this;
    }

    public LocalDate getBirthDate() {
        return birthDate;
    }

    public UserUpdateRequest setBirthDate(LocalDate birthDate) {
        this.birthDate = birthDate;
        return this;
    }

    public String getLocale() {
        return locale;
    }

    public UserUpdateRequest setLocale(String locale) {
        this.locale = locale;
        return this;
    }

    public String getTimezone() {
        return timezone;
    }

    public UserUpdateRequest setTimezone(String timezone) {
        this.timezone = timezone;
        return this;
    }

    public String getEmployeeNo() {
        return employeeNo;
    }

    public UserUpdateRequest setEmployeeNo(String employeeNo) {
        this.employeeNo = employeeNo;
        return this;
    }

    public String getJobTitle() {
        return jobTitle;
    }

    public UserUpdateRequest setJobTitle(String jobTitle) {
        this.jobTitle = jobTitle;
        return this;
    }

    public LocalDate getHireDate() {
        return hireDate;
    }

    public UserUpdateRequest setHireDate(LocalDate hireDate) {
        this.hireDate = hireDate;
        return this;
    }

    public LocalDate getLeaveDate() {
        return leaveDate;
    }

    public UserUpdateRequest setLeaveDate(LocalDate leaveDate) {
        this.leaveDate = leaveDate;
        return this;
    }

    public Long getPrimaryOrgId() {
        return primaryOrgId;
    }

    public UserUpdateRequest setPrimaryOrgId(Long primaryOrgId) {
        this.primaryOrgId = primaryOrgId;
        return this;
    }

    public List<Long> getOrgIds() {
        return orgIds;
    }

    public UserUpdateRequest setOrgIds(List<Long> orgIds) {
        this.orgIds = orgIds;
        return this;
    }

    public String getUserType() {
        return userType;
    }

    public UserUpdateRequest setUserType(String userType) {
        this.userType = userType;
        return this;
    }

    public Map<String, Object> getAttributes() {
        return attributes;
    }

    public UserUpdateRequest setAttributes(Map<String, Object> attributes) {
        this.attributes = attributes;
        return this;
    }

    public String getRemark() {
        return remark;
    }

    public UserUpdateRequest setRemark(String remark) {
        this.remark = remark;
        return this;
    }
}
