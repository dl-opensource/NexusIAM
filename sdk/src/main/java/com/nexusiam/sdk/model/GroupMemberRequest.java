package com.nexusiam.sdk.model;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 添加或移除组成员。
 *
 * <p>{@code expireAt} 为 {@code null} 表示永久有效；添加已存在的成员仅覆盖过期时间，
 * 不重复插入。</p>
 */
public class GroupMemberRequest {

    private List<Long> userIds;
    private LocalDateTime expireAt;

    public GroupMemberRequest() {
    }

    public GroupMemberRequest(List<Long> userIds) {
        this.userIds = userIds;
    }

    public List<Long> getUserIds() {
        return userIds;
    }

    public GroupMemberRequest setUserIds(List<Long> userIds) {
        this.userIds = userIds;
        return this;
    }

    public LocalDateTime getExpireAt() {
        return expireAt;
    }

    public GroupMemberRequest setExpireAt(LocalDateTime expireAt) {
        this.expireAt = expireAt;
        return this;
    }
}
