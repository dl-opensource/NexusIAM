package com.nexusiam.sdk.model;

import java.util.List;

/**
 * 覆盖用户所属组织。
 *
 * <p>全量替换语义：本次未传的组织关系会被解绑。{@code primaryOrgId} 必须包含在
 * {@code orgIds} 中，否则服务端拒绝。</p>
 */
public class UserOrgBindRequest {

    private List<Long> orgIds;
    private Long primaryOrgId;

    public UserOrgBindRequest() {
    }

    public UserOrgBindRequest(List<Long> orgIds, Long primaryOrgId) {
        this.orgIds = orgIds;
        this.primaryOrgId = primaryOrgId;
    }

    public List<Long> getOrgIds() {
        return orgIds;
    }

    public UserOrgBindRequest setOrgIds(List<Long> orgIds) {
        this.orgIds = orgIds;
        return this;
    }

    public Long getPrimaryOrgId() {
        return primaryOrgId;
    }

    public UserOrgBindRequest setPrimaryOrgId(Long primaryOrgId) {
        this.primaryOrgId = primaryOrgId;
        return this;
    }
}
