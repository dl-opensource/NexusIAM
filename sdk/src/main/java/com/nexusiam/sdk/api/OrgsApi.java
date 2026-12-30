package com.nexusiam.sdk.api;

import com.nexusiam.sdk.http.HttpTransport;
import com.nexusiam.sdk.model.OrgSaveRequest;
import com.nexusiam.sdk.model.OrgTreeQuery;
import com.nexusiam.sdk.model.OrgVO;

import java.util.List;

/**
 * 组织管理，需要 {@code org:read} / {@code org:write} / {@code org:delete}。
 */
public final class OrgsApi {

    private static final String BASE = "orgs";

    private final HttpTransport transport;

    public OrgsApi(HttpTransport transport) {
        this.transport = transport;
    }

    /** 查询组织树，{@code rootId} 不传表示从租户根节点开始。 */
    public List<OrgVO> tree(OrgTreeQuery query) {
        return transport.getList(BASE, transport.queryOf(query), OrgVO.class);
    }

    /** 查询单个组织节点。 */
    public OrgVO get(long orgId) {
        return transport.get(BASE + '/' + HttpTransport.segment(orgId), null, OrgVO.class);
    }

    /** 创建组织，返回新组织 ID。{@code parentId} 为 0 或 null 表示根节点。 */
    public Long create(OrgSaveRequest request) {
        return Results.requiredLong(transport.nodeSend("POST", BASE, request), "id");
    }

    /** 更新组织，整节点覆盖。 */
    public void update(long orgId, OrgSaveRequest request) {
        transport.putIgnoreResponse(BASE + '/' + HttpTransport.segment(orgId), request);
    }

    /** 删除组织。存在子组织或在册成员时会被拒绝，需要先迁移。 */
    public void delete(long orgId) {
        transport.delete(BASE + '/' + HttpTransport.segment(orgId), null);
    }
}
