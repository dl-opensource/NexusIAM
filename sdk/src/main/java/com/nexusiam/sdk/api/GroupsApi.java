package com.nexusiam.sdk.api;

import com.nexusiam.sdk.http.HttpTransport;
import com.nexusiam.sdk.model.GroupMemberRequest;
import com.nexusiam.sdk.model.PageQuery;
import com.nexusiam.sdk.model.PageResult;
import com.nexusiam.sdk.model.UserGroupQuery;
import com.nexusiam.sdk.model.UserGroupSaveRequest;
import com.nexusiam.sdk.model.UserGroupVO;

/**
 * 用户组管理，需要 {@code group:read} / {@code group:write} / {@code group:delete}。
 *
 * <p>移除成员使用带请求体的 DELETE。JDK 的 HttpClient 会发送该请求体，
 * 部分 HTTP 客户端会丢弃请求体，此类客户端需改用控制台。</p>
 */
public final class GroupsApi {

    private static final String BASE = "groups";

    private final HttpTransport transport;

    public GroupsApi(HttpTransport transport) {
        this.transport = transport;
    }

    /** 分页查询用户组，{@code type} 留空表示全部。 */
    public PageResult<UserGroupVO> list(UserGroupQuery query) {
        return transport.getPage(BASE, transport.queryOf(query), UserGroupVO.class);
    }

    /** 查询用户组详情。 */
    public UserGroupVO get(long groupId) {
        return transport.get(BASE + '/' + HttpTransport.segment(groupId), null, UserGroupVO.class);
    }

    /** 创建用户组，返回新用户组 ID。 */
    public Long create(UserGroupSaveRequest request) {
        return Results.requiredLong(transport.nodeSend("POST", BASE, request), "id");
    }

    /** 更新用户组，整组覆盖。动态组的规则变化会立即触发一次重算。 */
    public void update(long groupId, UserGroupSaveRequest request) {
        transport.putIgnoreResponse(BASE + '/' + HttpTransport.segment(groupId), request);
    }

    /** 删除用户组。只删除组定义与成员关系，不会删除用户本身。 */
    public void delete(long groupId) {
        transport.delete(BASE + '/' + HttpTransport.segment(groupId), null);
    }

    /** 分页查询组成员。 */
    public PageResult<UserGroupVO.MemberVO> listMembers(long groupId, PageQuery query) {
        return transport.getPage(BASE + '/' + HttpTransport.segment(groupId) + "/members",
                transport.queryOf(query), UserGroupVO.MemberVO.class);
    }

    /** 添加成员，返回实际新增的条数。已存在的成员只会被覆盖过期时间。 */
    public int addMembers(long groupId, GroupMemberRequest request) {
        return Results.intOrZero(
                transport.nodeSend("POST", BASE + '/' + HttpTransport.segment(groupId) + "/members", request),
                "added");
    }

    /** 移除成员，返回实际移除的条数。 */
    public int removeMembers(long groupId, GroupMemberRequest request) {
        return Results.intOrZero(
                transport.nodeSend("DELETE", BASE + '/' + HttpTransport.segment(groupId) + "/members", request),
                "removed");
    }
}
