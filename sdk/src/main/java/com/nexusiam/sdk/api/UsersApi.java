package com.nexusiam.sdk.api;

import com.nexusiam.sdk.http.HttpTransport;
import com.nexusiam.sdk.model.DeleteOptions;
import com.nexusiam.sdk.model.PageResult;
import com.nexusiam.sdk.model.StatusChangeRequest;
import com.nexusiam.sdk.model.UserCreateRequest;
import com.nexusiam.sdk.model.UserOrgBindRequest;
import com.nexusiam.sdk.model.UserQuery;
import com.nexusiam.sdk.model.UserUpdateRequest;
import com.nexusiam.sdk.model.UserVO;

import java.util.List;

/**
 * 用户管理，需要 {@code user:read} / {@code user:write} / {@code user:delete}。
 *
 * <p>返回中的 {@code email} / {@code mobile} 一律为脱敏值，这是开放接口的固定行为，
 * 与权限配置无关。</p>
 */
public final class UsersApi {

    private static final String BASE = "users";

    private final HttpTransport transport;

    public UsersApi(HttpTransport transport) {
        this.transport = transport;
    }

    /** 分页查询用户。 */
    public PageResult<UserVO> list(UserQuery query) {
        return transport.getPage(BASE, transport.queryOf(query), UserVO.class);
    }

    /** 按 ID 查用户。 */
    public UserVO get(long userId) {
        return transport.get(BASE + '/' + HttpTransport.segment(userId), null, UserVO.class);
    }

    /** 创建用户，返回新用户 ID。 */
    public Long create(UserCreateRequest request) {
        return Results.requiredLong(transport.nodeSend("POST", BASE, request), "id");
    }

    /** 更新用户。未设置的字段不会出现在请求体中。 */
    public void update(long userId, UserUpdateRequest request) {
        transport.putIgnoreResponse(BASE + '/' + HttpTransport.segment(userId), request);
    }

    /** 删除用户。仍处于有效状态的用户会被拒绝，需要先停用。 */
    public void delete(long userId) {
        transport.delete(BASE + '/' + HttpTransport.segment(userId), null);
    }

    /** 删除用户，可要求强制删除。 */
    public void delete(long userId, DeleteOptions options) {
        transport.delete(BASE + '/' + HttpTransport.segment(userId), options);
    }

    /** 变更用户状态。状态机由服务端校验，不允许的目标状态返回业务错误。 */
    public void changeStatus(long userId, StatusChangeRequest request) {
        transport.postIgnoreResponse(BASE + '/' + HttpTransport.segment(userId) + "/status", request);
    }

    /** 用户当前绑定的全部组织 ID（含主组织）。 */
    public List<Long> orgIds(long userId) {
        return Results.longs(transport.nodeGet(BASE + '/' + HttpTransport.segment(userId) + "/orgs", null),
                "orgIds");
    }

    /**
     * 覆盖用户所属组织，返回覆盖后实际生效的组织 ID。
     *
     * <p>全量替换：本次未传的组织关系会被解绑，{@code primaryOrgId} 必须包含在 {@code orgIds} 中。</p>
     */
    public List<Long> bindOrgs(long userId, UserOrgBindRequest request) {
        return Results.longs(transport.nodeSend("PUT", BASE + '/' + HttpTransport.segment(userId) + "/orgs",
                request), "orgIds");
    }
}
