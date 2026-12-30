package com.nexusiam.sdk.api;

import com.nexusiam.sdk.http.HttpTransport;
import com.nexusiam.sdk.model.AppListVO;
import com.nexusiam.sdk.model.DirectoryGroupMemberVO;
import com.nexusiam.sdk.model.DirectoryPermissionTreeVO;
import com.nexusiam.sdk.model.DirectoryQuery;
import com.nexusiam.sdk.model.DirectoryRolePermissionVO;
import com.nexusiam.sdk.model.DirectoryUserOrgVO;
import com.nexusiam.sdk.model.OrgVO;
import com.nexusiam.sdk.model.RoleVO;
import com.nexusiam.sdk.model.TenantVO;
import com.nexusiam.sdk.model.UserGroupVO;
import com.nexusiam.sdk.model.UserVO;

import java.util.List;

/**
 * 目录同步：跨租户全量导出，权限码按数据集拆开（{@code directory:<数据集>:read}）。
 *
 * <p>这是唯一一组<b>不以调用方租户为边界</b>的接口，因此这些权限码不仅要求存在，
 * 还必须由<b>平台管理员</b>显式授予。平台租户（{@code tenant_id = 0}）的应用默认可用；
 * 普通租户的应用需由平台管理员在授权页按数据集勾选对应权限码后方可调用，
 * 通配 {@code *} 不包含这些码（{@code *} 是租户管理员也可保存的值，调用方会收到
 * {@code TENANT_FORBIDDEN}）。每个数据集一个权限码，仅同步用户时无需取得权限树的权限码。
 * 典型用法是用一个 client 将所有租户的数据同步到本地库：</p>
 *
 * <pre>{@code
 * NexusIamClient client = NexusIamClient.of(url, platformClientId, platformClientSecret);
 *
 * List<TenantVO> tenants = client.directory().tenants(DirectoryQuery.all());
 * List<UserVO> users = client.directory().users(DirectoryQuery.all());
 * // 超过服务端行数上限时按租户分批，避免单次请求造成数据库负载过高
 * List<UserVO> oneTenant = client.directory().users(DirectoryQuery.tenant("acme"));
 * }</pre>
 *
 * <p>三条使用前提：</p>
 * <ul>
 *   <li><b>不分页。</b>入参不含 {@code pageNum}/{@code pageSize}，一次返回全部。数据量大时按
 *       {@code tenantCode} 分批。</li>
 *   <li><b>每条记录都带 {@code tenantCode}。</b>本地库据此做租户隔离，不应按调用参数推断归属：
 *       权限树等响应中同时包含平台级分组与租户分组。</li>
 *   <li><b>用户联系方式为脱敏值。</b>开放接口无法记录查看者身份，因此恒为脱敏。</li>
 * </ul>
 */
public final class DirectoryApi {

    private static final String BASE = "directory";

    private final HttpTransport transport;

    public DirectoryApi(HttpTransport transport) {
        this.transport = transport;
    }

    /**
     * 租户清单：仅包含 {@code nxi_tenant} 中的真实租户，<b>不含</b> {@code tenant_id = 0} 的平台级。
     *
     * <p>平台级在租户表中没有对应行，服务端不构造占位对象，以避免同一批字段在真实行上非空、
     * 在占位行上为 null。本地库为 {@code tenantId = 0} 的用户 / 角色 / 权限点建立归属记录时，
     * 使用 {@code id = 0} 与 {@code code = "platform"} 自行创建。</p>
     *
     * <p>其余九个数据集<b>仍会</b>导出平台级的真实数据行，这些行的 {@code tenantCode} 为
     * {@code "platform"}。{@code DirectoryQuery.tenant("platform")} 对这些数据集生效，
     * 仅在本方法上返回空集合，因为租户清单中没有平台级行。</p>
     *
     * <p>权限码：{@code directory:tenant:read}。</p>
     */
    public List<TenantVO> tenants(DirectoryQuery query) {
        return transport.getList(BASE + "/tenants", transport.queryOf(query), TenantVO.class);
    }

    public List<TenantVO> tenants() {
        return tenants(null);
    }

    /** 用户全量，联系方式脱敏。权限码 {@code directory:user:read}。 */
    public List<UserVO> users(DirectoryQuery query) {
        return transport.getList(BASE + "/users", transport.queryOf(query), UserVO.class);
    }

    public List<UserVO> users() {
        return users(null);
    }

    /** 组织全量，扁平结构。父子关系用 {@code parentId} 还原。权限码 {@code directory:org:read}。 */
    public List<OrgVO> orgs(DirectoryQuery query) {
        return transport.getList(BASE + "/orgs", transport.queryOf(query), OrgVO.class);
    }

    public List<OrgVO> orgs() {
        return orgs(null);
    }

    /** 用户组全量，含静态组成员数与动态组规则表达式。权限码 {@code directory:group:read}。 */
    public List<UserGroupVO> groups(DirectoryQuery query) {
        return transport.getList(BASE + "/groups", transport.queryOf(query), UserGroupVO.class);
    }

    public List<UserGroupVO> groups() {
        return groups(null);
    }

    /**
     * 角色全量。平台角色仅出现在 {@code tenantCode = "platform"} 的分组中，不在各租户分组重复。
     * 权限码 {@code directory:role:read}。
     */
    public List<RoleVO> roles(DirectoryQuery query) {
        return transport.getList(BASE + "/roles", transport.queryOf(query), RoleVO.class);
    }

    public List<RoleVO> roles() {
        return roles(null);
    }

    /**
     * 权限树，按租户分组。
     *
     * <p>权限码 {@code directory:permission:read}：该接口导出整个平台的授权结构，
     * 所需权限码与用户导出不同。</p>
     */
    public List<DirectoryPermissionTreeVO> permissions(DirectoryQuery query) {
        return transport.getList(BASE + "/permissions", transport.queryOf(query),
                DirectoryPermissionTreeVO.class);
    }

    public List<DirectoryPermissionTreeVO> permissions() {
        return permissions(null);
    }

    /** 应用全量。不含 {@code client_secret}，密钥原文仅在创建时显示一次。权限码 {@code directory:app:read}。 */
    public List<AppListVO> apps(DirectoryQuery query) {
        return transport.getList(BASE + "/apps", transport.queryOf(query), AppListVO.class);
    }

    public List<AppListVO> apps() {
        return apps(null);
    }

    /** 用户-组织关系全量。权限码 {@code directory:user-org:read}。 */
    public List<DirectoryUserOrgVO> userOrgs(DirectoryQuery query) {
        return transport.getList(BASE + "/user-orgs", transport.queryOf(query), DirectoryUserOrgVO.class);
    }

    public List<DirectoryUserOrgVO> userOrgs() {
        return userOrgs(null);
    }

    /** 用户组成员关系全量，含来源与过期时间。权限码 {@code directory:group-member:read}。 */
    public List<DirectoryGroupMemberVO> groupMembers(DirectoryQuery query) {
        return transport.getList(BASE + "/group-members", transport.queryOf(query),
                DirectoryGroupMemberVO.class);
    }

    public List<DirectoryGroupMemberVO> groupMembers() {
        return groupMembers(null);
    }

    /** 角色-权限绑定全量，含 {@code effect} 与 ABAC 条件。权限码 {@code directory:role-permission:read}。 */
    public List<DirectoryRolePermissionVO> rolePermissions(DirectoryQuery query) {
        return transport.getList(BASE + "/role-permissions", transport.queryOf(query),
                DirectoryRolePermissionVO.class);
    }

    public List<DirectoryRolePermissionVO> rolePermissions() {
        return rolePermissions(null);
    }
}
