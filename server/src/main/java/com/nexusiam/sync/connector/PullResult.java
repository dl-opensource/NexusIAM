package com.nexusiam.sync.connector;

import lombok.Builder;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * 一轮拉取的结果。SyncEngine 依据 hasMore + cursor 决定是否继续翻页。
 *
 * <p>{@code roles} / {@code permissions} / {@code rolePermissions} 只有
 * {@code capabilities().authorization()} 为真的连接器会填，其余连接器留 null。
 * {@code safe*()} 只是让 null 不会走进 for-each；SyncEngine 仍然按能力位加闸，
 * 一个没声明该能力的连接器即便意外填了这三个列表也不会被落地。</p>
 */
@Data
@Builder
public class PullResult {

    private List<SourceUser> users;
    private List<SourceOrg> orgs;
    /**
     * 从<b>独立的关系表</b>读到的用户-组织关系。
     *
     * <p>与 {@code SourceUser.orgExternalIds}（用户行上的部门列）是两个来源，可以并存；
     * 归并规则见 {@code SyncEngine.mergeUserOrgRelations}。没配关系查询时为 null，
     * 与「配了但一行没读到」的区别由列表是否为空表达 —— 这一类不参与任何清空判定，
     * 所以不像 {@link #rolePermissionsRead} 那样需要一个额外的布尔位。</p>
     */
    private List<SourceUserOrg> userOrgs;
    private List<SourceRole> roles;
    private List<SourcePermission> permissions;
    private List<SourceRolePermission> rolePermissions;
    /**
     * 本轮是否<b>真的执行过</b>角色权限关系查询。
     *
     * <p>必须与「关系列表为空」区分开：前者是「源里一条授权关系都没有」，
     * 后者还可能只是「没配这个查询」。SyncEngine 据此决定要不要把已同步角色的绑定清空 ——
     * 分不清这两件事，一个没配关系查询的身份源就会在每轮同步里把租户的全部同步角色
     * 削成零权限。</p>
     */
    private boolean rolePermissionsRead;
    private PullCursor cursor;
    /** 是否还有下一页 */
    private boolean hasMore;
    /**
     * 本轮是否因命中 {@code maxRecords} 上限而被截断：源里还有未读取的记录。
     *
     * <p>与 {@link #hasMore} 刻意分开：截断时 {@code hasMore} 仍为 false 让翻页正常收尾，
     * 但 SyncEngine 见到本位为真就拒绝用户与组织的删除检测、也不推进增量水位——
     * 不完整枚举不能当作「源侧已删除」，否则会停用一批仍存在于源里的用户 / 一整棵组织树。</p>
     */
    private boolean truncated;
    /** 本轮实际读取的源记录数 */
    private int readCount;
    /** 本轮推进出的增量水位（AD uSNChanged / SCIM meta.lastModified / 时间戳） */
    private String watermark;

    public List<SourceUser> safeUsers() {
        return users == null ? new ArrayList<>() : users;
    }

    public List<SourceOrg> safeOrgs() {
        return orgs == null ? new ArrayList<>() : orgs;
    }

    public List<SourceUserOrg> safeUserOrgs() {
        return userOrgs == null ? new ArrayList<>() : userOrgs;
    }

    public List<SourceRole> safeRoles() {
        return roles == null ? new ArrayList<>() : roles;
    }

    public List<SourcePermission> safePermissions() {
        return permissions == null ? new ArrayList<>() : permissions;
    }

    public List<SourceRolePermission> safeRolePermissions() {
        return rolePermissions == null ? new ArrayList<>() : rolePermissions;
    }

    public static PullResult empty(PullCursor cursor) {
        return PullResult.builder()
                .users(new ArrayList<>())
                .orgs(new ArrayList<>())
                .userOrgs(new ArrayList<>())
                .roles(new ArrayList<>())
                .permissions(new ArrayList<>())
                .rolePermissions(new ArrayList<>())
                .rolePermissionsRead(false)
                .cursor(cursor)
                .hasMore(false)
                .readCount(0)
                .build();
    }
}
