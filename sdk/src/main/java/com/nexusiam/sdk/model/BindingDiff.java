package com.nexusiam.sdk.model;

import java.util.List;

/**
 * 角色权限覆盖的结果：本次真正新增和被回收的权限编码。
 *
 * <p>服务端返回差异而非结果全集：调用方通常需将本次变更写入自身审计日志，
 * 差异比全集更具信息量。获取当前全集需再次调用
 * {@code roles().effectivePermissions(roleId)}。</p>
 */
public record BindingDiff(List<String> granted, List<String> revoked) {

    public BindingDiff {
        granted = granted == null ? List.of() : List.copyOf(granted);
        revoked = revoked == null ? List.of() : List.copyOf(revoked);
    }

    /** 本次调用未改变任何绑定。 */
    public boolean isEmpty() {
        return granted.isEmpty() && revoked.isEmpty();
    }
}
