package com.nexusiam.authz.support;

/**
 * 角色与权限点的应用归属：{@code nxi_role.app_id} / {@code nxi_permission.app_id}。
 *
 * <p>{@link #PLATFORM_APP_ID} = 0 表示 IAM 平台自身，与 {@code tenant_id = 0} 表示平台级是同一条约定的
 * 第二维。出厂的 158 个权限点与 10 个内置角色全部落在这一档，因此每一条服务于控制台鉴权的查询都必须
 * 限定该档，否则某个租户为业务应用同步进来的同名权限码会进入控制台鉴权。</p>
 *
 * <p>两列刻意是 {@code NOT NULL DEFAULT 0} 而不是可空：MySQL 的唯一索引把多个 NULL 视为互不相同，
 * 一个可空的 app_id 会让 {@code uk_perm_code} / {@code uk_role_code} 对平台权限码形同不存在。</p>
 */
public final class AppScopes {

    /** IAM 平台自身。不是一行合成的 nxi_app 记录：插入一行会额外产生一个 OIDC 客户端。 */
    public static final long PLATFORM_APP_ID = 0L;

    private AppScopes() {
    }

    /** null 与 0 同义：没指定归属就是平台自身，与列的 DEFAULT 0 一致。 */
    public static long namespaceOf(Long appId) {
        return appId == null ? PLATFORM_APP_ID : appId;
    }

    public static boolean isPlatform(Long appId) {
        return namespaceOf(appId) == PLATFORM_APP_ID;
    }
}
