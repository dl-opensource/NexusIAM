package com.nexusiam.common.tenant;

import java.util.Optional;
import java.util.Set;

/**
 * 跨租户联邦授权目录：home 租户的主体能否访问 guest 租户的某个应用、能带哪些角色、会话多长。
 * 由身份模块实现（{@code nxi_tenant_federation}）。
 *
 * <p><b>为什么接口放在 common。</b>消费方分布在 {@code auth.oidc}（授权端点的租户等值断言）、
 * {@code app.service}（JWT 直签）与 {@code session.impl}（联邦会话时长），三个包都不该 import
 * {@code identity.service}。与 {@link AppTenantDirectory}、{@link TenantResolver} 同一个范式：
 * 接口在 common/tenant，实现在 identity/service。</p>
 *
 * <p><b>该接口存在的原因。</b>{@code nxi_tenant_federation} 仅有 CRUD 时，平台管理员配置的授权
 * 在登录时仍被租户等值断言拒绝，界面声明的「限定可访问的应用、可携带的角色与联邦会话有效期」
 * 全部不生效。本端口是这三项限定唯一的读取入口。</p>
 *
 * <p><b>它是租户等值断言的唯一例外，且例外由平台管理员显式授予。</b>创建联邦需要
 * {@code requirePlatformAdmin()}，且 guest 租户必须自行开启 {@code federation_enabled}，
 * 两侧均同意才存在该记录。查不到即返回 empty，调用方必须继续按「跨租户 = 拒绝」处理，
 * 不得将 empty 视为放行。</p>
 */
public interface TenantFederationDirectory {

    /**
     * home → guest 方向上生效的联邦授权；没有、已停用、或 guest 租户关掉了联邦开关都返回 empty。
     *
     * <p>方向不可交换：A 授权 B 的人进来，不等于 B 授权 A 的人进来。</p>
     */
    Optional<FederationRef> active(Long homeTenantId, Long guestTenantId);

    /**
     * 一条联邦授权的三个限定。
     *
     * @param allowedAppIds     可访问的 guest 应用 id；<b>空集表示不限制</b>（界面上「留空表示不限制应用」）
     * @param allowedRoleCodes  可携带的角色编码，已归一化为大写；<b>空集表示不限制</b>
     * @param sessionTtlSeconds 联邦会话绝对存活秒数；{@code <= 0} 表示不额外收紧
     */
    record FederationRef(Set<Long> allowedAppIds, Set<String> allowedRoleCodes, int sessionTtlSeconds) {

        public boolean allowsApp(Long appId) {
            return appId != null && (allowedAppIds.isEmpty() || allowedAppIds.contains(appId));
        }

        /** 角色编码大小写不敏感：库里存的是管理员手填的 CSV，没有做过归一化。 */
        public boolean allowsRole(String code) {
            return code != null
                    && (allowedRoleCodes.isEmpty() || allowedRoleCodes.contains(code.trim().toUpperCase()));
        }
    }
}