package com.nexusiam.authz.spi;

import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * 授权查询端口。身份模块构建主体、协议模块校验应用访问权、
 * Agent 模块判定工具调用权，都经由此端口读取 RBAC/ABAC 结果。
 */
public interface AuthorizationQueryPort {

    Set<String> roleCodesOf(Long tenantId, String subjectType, Long subjectId);

    Set<String> permissionCodesOf(Long tenantId, String subjectType, Long subjectId);

    Set<String> groupCodesOf(Long tenantId, Long userId);

    boolean hasPermission(Long tenantId, String subjectType, Long subjectId, String permissionCode);

    /** 用户/组/角色被授权可 SSO 的应用 ID 集合。 */
    Set<Long> grantedAppIdsOf(Long tenantId, Long userId);

    /**
     * 主体在某条应用授权行上挂的「应用内角色」标签，即 {@code nxi_app_grant.app_role}。
     *
     * <p><b>它不是 {@code nxi_role} 里的角色编码。</b>那一列是接入方自己约定取值的自由文本，
     * 与平台的角色词表没有关系；{@code appId} 为 null 时直接返回空列表。</p>
     *
     * <p><b>目前没有任何生产调用方。</b>OIDC 令牌与 {@code /userinfo} 的 {@code roles} 声明走
     * {@link #appRoleCodesOf}（按 {@code nxi_role.app_id} 收窄），SAML / CAS 的属性释放走各自的
     * 按应用属性配置，都不读这里。两个方法名字相近，挑错一个的后果是令牌里的 {@code roles}
     * 变成一份与角色目录无关的标签，或者对内置控制台客户端整份空掉。</p>
     */
    List<String> appRolesOf(Long tenantId, Long userId, Long appId);

    /**
     * 主体在某个应用命名空间下的权限码，用于 OIDC access_token 的 {@code permissions} 声明。
     *
     * <p>与 {@link #permissionCodesOf} 的两点区别，都是刻意的：</p>
     * <ol>
     * <li><b>命名空间不同。</b>{@code permissionCodesOf} 恒定只展开 {@code app_id = 0}
     *     （IAM 平台自身那一档），因为它算的是控制台自己的鉴权结果；这里按 {@code appId} 展开，
     *     调用方传什么应用就只出那个应用命名空间里的权限码，绝不掺进平台档。
     *     掺了等于把控制台自己的 {@code role:write} 这类管理权限码发给一个业务应用。</li>
     * <li><b>不缓存。</b>每次调用都直读数据库。调用方是令牌签发路径，需求是
     *     「每次发放或刷新令牌时放入最新的权限码」；而
     *     {@code nxi:authz:perm:{tenantId}:{subjectType}:{subjectId}} 这个键<b>没有应用维度</b>，
     *     缓存的永远是平台档，复用它会把两个命名空间的结果互相污染。</li>
     * </ol>
     *
     * @param appId 应用命名空间；null 按平台档（{@code app_id = 0}）解释
     * @return 权限码集合，取不到时返回空集合而不是抛异常
     */
    Set<String> appPermissionCodesOf(Long tenantId, String subjectType, Long subjectId, Long appId);

    /**
     * 主体在某个应用命名空间下的角色编码，用于 OIDC 令牌与 {@code /userinfo} 的 {@code roles} 声明。
     *
     * <p>与 {@link #roleCodesOf} 的区别就是 {@code appPermissionCodesOf} 与
     * {@code permissionCodesOf} 的那个区别：后者算的是控制台自己的鉴权结果，
     * 恒定只出平台档（{@code app_id = 0}）；这里按 {@code appId} 出对应命名空间的角色，
     * 平台档一个都不掺进来。掺了等于把 {@code TENANT_ADMIN} 这类管理角色发给一个业务应用，
     * 而下游 PEP 照着令牌里的 {@code roles} 判权。</p>
     *
     * <p><b>不要拿 {@link #appRolesOf} 顶替它。</b>那个方法读的是
     * {@code nxi_app_grant.app_role}——授权行上一个自由文本的应用内角色标签，
     * 由接入方自己约定取值，与 {@code nxi_role} 里的角色编码不是同一套词表；
     * 而且它在 {@code appId == null} 时直接返回空集合，撑不起内置控制台客户端。</p>
     *
     * <p>与 {@code appPermissionCodesOf} 一样<b>不缓存</b>：调用方是令牌签发路径，
     * 要的是「每次发放或刷新令牌时都是最新的」，而
     * {@code nxi:authz:perm:{tenantId}:{subjectType}:{subjectId}} 这个键没有应用维度。</p>
     *
     * @param appId 应用命名空间；null 按平台档（{@code app_id = 0}）解释
     * @return 角色编码集合，取不到时返回空集合而不是抛异常
     */
    Set<String> appRoleCodesOf(Long tenantId, String subjectType, Long subjectId, Long appId);

    Optional<Long> findRoleId(Long tenantId, String roleCode);

    /** 授予角色（审批通过、同步导入等场景）。 */
    void grantRole(Long tenantId, String subjectType, Long subjectId, Long roleId,
                   java.time.LocalDateTime expireAt, String source, String operator);

    /** 撤销角色（访问审查、到期回收、离职清理等场景）。 */
    void revokeRole(Long tenantId, String subjectType, Long subjectId, Long roleId,
                    String reason, String operator);

    /** 是否存在互斥角色冲突（职责分离）。 */
    List<String> checkSeparationOfDuty(Long tenantId, String subjectType, Long subjectId, Long roleId);
}
