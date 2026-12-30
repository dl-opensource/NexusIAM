package com.nexusiam.identity.spi;

import com.nexusiam.identity.principal.UserPrincipal;

import java.util.List;
import java.util.Optional;

/**
 * 用户目录端口。协议层、授权层、会话层通过此端口读取身份信息，
 * 不直接依赖身份模块的实现，保证模块间单向依赖。
 */
public interface UserDirectoryPort {

    Optional<UserPrincipal> findById(Long tenantId, Long userId);

    /**
     * 按 {@code nxi_user.uuid} 查主体，走 {@code uk_user_uuid} 唯一索引。
     *
     * <p>uuid 是系统生成的对外主体标识（不可复用、不随改名变化），因此这一档是入站同步里
     * 唯一不会认错人的匹配键；OIDC {@code sub} 取 uuid 档时的惰性补查也走这里。</p>
     */
    Optional<UserPrincipal> findByUuid(Long tenantId, String uuid);

    /** 支持用户名 / 邮箱 / 手机号三种登录标识。 */
    Optional<UserPrincipal> findByLoginId(Long tenantId, String loginId);

    Optional<UserPrincipal> findByUsername(Long tenantId, String username);

    Optional<UserPrincipal> findByEmail(Long tenantId, String email);

    Optional<UserPrincipal> findByMobile(Long tenantId, String mobile);

    /** 加载口令哈希（含算法标识），仅在认证时使用。 */
    default Optional<String> findPasswordHash(Long tenantId, Long userId) {
        return findPasswordCredential(tenantId, userId).map(PasswordCredential::secret);
    }

    /**
     * 加载口令凭据的哈希、算法与外部盐，仅在认证时使用。
     *
     * <p>比 {@link #findPasswordHash} 多带两列是因为存量算法（md5-user-salt / sha256-salt /
     * pbkdf2-salt 等）的哈希本身不带算法前缀，盐也在独立的列上；仅有哈希串无法确定校验方式。
     * 迁入的账号依赖这两列才能使用原口令登录，随后被透明重算为当前首选算法。</p>
     */
    Optional<PasswordCredential> findPasswordCredential(Long tenantId, Long userId);

    /** nxi_credential 的 secret / algorithm / salt 三列，算法与盐可能为空（自有算法自带前缀）。 */
    record PasswordCredential(String secret, String algorithm, String salt) {
    }

    /** 构建带完整角色/权限/组的主体，用于签发令牌与授权决策。 */
    UserPrincipal loadFullPrincipal(Long tenantId, Long userId);

    List<Long> listOrgIdsOfUser(Long userId);

    List<String> listRoleCodes(Long tenantId, Long userId);

    List<String> listPermissionCodes(Long tenantId, Long userId);

    List<String> listGroupCodes(Long tenantId, Long userId);

    /**
     * 用户的组织链（自下而上），用于按组织范围授权与审批人推导。
     * 租户取自当前上下文：调用方只递组织 id，实现负责把它限定在本租户内。
     */
    List<Long> listOrgAncestors(Long orgId);

    /** 组织的负责人，用于审批流中的 ORG_LEADER 节点。 */
    Optional<Long> findOrgLeader(Long orgId);
}
