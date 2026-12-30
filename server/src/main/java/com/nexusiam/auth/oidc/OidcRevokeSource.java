package com.nexusiam.auth.oidc;

import java.util.List;

/**
 * 「这条授权为什么不再有效」的来源，写进 {@code nxi_oidc_token_record.revoke_source}。
 *
 * <p>这一列是 {@code /userinfo} 拦截判定的<b>权威</b>：SAS 只有一个
 * {@code metadata.token.invalidated} 标志位，授权码被消费、{@code redirect_uri} 不匹配触发的自我保护、
 * 设备码被核销、管理员吊销，落到的都是同一个 true。阶段推导仍可能出错，
 * 而一旦把「SAS 自我保护」误判为「管理员吊销」，{@code /userinfo} 会拒绝一个刚签发的有效令牌。
 * 因此这里把两类彻底分开：只有 {@link #ENFORCING} 里的来源参与拦截，
 * {@link #PROVIDER_DEFENSE} 一律不参与，最坏情况只是展示层标签不准，不会误拒令牌。</p>
 */
public final class OidcRevokeSource {

    private OidcRevokeSource() {
    }

    /** 管理员在控制台「令牌与授权」页手工吊销。 */
    public static final String CONSOLE = "CONSOLE";

    /** 应用自己调 RFC 7009 {@code /oauth2/revoke}。 */
    public static final String RFC7009 = "RFC7009";

    /**
     * 会话处置联动：管理员强制下线、按用户批量下线、告警自动处置
     * （{@code ACTION_TERMINATE_SESSION} / {@code ACTION_REQUIRE_MFA}）。
     *
     * <p>用户自助登出<b>不</b>走这一条：控制台自身就是一个 OIDC 客户端（{@code nexusiam-console}，PKCE），
     * 自助登出联动会一并吊销它自己的令牌，且对只需退出某一个应用的用户而言范围过大。</p>
     */
    public static final String SESSION_LINKED = "SESSION_LINKED";

    /** 账号被停用或离职。 */
    public static final String USER_DISABLED = "USER_DISABLED";

    /** 用户本人或管理员撤回了授权同意，连带吊销该应用名下的活令牌。 */
    public static final String CONSENT_WITHDRAWN = "CONSENT_WITHDRAWN";

    /**
     * 应用被删除。
     *
     * <p>{@code OidcClientRegistrar.remove} 是用 {@code jdbcTemplate} 硬删三张 SAS 表的，
     * <b>完全绕过装饰器</b>。不在删除前补一次台账同步，就会留下大量 {@code status=ACTIVE} 的失效行：
     * 管控页面仍列出它们、{@code /userinfo} 继续放行它们。</p>
     */
    public static final String APP_DELETED = "APP_DELETED";

    /**
     * SAS 的自我保护：授权码重放、{@code redirect_uri} 不匹配、设备码同意被拒。
     *
     * <p>这一类<b>不参与</b> {@code /userinfo} 拦截。它们是真实的安全信号（尤其授权码重放与毒码），
     * 该进审计、该在页面上醒目展示，但不该被当成一次管理员吊销来执行。</p>
     */
    public static final String PROVIDER_DEFENSE = "PROVIDER_DEFENSE";

    /** 参与 {@code /userinfo} 拦截的来源。 */
    public static final List<String> ENFORCING = List.of(
            CONSOLE, RFC7009, SESSION_LINKED, USER_DISABLED, CONSENT_WITHDRAWN, APP_DELETED);

    public static final List<String> ALL = List.of(
            CONSOLE, RFC7009, SESSION_LINKED, USER_DISABLED, CONSENT_WITHDRAWN,
            APP_DELETED, PROVIDER_DEFENSE);

    /**
     * 这个来源是否让 {@code /userinfo} 拒绝该令牌。
     *
     * <p>{@code null} 返回 false：还没被吊销的行自然不拦。</p>
     */
    public static boolean enforcesUserinfoDenial(String source) {
        return source != null && ENFORCING.contains(source);
    }
}
