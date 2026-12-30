package com.nexusiam.auth.oidc;

import java.util.List;

/**
 * 令牌台账 {@code nxi_oidc_token_record.status} 的取值。
 *
 * <p>这是治理视角的状态，<b>不是</b> SAS 的 {@code metadata.token.invalidated}。
 * 两者不能划等号：授权码被消费、{@code user_code} 被核销，在 SAS 那边同样是「invalidated」，
 * 但授权本身仍有效。混为一谈会使刚签发的令牌立即被 {@code /userinfo} 拒绝。</p>
 *
 * <p>{@link #REVOKED} 与 {@link #REMOVED} 是终态，台账合并时不允许从终态退回 {@link #ACTIVE}：
 * 管理员先吊销、SAS 随后又发生一次 save 时，退回等于撤销该吊销记录。</p>
 */
public final class OidcTokenStatus {

    private OidcTokenStatus() {
    }

    /** SAS 只存下了同意态票据（{@code state}），用户还没在同意页上点确认。 */
    public static final String PENDING_CONSENT = "PENDING_CONSENT";

    /** 授权码已签发，还没被拿去换令牌。 */
    public static final String CODE_ISSUED = "CODE_ISSUED";

    /** 至少有一个访问令牌在有效期内且未被吊销。 */
    public static final String ACTIVE = "ACTIVE";

    /** 被吊销。是否拦 {@code /userinfo} 还要看 {@link OidcRevokeSource#enforcesUserinfoDenial}。 */
    public static final String REVOKED = "REVOKED";

    /** SAS 那边的授权行已被删除（用户拒绝同意）。台账留着是为了链路完整，但它不再对应任何活令牌。 */
    public static final String REMOVED = "REMOVED";

    /** 全部令牌自然过期。由清理任务或读取时惰性判定，不是吊销。 */
    public static final String EXPIRED = "EXPIRED";

    /** 终态：不允许再被合并回 ACTIVE。 */
    public static final List<String> TERMINAL = List.of(REVOKED, REMOVED);

    public static boolean isTerminal(String status) {
        return status != null && TERMINAL.contains(status);
    }

    /** 管控页面上「还能吊销」的行。 */
    public static boolean isLive(String status) {
        return ACTIVE.equals(status) || CODE_ISSUED.equals(status) || PENDING_CONSENT.equals(status);
    }

    public static final List<String> ALL = List.of(
            PENDING_CONSENT, CODE_ISSUED, ACTIVE, REVOKED, REMOVED, EXPIRED);
}
