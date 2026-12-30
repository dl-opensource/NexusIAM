package com.nexusiam.auth.oidc;

import java.util.List;

/**
 * OIDC 授权链路上每一跳的名字，写进 {@code nxi_oidc_token_event.phase}。
 *
 * <p>为什么不是枚举：这一列的值同时是控制台筛选下拉的取值、审计明细里的字段，
 * 以及排障时人手敲进 SQL 的关键字。用字符串常量可以让三者字面一致，
 * 也让「加一跳」不需要动 DDL 或前端类型。词表本身由
 * {@link #ALL} 一处收口，控制台下拉从这里取，不允许各处自己抄一份。</p>
 *
 * <p>一次完整的授权码流程会依次留下：
 * {@code AUTHORIZE_REQUEST → CONSENT_PAGE_VIEWED → CONSENT_STATE_SAVED → CONSENT_GRANTED
 * → CODE_ISSUED → TOKEN_ISSUED}。<b>串起整条链路的是 {@code authorization_id}，不是 {@code trace_id}</b>：
 * 前几跳发生在浏览器的授权请求里、共用一个 {@code trace_id}，而换令牌是应用后端发起的
 * 另一次 HTTP 请求，{@code trace_id} 必然不同（除非客户端自己透传 {@code X-Trace-Id}）。
 * 这正是流水表两个索引都要建的原因——按授权看全程，按 trace 看单次请求。</p>
 */
public final class OidcTokenPhases {

    private OidcTokenPhases() {
    }

    // ---------------------------------------------------------------- 授权端点

    /**
     * 收到 {@code /oauth2/authorize} 请求且请求本身合法。
     *
     * <p>端点过滤器<b>只在失败时</b>记授权端点这一跳：成功的情况装饰器已经会记成
     * {@link #CONSENT_STATE_SAVED} 或 {@link #CODE_ISSUED}，两边都记只会把流水行数翻倍而信息量不变。
     * 这条常量留给同意页控制器记录「用户看到了同意页」这个语义不同的场合之外，
     * 也用于将来需要把「请求到达」与「授权服务器如何处置」分开留痕的场景。</p>
     */
    public static final String AUTHORIZE_REQUEST = "AUTHORIZE_REQUEST";

    /**
     * 授权端点返回了错误。
     *
     * <p><b>不能靠响应状态判定</b>：{@code OAuth2AuthorizationEndpointFilter} 对可重定向的错误一律
     * {@code sendRedirect} 回 {@code redirect_uri?error=…}，HTTP 状态是 302；只有无法重定向时
     * （缺 {@code redirect_uri}、或它没通过校验）才回 400。所以 3xx 时必须去 {@code Location} 里
     * 找 {@code error=}，光看状态码会把所有授权失败都记成成功。</p>
     */
    public static final String AUTHORIZE_FAILED = "AUTHORIZE_FAILED";

    /** 同意页渲染成功。同意页的八种错误页由 {@code OAuth2ConsentController} 自己记，见 {@link #CONSENT_DENIED}。 */
    public static final String CONSENT_PAGE_VIEWED = "CONSENT_PAGE_VIEWED";

    /**
     * SAS 为「需要用户同意」的请求存下了 state 票据，此时还没有授权码。
     *
     * <p>{@code OAuth2AuthorizationCodeRequestAuthenticationProvider} 有两次 save，
     * 只有 {@code getToken(OAuth2AuthorizationCode.class) == null} 的那一次是本跳。</p>
     */
    public static final String CONSENT_STATE_SAVED = "CONSENT_STATE_SAVED";

    /** 用户同意了某些 scope。由同意服务装饰器记录，带具体 scope 清单。 */
    public static final String CONSENT_GRANTED = "CONSENT_GRANTED";

    /** 用户拒绝同意，或同意页因参数不合法而拒绝渲染。 */
    public static final String CONSENT_DENIED = "CONSENT_DENIED";

    /** 用户（或管理员）撤回了对某个应用的授权同意。 */
    public static final String CONSENT_WITHDRAWN = "CONSENT_WITHDRAWN";

    // ---------------------------------------------------------------- 授权码

    public static final String CODE_ISSUED = "CODE_ISSUED";

    /** 同一个授权码被第二次拿去换令牌。SAS 作废它并抛 {@code invalid_grant}。 */
    public static final String CODE_REPLAY_REJECTED = "CODE_REPLAY_REJECTED";

    /**
     * {@code redirect_uri} 与签发时不一致：SAS 认为授权码已泄露，
     * 把该授权下的全部令牌一并作废，然后抛 {@code invalid_grant}。这是攻击信号，不是配置错误。
     */
    public static final String CODE_POISONED = "CODE_POISONED";

    // ---------------------------------------------------------------- 令牌端点

    public static final String TOKEN_ISSUED = "TOKEN_ISSUED";

    /**
     * 刷新令牌轮换。
     *
     * <p><b>旧 refresh token 轮换后立刻不可用</b>（已对 SAS 1.3.3 源码逐跳核实）：
     * {@code OAuth2Authorization.Builder.token()} 是按令牌<b>类</b>做 {@code put}，新的
     * {@code OAuth2RefreshToken} 覆盖 map 里旧的那一项；{@code JdbcOAuth2AuthorizationService}
     * 随之把 {@code oauth2_authorization.refresh_token_value} 更新成新值，而它的
     * {@code findByToken} 是<b>按值</b>查（{@code refresh_token_value = ?}）。于是旧值查不到授权，
     * {@code OAuth2RefreshTokenAuthenticationProvider} 直接抛 {@code invalid_grant}。
     * 被覆盖的只是旧令牌对象的 {@code invalidated} 元数据标记，<b>不是它的可用性</b>：
     * 把这两件事混为一谈会得出「被窃的 refresh token 可以一直用」的错误结论。</p>
     *
     * <p>因此刷新是「轮换」，不得记为吊销：记错会使台账把一条有效授权标成 REVOKED，
     * 进而使 {@code /userinfo} 拒绝一个刚签发的令牌。</p>
     *
     * <p><b>尚缺的是重放检测，不是轮换本身。</b>旧值被拒时 SAS 只返回一个笼统的
     * {@code invalid_grant}，与「已过期」「客户端输入错误」无法区分，因此得不到「令牌家族可能已泄露」
     * 的攻击信号，也没有连带吊销（OAuth 2.0 Security BCP 建议的机制）。补齐需要留存历史
     * refresh 哈希（台账只存当前值、{@code nxi_oidc_token_event} 没有哈希列），并且必须带一个
     * 宽限窗口：并行客户端共用一枚 refresh 时的正常竞态也会命中旧值，无差别吊销家族会使它们
     * 互相失效。</p>
     */
    public static final String TOKEN_REFRESHED = "TOKEN_REFRESHED";

    public static final String TOKEN_EXCHANGED = "TOKEN_EXCHANGED";

    /** 令牌端点返回了非 2xx。这一跳只有端点过滤器能看到——失败的请求什么都不持久化。 */
    public static final String TOKEN_REQUEST_FAILED = "TOKEN_REQUEST_FAILED";

    // ---------------------------------------------------------------- 设备码

    public static final String DEVICE_CODE_ISSUED = "DEVICE_CODE_ISSUED";

    public static final String USER_CODE_APPROVED = "USER_CODE_APPROVED";

    public static final String USER_CODE_DENIED = "USER_CODE_DENIED";

    /**
     * 设备码被消费掉、换出了访问令牌。
     *
     * <p>{@code user_code} 与 {@code device_code} 是在<b>签发 access token 的同一次 save 里</b>被作废的。
     * 阶段判定如果把「任何令牌被作废」都当成吊销，这里就会把一条刚成功的授权标成 REVOKED。</p>
     */
    public static final String DEVICE_CODE_CONSUMED = "DEVICE_CODE_CONSUMED";

    // ---------------------------------------------------------------- 内省与吊销

    /** RFC 7662 内省。SAS 内省时从不写库，因此这一跳只能由端点过滤器记录。 */
    public static final String INTROSPECTED = "INTROSPECTED";

    /** RFC 7009 吊销成功，或管理员在控制台吊销。 */
    public static final String REVOKED = "REVOKED";

    /**
     * 吊销请求指向一个查不到的令牌。
     *
     * <p>RFC 7009 要求这种情况也回 200，SAS 于是既不写库也不留痕。
     * 与真吊销的唯一区别就是本跳的 {@code authorization_id} 为空——
     * 仅凭 HTTP 状态码无法区分。</p>
     */
    public static final String REVOKE_UNKNOWN_TOKEN = "REVOKE_UNKNOWN_TOKEN";

    /** 客户端试图吊销另一个客户端名下的令牌。SAS 抛 {@code invalid_client}，同样不写库。 */
    public static final String REVOKE_DENIED_CROSS_CLIENT = "REVOKE_DENIED_CROSS_CLIENT";

    // ---------------------------------------------------------------- 其它

    /** {@code /userinfo} 因令牌已吊销而被拒。 */
    public static final String USERINFO_DENIED_REVOKED = "USERINFO_DENIED_REVOKED";

    /**
     * RP-Initiated Logout 成功。
     *
     * <p>{@code OidcLogoutAuthenticationProvider} 从不写库，装饰器看不见这一跳，
     * 因此与内省一样只能由端点过滤器在成功时也记一行——否则整条登出链路在流水里彻底消失。
     * 失败的情况落到 {@link #REQUEST_FAILED}：那时 {@code id_token_hint} 本身就没过校验，
     * 客户端与主体都无从归属，不值得占用一个专用跳。</p>
     */
    public static final String RP_LOGOUT = "RP_LOGOUT";

    /**
     * 其它协议端点返回了错误，且没有更贴切的阶段可用（例如设备码授权端点失败）。
     *
     * <p>本条用于避免静默丢弃：给出一个笼统标签优于让一次失败的协议交互
     * 在流水里完全消失，后者是排障时最关键的一条记录。</p>
     */
    public static final String REQUEST_FAILED = "REQUEST_FAILED";

    /**
     * 授权行被 SAS 删除。
     *
     * <p>唯一的触发者是用户拒绝同意时 {@code OAuth2AuthorizationConsentAuthenticationProvider} 的 remove。
     * 台账必须跟着置 {@code REMOVED}，否则会留下一行 {@code CODE_ISSUED} 指向一条已经不存在的授权。</p>
     */
    public static final String AUTHORIZATION_REMOVED = "AUTHORIZATION_REMOVED";

    /** 全部取值，控制台筛选下拉与 {@code /filters} 端点都从这里取，不允许另抄一份。 */
    public static final List<String> ALL = List.of(
            AUTHORIZE_REQUEST, AUTHORIZE_FAILED, CONSENT_PAGE_VIEWED, CONSENT_STATE_SAVED, CONSENT_GRANTED,
            CONSENT_DENIED, CONSENT_WITHDRAWN,
            CODE_ISSUED, CODE_REPLAY_REJECTED, CODE_POISONED,
            TOKEN_ISSUED, TOKEN_REFRESHED, TOKEN_EXCHANGED, TOKEN_REQUEST_FAILED,
            DEVICE_CODE_ISSUED, USER_CODE_APPROVED, USER_CODE_DENIED, DEVICE_CODE_CONSUMED,
            INTROSPECTED, REVOKED, REVOKE_UNKNOWN_TOKEN, REVOKE_DENIED_CROSS_CLIENT,
            USERINFO_DENIED_REVOKED, RP_LOGOUT, REQUEST_FAILED, AUTHORIZATION_REMOVED);

    /** 失败与拒绝类的跳，控制台默认用醒目的样式渲染。 */
    public static final List<String> FAILURES = List.of(
            AUTHORIZE_FAILED, CONSENT_DENIED, CODE_REPLAY_REJECTED, CODE_POISONED, TOKEN_REQUEST_FAILED,
            USER_CODE_DENIED, REVOKE_UNKNOWN_TOKEN, REVOKE_DENIED_CROSS_CLIENT,
            USERINFO_DENIED_REVOKED, REQUEST_FAILED, AUTHORIZATION_REMOVED);

    public static boolean isFailure(String phase) {
        return phase != null && FAILURES.contains(phase);
    }
}
