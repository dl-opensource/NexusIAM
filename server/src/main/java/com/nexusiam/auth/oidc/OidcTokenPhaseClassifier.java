package com.nexusiam.auth.oidc;

import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2DeviceCode;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2UserCode;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;

import java.time.LocalDateTime;

/**
 * 「SAS 刚存下的这个 {@code OAuth2Authorization} 到底代表链路上的哪一跳」——纯函数推导。
 *
 * <p>为什么需要一个推导器：装饰器看到的只是一个光秃秃的 {@code save(authorization)}，没有任何理由码。
 * 而 SAS 1.3.3 里<b>只有一个</b>作废标志位 {@code metadata.token.invalidated}——授权码被消费、
 * {@code redirect_uri} 不匹配触发的自我保护、设备码被核销、客户端调 RFC 7009 吊销，落到的都是同一个 true。
 * 想区分它们，只能把「端点 + 请求里的 grant_type + 授权对象此刻的形状」三者放在一起判。</p>
 *
 * <p><b>这里最重要的一条规则，是分支的先后顺序。</b>设备码流程在<b>签发 access token 的同一次 save 里</b>
 * 就把 {@code user_code} 与 {@code device_code} 作废了（{@code OAuth2DeviceCodeAuthenticationProvider}、
 * {@code OAuth2DeviceVerificationAuthenticationProvider}、{@code OAuth2DeviceAuthorizationConsentAuthenticationProvider}
 * 都引用了那个标志位）。如果规则写成「任何先前活跃的令牌被作废 ⇒ 已吊销」，设备码流程会在签发成功的
 * 同一毫秒把台账标成 REVOKED，{@code /userinfo} 随即拒绝一个刚签出来的活令牌。
 * 所以<b>「存在未作废的 access token」这一支必须排在所有作废判定之前</b>——它一旦命中就是签发，
 * 同一次 save 里其它令牌被作废只是核销，与吊销无关。</p>
 *
 * <p>本类刻意不碰数据库、不碰 Spring 上下文，全部是静态纯函数，
 * 好让 {@code OidcTokenPhaseTest} 用 fluent builder 造出真实授权对象后穷举每一种形状。
 * 房屋先例：{@code SecurityConfig.releasesStandard} 也是为了让同包测试够得着才做成包可见静态方法。</p>
 */
public final class OidcTokenPhaseClassifier {

    private OidcTokenPhaseClassifier() {
    }

    // ------------------------------------------------------------------ 端点路径

    /**
     * 与 {@code SecurityConfig.authorizationServerSettings()} 里的路径一一对应。
     * 那里改了而这里没改，后果是某几跳不再被识别，因此两边必须同步。
     */
    public static final String ENDPOINT_AUTHORIZE = "/oauth2/authorize";
    public static final String ENDPOINT_TOKEN = "/oauth2/token";
    public static final String ENDPOINT_INTROSPECT = "/oauth2/introspect";
    public static final String ENDPOINT_REVOKE = "/oauth2/revoke";
    public static final String ENDPOINT_DEVICE_AUTHORIZATION = "/oauth2/device_authorization";
    public static final String ENDPOINT_DEVICE_VERIFICATION = "/oauth2/device_verification";
    public static final String ENDPOINT_CONSENT = "/oauth2/consent";
    public static final String ENDPOINT_USERINFO = "/userinfo";
    /**
     * RP-Initiated Logout。<b>它是启用的</b>：{@code OidcConfigurer} 的构造器无条件注册了
     * {@code OidcLogoutEndpointConfigurer}，发现文档也一直宣告着 {@code end_session_endpoint}，
     * 不需要（也没有）在 {@code authorizationServerSettings()} 里显式声明。
     * 响应处理器换成了 {@link OidcLogoutResponseHandler}，理由见那个类。
     */
    public static final String ENDPOINT_OIDC_LOGOUT = "/connect/logout";

    // ------------------------------------------------------------------ grant_type 字面值

    static final String GRANT_AUTHORIZATION_CODE = "authorization_code";
    static final String GRANT_REFRESH_TOKEN = "refresh_token";
    static final String GRANT_CLIENT_CREDENTIALS = "client_credentials";
    static final String GRANT_DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code";
    static final String GRANT_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";

    /**
     * 一次 {@code save} / {@code remove} 的推导结果。
     *
     * @param phase            链路流水里记哪一跳，取值见 {@link OidcTokenPhases}
     * @param result           SUCCESS / FAILURE / DENIED
     * @param status           台账状态；<b>null 表示「不要动它」</b>——很多跳只是中间态，
     *                         强行写状态会把一条活授权标错
     * @param revokeSource     取值见 {@link OidcRevokeSource}；null 表示这一跳与吊销无关
     * @param refreshIncrement 台账 {@code refresh_count} 的增量，0 或 1
     * @param tokenIssued      这一跳是否签出了访问令牌。驱动 {@code token.issued} 的审计与事件发布，
     *                         <b>与 phase 解耦</b>：设备码核销那一跳的 phase 是 DEVICE_CODE_CONSUMED，
     *                         但它确实签出了令牌
     * @param codeConsumed     授权码是否在这一跳被消费，驱动台账的 {@code code_consumed_at}
     */
    public record SaveOutcome(String phase, String result, String status, String revokeSource,
                              int refreshIncrement, boolean tokenIssued, boolean codeConsumed) {

        static SaveOutcome of(String phase, String status) {
            return new SaveOutcome(phase, AuditResults.SUCCESS, status, null, 0, false, false);
        }
    }

    /** 与 {@code AuditResult} 同词表，但这里用字面量避免把一个纯函数耦合到审计枚举上。 */
    static final class AuditResults {
        static final String SUCCESS = "SUCCESS";
        static final String FAILURE = "FAILURE";
        static final String DENIED = "DENIED";

        private AuditResults() {
        }
    }

    /**
     * 推导一次 {@code save}。
     *
     * @param authorization        SAS 刚刚存下的授权对象
     * @param previouslyIssuedAt   台账里已有的 {@code token_issued_at}；null 表示这是第一次签出令牌。
     *                             用作 {@code grant_type} 请求参数缺失时的刷新兜底判据
     * @param endpoint             请求路径，可为 null（非 HTTP 线程）
     * @param requestGrantType     请求表单里的 {@code grant_type}，可为 null。<b>这是区分刷新的首选判据</b>：
     *                             SAS 刷新时走 {@code OAuth2Authorization.from(authorization)}，
     *                             对象上的 {@code authorizationGrantType} 仍是最初那一个
     * @param explicitRevokeSource 非空表示这次 save 是<b>我方主动吊销</b>（取值见 {@link OidcRevokeSource}），
     *                             由 {@link OidcRevocationScope} 在管控服务的线程上传进来。
     *                             必须最先判：管控服务是「先写台账、再调 save」，装饰器随后到达时
     *                             请求路径是 {@code /api/v1/oidc-tokens/…} 而不是 {@code /oauth2/revoke}，
     *                             而对象形状（access token 被作废、没有新的签出来）与毒码保护<b>一模一样</b>，
     *                             仅凭形状无法区分
     */
    public static SaveOutcome classifySave(OAuth2Authorization authorization, LocalDateTime previouslyIssuedAt,
                                           String endpoint, String requestGrantType,
                                           String explicitRevokeSource) {
        if (explicitRevokeSource != null) {
            return new SaveOutcome(OidcTokenPhases.REVOKED, AuditResults.SUCCESS,
                    OidcTokenStatus.REVOKED, explicitRevokeSource, 0, false, false);
        }
        if (authorization == null) {
            return SaveOutcome.of(OidcTokenPhases.AUTHORIZATION_REMOVED, null);
        }
        OAuth2Authorization.Token<OAuth2AuthorizationCode> code =
                authorization.getToken(OAuth2AuthorizationCode.class);
        OAuth2Authorization.Token<OAuth2AccessToken> access = authorization.getAccessToken();
        OAuth2Authorization.Token<OAuth2RefreshToken> refresh = authorization.getRefreshToken();
        OAuth2Authorization.Token<OAuth2DeviceCode> deviceCode = authorization.getToken(OAuth2DeviceCode.class);
        OAuth2Authorization.Token<OAuth2UserCode> userCode = authorization.getToken(OAuth2UserCode.class);

        boolean accessLive = access != null && !access.isInvalidated();
        boolean codeGone = code != null && code.isInvalidated();
        String grantType = firstNonBlank(requestGrantType,
                authorization.getAuthorizationGrantType() == null
                        ? null : authorization.getAuthorizationGrantType().getValue());

        // ---- 1) RFC 7009：端点本身就是理由，不需要看令牌形状。
        //         这一支放在最前面，是因为吊销 access token 之后对象形状与「毒码保护」一模一样，
        //         只有端点能把两者分开。
        if (isRevoke(endpoint)) {
            return new SaveOutcome(OidcTokenPhases.REVOKED, AuditResults.SUCCESS,
                    OidcTokenStatus.REVOKED, OidcRevokeSource.RFC7009, 0, false, false);
        }

        // ---- 2) 存在未作废的 access token ⇒ 这一跳一定签出了令牌。
        //         必须排在所有作废判定之前，理由见类注释：设备码流程在同一次 save 里
        //         既签出 access token 又作废 user_code / device_code。
        if (accessLive) {
            if (GRANT_TOKEN_EXCHANGE.equals(grantType)) {
                return issued(OidcTokenPhases.TOKEN_EXCHANGED, codeGone);
            }
            if (GRANT_DEVICE_CODE.equals(grantType)) {
                return issued(OidcTokenPhases.DEVICE_CODE_CONSUMED, true);
            }
            if (GRANT_REFRESH_TOKEN.equals(grantType) || previouslyIssuedAt != null) {
                // 刷新是「轮换」不是「吊销」：SAS 在 reuseRefreshTokens=false 时只是把新 refresh token
                // 放进 tokens map 覆盖旧项，从不作废旧的那一个。记错会使台账把一条有效授权标成 REVOKED。
                return new SaveOutcome(OidcTokenPhases.TOKEN_REFRESHED, AuditResults.SUCCESS,
                        OidcTokenStatus.ACTIVE, null, 1, true, false);
            }
            return issued(OidcTokenPhases.TOKEN_ISSUED, codeGone);
        }

        // ---- 3) 没有活的 access token，但有一个被作废了 ⇒ SAS 的自我保护。
        //         redirect_uri 不匹配时 SAS 认为授权码已泄露，会把该授权下全部令牌一并作废再抛 invalid_grant。
        //         状态确实该记 REVOKED（introspection 也会报 inactive），但来源是 PROVIDER_DEFENSE，
        //         按既定策略不参与 /userinfo 拦截——判定万一出错，最坏是展示层标签不准，不会误杀活令牌。
        boolean accessGone = access != null && access.isInvalidated();
        boolean refreshGone = refresh != null && refresh.isInvalidated();
        if (accessGone || refreshGone) {
            return new SaveOutcome(OidcTokenPhases.CODE_POISONED, AuditResults.FAILURE,
                    OidcTokenStatus.REVOKED, OidcRevokeSource.PROVIDER_DEFENSE, 0, false, true);
        }

        // ---- 4) 只有授权码被作废、且从没签出过令牌 ⇒ 授权码重放。
        if (codeGone) {
            return new SaveOutcome(OidcTokenPhases.CODE_REPLAY_REJECTED, AuditResults.DENIED,
                    null, OidcRevokeSource.PROVIDER_DEFENSE, 0, false, true);
        }

        // ---- 5) 设备码流程的中间态。同样不能算吊销：这里作废的是 user_code / device_code，
        //         不是 access / refresh token。
        if (deviceCode != null || userCode != null) {
            boolean userCodeGone = userCode != null && userCode.isInvalidated();
            boolean deviceCodeGone = deviceCode != null && deviceCode.isInvalidated();
            if (userCodeGone && deviceCodeGone) {
                return new SaveOutcome(OidcTokenPhases.USER_CODE_DENIED, AuditResults.DENIED,
                        null, OidcRevokeSource.PROVIDER_DEFENSE, 0, false, false);
            }
            if (userCodeGone) {
                return SaveOutcome.of(OidcTokenPhases.USER_CODE_APPROVED, null);
            }
            return SaveOutcome.of(OidcTokenPhases.DEVICE_CODE_ISSUED, OidcTokenStatus.PENDING_CONSENT);
        }

        // ---- 6) 授权码已签发、还没被拿去换令牌。
        if (code != null) {
            return SaveOutcome.of(OidcTokenPhases.CODE_ISSUED, OidcTokenStatus.CODE_ISSUED);
        }

        // ---- 7) 什么都没有 ⇒ SAS 只为「需要用户同意」的请求存下了 state 票据。
        //         OAuth2AuthorizationCodeRequestAuthenticationProvider 有两次 save，
        //         只有 getToken(OAuth2AuthorizationCode.class) == null 的那一次是本跳。
        return SaveOutcome.of(OidcTokenPhases.CONSENT_STATE_SAVED, OidcTokenStatus.PENDING_CONSENT);
    }

    /**
     * 推导一次 {@code remove}。
     *
     * <p>唯一的触发者是用户拒绝同意时 {@code OAuth2AuthorizationConsentAuthenticationProvider} 的 remove。
     * 台账必须跟着置 {@code REMOVED}：留着一行 {@code CODE_ISSUED} 指向一条已经不存在的授权，
     * 管控页面上点吊销会 {@code findById} 拿到 null。</p>
     */
    public static SaveOutcome classifyRemove(String endpoint) {
        if (isDeviceVerification(endpoint)) {
            return new SaveOutcome(OidcTokenPhases.USER_CODE_DENIED, AuditResults.DENIED,
                    OidcTokenStatus.REMOVED, OidcRevokeSource.PROVIDER_DEFENSE, 0, false, false);
        }
        return new SaveOutcome(OidcTokenPhases.AUTHORIZATION_REMOVED, AuditResults.DENIED,
                OidcTokenStatus.REMOVED, null, 0, false, false);
    }

    private static SaveOutcome issued(String phase, boolean codeConsumed) {
        return new SaveOutcome(phase, AuditResults.SUCCESS, OidcTokenStatus.ACTIVE, null, 0, true, codeConsumed);
    }

    /**
     * 端点判定一律用 {@code endsWith}：{@code request.getRequestURI()} 带上下文路径，
     * 用 {@code equals} 会在配了 {@code server.servlet.context-path} 的部署上全部失配。
     */
    static boolean isRevoke(String endpoint) {
        return matches(endpoint, ENDPOINT_REVOKE);
    }

    static boolean isDeviceVerification(String endpoint) {
        return matches(endpoint, ENDPOINT_DEVICE_VERIFICATION);
    }

    static boolean isIntrospect(String endpoint) {
        return matches(endpoint, ENDPOINT_INTROSPECT);
    }

    static boolean isUserinfo(String endpoint) {
        return matches(endpoint, ENDPOINT_USERINFO);
    }

    static boolean isAuthorize(String endpoint) {
        return matches(endpoint, ENDPOINT_AUTHORIZE);
    }

    public static boolean isToken(String endpoint) {
        return matches(endpoint, ENDPOINT_TOKEN);
    }

    static boolean isLogout(String endpoint) {
        return matches(endpoint, ENDPOINT_OIDC_LOGOUT);
    }

    static boolean isKnownEndpoint(String endpoint) {
        return matches(endpoint, ENDPOINT_AUTHORIZE) || matches(endpoint, ENDPOINT_TOKEN)
                || matches(endpoint, ENDPOINT_INTROSPECT) || matches(endpoint, ENDPOINT_REVOKE)
                || matches(endpoint, ENDPOINT_DEVICE_AUTHORIZATION) || matches(endpoint, ENDPOINT_DEVICE_VERIFICATION)
                || matches(endpoint, ENDPOINT_CONSENT) || matches(endpoint, ENDPOINT_USERINFO)
                || matches(endpoint, ENDPOINT_OIDC_LOGOUT);
    }

    private static boolean matches(String endpoint, String suffix) {
        return endpoint != null && endpoint.endsWith(suffix);
    }

    private static String firstNonBlank(String preferred, String fallback) {
        return preferred != null && !preferred.isBlank() ? preferred : fallback;
    }

    /** 供 {@code OidcTokenRecordService} 取 id_token 用，避免把 SAS 的类型细节散到各处。 */
    static OAuth2Authorization.Token<OidcIdToken> idTokenOf(OAuth2Authorization authorization) {
        return authorization == null ? null : authorization.getToken(OidcIdToken.class);
    }
}
