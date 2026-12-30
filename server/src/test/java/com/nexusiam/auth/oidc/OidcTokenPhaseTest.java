package com.nexusiam.auth.oidc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2DeviceCode;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.core.OAuth2UserCode;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 阶段推导的穷举（纯函数，不起 Spring、不连库、不 mock SAS 对象——用 fluent builder 造真的）。
 *
 * <p><b>这是本批最关键的一个测试类。</b>装饰器看到的只是一个光秃秃的 {@code save(authorization)}，
 * 没有任何理由码，而 SAS 1.3.3 里<b>只有一个</b>作废标志位
 * {@code metadata.token.invalidated}——授权码被消费、{@code redirect_uri} 不匹配触发的自我保护、
 * 设备码被核销、客户端调 RFC 7009 吊销，落到的都是同一个 true。想区分它们只能靠推导，
 * 而推导错一次的后果不是「标签不好看」：</p>
 *
 * <p><b>设备码流程会在签发 access token 的同一次 save 里就把 user_code 与 device_code 作废。</b>
 * 如果规则写成「任何先前活跃的令牌被作废 ⇒ 已吊销」，台账会在签发成功的同一毫秒被标成 REVOKED，
 * {@code /userinfo} 随即拒绝一个刚签出来的活令牌——用户走完设备码登录，随即被告知令牌无效。
 * 所以「存在未作废的 access token」这一支必须排在所有作废判定之前，
 * {@link #deviceCodeConsumptionIsIssuanceNotRevocation} 就是钉这一条的。</p>
 *
 * <p>另一半是 {@code revoke_source} 的分工：从令牌形状推导出来的
 * {@link OidcRevokeSource#PROVIDER_DEFENSE} <b>不参与</b> {@code /userinfo} 拦截，
 * 只有本项目自己代码显式写下的那六种参与。这样即使推导在某个没想到的形状上出错，
 * 最坏也只是展示层标签不准，不会误杀活令牌。</p>
 */
class OidcTokenPhaseTest {

    private static final String AUTHORIZE = "/oauth2/authorize";
    private static final String TOKEN = "/oauth2/token";
    private static final String REVOKE = "/oauth2/revoke";
    private static final String DEVICE_AUTHORIZATION = "/oauth2/device_authorization";
    private static final String DEVICE_VERIFICATION = "/oauth2/device_verification";
    private static final String CONSOLE_REVOKE = "/api/v1/oidc-tokens/7/revoke";

    private static final String GRANT_CODE = "authorization_code";
    private static final String GRANT_REFRESH = "refresh_token";
    private static final String GRANT_CLIENT_CREDENTIALS = "client_credentials";
    private static final String GRANT_DEVICE = "urn:ietf:params:oauth:grant-type:device_code";
    private static final String GRANT_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";

    private static final Instant ISSUED = Instant.parse("2026-09-17T02:00:00Z");
    private static final Instant EXPIRES = Instant.parse("2026-09-17T03:00:00Z");

    // ============================== 授权端点 ==============================

    @Test
    @DisplayName("只有同意态票据、还没有授权码：既不是签发也不是失败")
    void consentStateSaveIsNotACodeIssuance() {
        OidcTokenPhaseClassifier.SaveOutcome outcome = classify(fixture().build(), null, AUTHORIZE, null);

        assertEquals(OidcTokenPhases.CONSENT_STATE_SAVED, outcome.phase());
        assertEquals(OidcTokenStatus.PENDING_CONSENT, outcome.status());
        assertFalse(outcome.tokenIssued(), "同意态那一跳没有签出任何令牌，不能触发 token.issued 审计");
    }

    @Test
    @DisplayName("授权码已签发、还没被拿去换令牌")
    void codeIssuanceIsRecognised() {
        OidcTokenPhaseClassifier.SaveOutcome outcome =
                classify(fixture().code(true).build(), null, AUTHORIZE, null);

        assertEquals(OidcTokenPhases.CODE_ISSUED, outcome.phase());
        assertEquals(OidcTokenStatus.CODE_ISSUED, outcome.status());
        assertFalse(outcome.tokenIssued());
        assertFalse(outcome.codeConsumed());
    }

    // ============================== 令牌端点 ==============================

    @Test
    @DisplayName("授权码换令牌：码被消费、访问令牌签出")
    void tokenIssuanceAfterCodeConsumption() {
        OidcTokenPhaseClassifier.SaveOutcome outcome = classify(
                fixture().code(false).access(true).refresh().build(), null, TOKEN, GRANT_CODE);

        assertEquals(OidcTokenPhases.TOKEN_ISSUED, outcome.phase());
        assertEquals(OidcTokenStatus.ACTIVE, outcome.status());
        assertTrue(outcome.tokenIssued());
        assertTrue(outcome.codeConsumed(), "台账的 code_consumed_at 靠这个标志落笔");
        assertEquals(0, outcome.refreshIncrement());
        assertNull(outcome.revokeSource());
    }

    @Test
    @DisplayName("刷新是轮换，不是吊销——这是台账最容易标错的一种 save")
    void refreshIsRotationNotRevocation() {
        // SAS 在 reuseRefreshTokens=false 时只是将新 refresh token 放入 tokens map 覆盖旧值，
        // 从不作废旧的那一个；而对象形状与「刚签出令牌」几乎一样，只能靠 grant_type 分开
        OidcTokenPhaseClassifier.SaveOutcome outcome =
                classify(fixture().access(true).refresh().build(), null, TOKEN, GRANT_REFRESH);

        assertEquals(OidcTokenPhases.TOKEN_REFRESHED, outcome.phase());
        assertEquals(OidcTokenStatus.ACTIVE, outcome.status());
        assertEquals(1, outcome.refreshIncrement(), "refresh_count 必须 +1");
        assertNotEquals(OidcTokenStatus.REVOKED, outcome.status(), "刷新被标成吊销会让 /userinfo 拒绝活令牌");
        assertNull(outcome.revokeSource());
    }

    @Test
    @DisplayName("grant_type 参数缺失时，靠台账里已有的签发时间兜底判定刷新")
    void refreshIsDetectedWithoutTheGrantTypeParameter() {
        // SAS 刷新走 OAuth2Authorization.from(authorization)，对象上的 authorizationGrantType
        // 仍是最初那一个，所以「对象里的 grant_type」永远指望不上，必须另有兜底
        OidcTokenPhaseClassifier.SaveOutcome outcome = classify(
                fixture().access(true).refresh().build(), LocalDateTime.now().minusHours(1), TOKEN, null);

        assertEquals(OidcTokenPhases.TOKEN_REFRESHED, outcome.phase());
        assertEquals(1, outcome.refreshIncrement());
    }

    @Test
    @DisplayName("client_credentials：没有授权码也没有刷新令牌")
    void clientCredentialsIssuance() {
        OidcTokenPhaseClassifier.SaveOutcome outcome = classify(
                fixture().grant(AuthorizationGrantType.CLIENT_CREDENTIALS).access(true).build(),
                null, TOKEN, GRANT_CLIENT_CREDENTIALS);

        assertEquals(OidcTokenPhases.TOKEN_ISSUED, outcome.phase());
        assertEquals(OidcTokenStatus.ACTIVE, outcome.status());
        assertTrue(outcome.tokenIssued());
        assertFalse(outcome.codeConsumed());
    }

    @Test
    @DisplayName("令牌交换单独一跳，不与普通签发混淆")
    void tokenExchangeGetsItsOwnPhase() {
        OidcTokenPhaseClassifier.SaveOutcome outcome =
                classify(fixture().access(true).build(), null, TOKEN, GRANT_EXCHANGE);

        assertEquals(OidcTokenPhases.TOKEN_EXCHANGED, outcome.phase());
        assertTrue(outcome.tokenIssued(), "换出来的也是访问令牌，该进 token.issued 的判定");
    }

    @Test
    @DisplayName("令牌端点上的失败请求根本不写库，只有端点过滤器能看见——这里确认推导不越权")
    void tokenEndpointFailureIsNotClassifiedAsIssuance() {
        // 失败的 save 只会是「码被作废、没有新令牌」这一种形状
        OidcTokenPhaseClassifier.SaveOutcome outcome =
                classify(fixture().code(false).build(), null, TOKEN, GRANT_CODE);

        assertEquals(OidcTokenPhases.CODE_REPLAY_REJECTED, outcome.phase());
        assertFalse(outcome.tokenIssued());
    }

    // ============================== RFC 7009 ==============================

    @Test
    @DisplayName("RFC 7009 吊销：端点本身就是理由，排在形状判定之前")
    void rfc7009RevocationIsIdentifiedByTheEndpoint() {
        // 吊销 access token 之后的对象形状与「毒码保护」一模一样，只有端点能把两者分开
        OidcTokenPhaseClassifier.SaveOutcome outcome = classify(
                fixture().code(false).access(false).refresh().build(), null, REVOKE, null);

        assertEquals(OidcTokenPhases.REVOKED, outcome.phase());
        assertEquals(OidcTokenStatus.REVOKED, outcome.status());
        assertEquals(OidcRevokeSource.RFC7009, outcome.revokeSource());
        assertTrue(OidcRevokeSource.enforcesUserinfoDenial(outcome.revokeSource()));
    }

    // ============================== 设备码流程 ==============================

    @Test
    @DisplayName("设备码授权：device_code 与 user_code 都还活着")
    void deviceCodeIssuance() {
        OidcTokenPhaseClassifier.SaveOutcome outcome = classify(
                fixture().deviceCode(true).userCode(true).build(), null, DEVICE_AUTHORIZATION, null);

        assertEquals(OidcTokenPhases.DEVICE_CODE_ISSUED, outcome.phase());
        assertEquals(OidcTokenStatus.PENDING_CONSENT, outcome.status());
        assertFalse(outcome.tokenIssued());
    }

    @Test
    @DisplayName("用户在设备上确认：user_code 被核销，device_code 还活着，仍然不是吊销")
    void userCodeApprovalIsNotARevocation() {
        OidcTokenPhaseClassifier.SaveOutcome outcome = classify(
                fixture().deviceCode(true).userCode(false).build(), null, DEVICE_VERIFICATION, null);

        assertEquals(OidcTokenPhases.USER_CODE_APPROVED, outcome.phase());
        assertNull(outcome.status(), "中间态不该动台账状态");
        assertNull(outcome.revokeSource());
    }

    @Test
    @DisplayName("拒绝用户在设备上：两个码都作废，但台账状态不能变成 REVOKED")
    void userCodeDenialIsNotATokenRevocation() {
        OidcTokenPhaseClassifier.SaveOutcome outcome = classify(
                fixture().deviceCode(false).userCode(false).build(), null, DEVICE_VERIFICATION, null);

        assertEquals(OidcTokenPhases.USER_CODE_DENIED, outcome.phase());
        assertNull(outcome.status(), "从没签出过令牌，谈不上吊销令牌");
        assertEquals(OidcRevokeSource.PROVIDER_DEFENSE, outcome.revokeSource());
        assertFalse(OidcRevokeSource.enforcesUserinfoDenial(outcome.revokeSource()));
    }

    @Test
    @DisplayName("设备码换令牌：同一次 save 里既签出 access token 又作废两个码——必须是签发，不是吊销")
    void deviceCodeConsumptionIsIssuanceNotRevocation() {
        // 这一条断言的是本批最严重的缺陷：设备码流程在签发 access token 的同一次 save 里
        // 就把 user_code 与 device_code 作废了。规则若写成「任何先前活跃的令牌被作废 ⇒ REVOKED」，
        // 台账会在签发成功的同一毫秒被标成已吊销，/userinfo 随即拒绝一个刚签出来的活令牌
        OidcTokenPhaseClassifier.SaveOutcome outcome = classify(
                fixture().deviceCode(false).userCode(false).access(true).refresh().build(),
                null, TOKEN, GRANT_DEVICE);

        assertEquals(OidcTokenPhases.DEVICE_CODE_CONSUMED, outcome.phase());
        assertEquals(OidcTokenStatus.ACTIVE, outcome.status());
        assertNotEquals(OidcTokenStatus.REVOKED, outcome.status(), "刚签出的令牌绝不能被标成已吊销");
        assertTrue(outcome.tokenIssued(), "确实签出了访问令牌，该进 token.issued 的判定");
        assertNull(outcome.revokeSource(), "这一跳与吊销无关");
    }

    // ============================== SAS 自我保护 ==============================

    @Test
    @DisplayName("毒码保护：访问令牌被作废且没有新的签出，状态确实该是 REVOKED，但来源是自我保护")
    void poisonedCodeIsProviderDefense() {
        OidcTokenPhaseClassifier.SaveOutcome outcome = classify(
                fixture().code(false).access(false).refresh().build(), null, TOKEN, GRANT_CODE);

        assertEquals(OidcTokenPhases.CODE_POISONED, outcome.phase());
        assertEquals(OidcTokenStatus.REVOKED, outcome.status(),
                "SAS 确实把令牌全作废了，introspection 也会报 inactive，台账不能撒谎说还活着");
        assertEquals(OidcRevokeSource.PROVIDER_DEFENSE, outcome.revokeSource());
        // 从形状推导出来的判断不参与 /userinfo 拦截：推导万一出错，最坏是标签不准，不会误杀活令牌
        assertFalse(OidcRevokeSource.enforcesUserinfoDenial(outcome.revokeSource()),
                "PROVIDER_DEFENSE 一旦参与拦截，任何一次误判都会直接拒绝一个活令牌");
        assertFalse(outcome.tokenIssued());
    }

    @Test
    @DisplayName("授权码重放：码被作废但从没签出过令牌，台账状态不该动")
    void codeReplayDoesNotMarkTheLedgerRevoked() {
        OidcTokenPhaseClassifier.SaveOutcome outcome =
                classify(fixture().code(false).build(), null, TOKEN, GRANT_CODE);

        assertEquals(OidcTokenPhases.CODE_REPLAY_REJECTED, outcome.phase());
        assertNull(outcome.status(), "没有令牌可吊销，把状态改成 REVOKED 是在编造");
        assertEquals(OidcRevokeSource.PROVIDER_DEFENSE, outcome.revokeSource());
        assertTrue(outcome.codeConsumed());
    }

    // ============================== 主动吊销标记 ==============================

    @Test
    @DisplayName("管控服务先写台账再调 save：显式来源必须压过一切形状推导")
    void explicitRevokeSourceWinsOverShapeDerivation() {
        // 管控服务那次 save 的请求路径是 /api/v1/oidc-tokens/{id}/revoke，不是 /oauth2/revoke，
        // 而对象形状与毒码保护一模一样——没有这个标记就会被推导成 SAS 自我保护，
        // 一次管理员吊销在链路上会变成一条 CODE_POISONED
        OidcTokenPhaseClassifier.SaveOutcome outcome = OidcTokenPhaseClassifier.classifySave(
                fixture().access(false).build(), null, CONSOLE_REVOKE, null, OidcRevokeSource.CONSOLE);

        assertEquals(OidcTokenPhases.REVOKED, outcome.phase());
        assertEquals(OidcTokenStatus.REVOKED, outcome.status());
        assertEquals(OidcRevokeSource.CONSOLE, outcome.revokeSource());
        assertTrue(OidcRevokeSource.enforcesUserinfoDenial(outcome.revokeSource()));
    }

    @Test
    @DisplayName("授权对象为 null 时不抛 NPE")
    void nullAuthorizationIsSurvivable() {
        OidcTokenPhaseClassifier.SaveOutcome outcome =
                OidcTokenPhaseClassifier.classifySave(null, null, TOKEN, GRANT_CODE, null);

        assertEquals(OidcTokenPhases.AUTHORIZATION_REMOVED, outcome.phase());
        assertNull(outcome.status());
    }

    // ============================== remove ==============================

    @Test
    @DisplayName("用户拒绝同意触发 remove：台账必须置 REMOVED，不能留在 CODE_ISSUED")
    void removeIsRecordedAsRemoval() {
        OidcTokenPhaseClassifier.SaveOutcome outcome = OidcTokenPhaseClassifier.classifyRemove(AUTHORIZE);

        assertEquals(OidcTokenPhases.AUTHORIZATION_REMOVED, outcome.phase());
        assertEquals(OidcTokenStatus.REMOVED, outcome.status());
        assertTrue(OidcTokenStatus.isTerminal(OidcTokenStatus.REMOVED),
                "REMOVED 是终态，后续任何 save 都不该把它合并回 ACTIVE");
    }

    @Test
    @DisplayName("设备码流程上的 remove 记成用户拒绝")
    void removeOnDeviceVerificationIsUserCodeDenied() {
        OidcTokenPhaseClassifier.SaveOutcome outcome =
                OidcTokenPhaseClassifier.classifyRemove(DEVICE_VERIFICATION);

        assertEquals(OidcTokenPhases.USER_CODE_DENIED, outcome.phase());
        assertEquals(OidcTokenStatus.REMOVED, outcome.status());
    }

    // ============================== 端点匹配与来源集合 ==============================

    @Test
    @DisplayName("端点判定用 endsWith，配了 context-path 也不会全部失配")
    void endpointMatchingToleratesAContextPath() {
        assertTrue(OidcTokenPhaseClassifier.isRevoke("/iam/oauth2/revoke"));
        assertTrue(OidcTokenPhaseClassifier.isToken("/iam/oauth2/token"));
        assertTrue(OidcTokenPhaseClassifier.isUserinfo("/iam/userinfo"));
        assertFalse(OidcTokenPhaseClassifier.isRevoke("/oauth2/token"), "不能把令牌端点当成吊销端点");
        assertFalse(OidcTokenPhaseClassifier.isRevoke(null));
    }

    @Test
    @DisplayName("只有本项目自己代码显式写下的来源才参与 /userinfo 拦截")
    void onlyDeliberateSourcesEnforceUserinfoDenial() {
        for (String source : OidcRevokeSource.ENFORCING) {
            assertTrue(OidcRevokeSource.enforcesUserinfoDenial(source), source + " 应该参与拦截");
        }
        assertFalse(OidcRevokeSource.enforcesUserinfoDenial(OidcRevokeSource.PROVIDER_DEFENSE));
        assertFalse(OidcRevokeSource.enforcesUserinfoDenial(null), "还没被吊销的行自然不拦");
        assertTrue(OidcRevokeSource.ALL.contains(OidcRevokeSource.PROVIDER_DEFENSE),
                "PROVIDER_DEFENSE 必须在词表里，否则控制台下拉会漏掉它");
        assertEquals(OidcRevokeSource.ENFORCING.size() + 1, OidcRevokeSource.ALL.size(),
                "词表里应该只有 PROVIDER_DEFENSE 一个来源不参与拦截，多一个少一个都说明分工被改过了");
    }

    @Test
    @DisplayName("台账终态与「仍可吊销」的判定一致")
    void terminalAndLiveStatusesDoNotOverlap() {
        for (String status : OidcTokenStatus.TERMINAL) {
            assertTrue(OidcTokenStatus.isTerminal(status));
            assertFalse(OidcTokenStatus.isLive(status), status + " 不能既是终态又可吊销");
        }
        assertTrue(OidcTokenStatus.isLive(OidcTokenStatus.ACTIVE));
        assertTrue(OidcTokenStatus.isLive(OidcTokenStatus.CODE_ISSUED));
        assertTrue(OidcTokenStatus.isLive(OidcTokenStatus.PENDING_CONSENT));
        assertFalse(OidcTokenStatus.isLive(OidcTokenStatus.EXPIRED),
                "自然过期不是「还能吊销」，控制台不该给这种行显示吊销按钮");
        assertFalse(OidcTokenStatus.isTerminal(null));
    }

    @Test
    @DisplayName("链路词表里每一个失败跳都被归类为失败")
    void failurePhasesAreAllListed() {
        assertTrue(OidcTokenPhases.isFailure(OidcTokenPhases.CODE_POISONED));
        assertTrue(OidcTokenPhases.isFailure(OidcTokenPhases.AUTHORIZE_FAILED));
        assertTrue(OidcTokenPhases.isFailure(OidcTokenPhases.REVOKE_UNKNOWN_TOKEN));
        assertFalse(OidcTokenPhases.isFailure(OidcTokenPhases.TOKEN_ISSUED));
        assertFalse(OidcTokenPhases.isFailure(null));
        assertTrue(OidcTokenPhases.ALL.containsAll(OidcTokenPhases.FAILURES),
                "FAILURES 里出现了 ALL 没有的名字，控制台下拉就会漏项");
    }

    // ============================== 夹具 ==============================

    private static OidcTokenPhaseClassifier.SaveOutcome classify(OAuth2Authorization authorization,
                                                                 LocalDateTime previouslyIssuedAt,
                                                                 String endpoint, String grantType) {
        return OidcTokenPhaseClassifier.classifySave(authorization, previouslyIssuedAt, endpoint, grantType, null);
    }

    /**
     * 授权对象夹具。
     *
     * <p>包一层是因为「作废一个令牌」在 SAS 里不是令牌自己的属性，而是要通过
     * {@code Builder.token(T, Consumer<Map<String,Object>)} 往元数据里塞一个标志位——
     * 直接在每个用例里写那一串 lambda，断言就会被夹具淹没。这里的 {@code live}
     * 一律是「这个令牌此刻是否有效」，读起来与断言一致。</p>
     */
    private static final class Fixture {

        private final OAuth2Authorization.Builder builder = OAuth2Authorization.withRegisteredClient(client())
                .id("auth-1")
                .principalName("zhangsan")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE);

        Fixture grant(AuthorizationGrantType grantType) {
            builder.authorizationGrantType(grantType);
            return this;
        }

        Fixture code(boolean live) {
            return token(new OAuth2AuthorizationCode("code-value", ISSUED, EXPIRES), live);
        }

        Fixture access(boolean live) {
            return token(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER,
                    "access-token-value", ISSUED, EXPIRES), live);
        }

        Fixture refresh() {
            return token(new OAuth2RefreshToken("refresh-token-value", ISSUED,
                    EXPIRES.plus(7, ChronoUnit.DAYS)), true);
        }

        Fixture deviceCode(boolean live) {
            return token(new OAuth2DeviceCode("device-code-value", ISSUED, EXPIRES), live);
        }

        Fixture userCode(boolean live) {
            return token(new OAuth2UserCode("user-code-value", ISSUED, EXPIRES), live);
        }

        OAuth2Authorization build() {
            return builder.build();
        }

        private Fixture token(OAuth2Token token, boolean live) {
            if (live) {
                builder.token(token);
            } else {
                builder.token(token, invalidated());
            }
            return this;
        }
    }

    private static Fixture fixture() {
        return new Fixture();
    }

    /** SAS 里「已作废」只有这一个标志位，吊销与消费共用它——这正是必须靠推导区分的原因。 */
    private static Consumer<Map<String, Object>> invalidated() {
        return metadata -> metadata.put(OAuth2Authorization.Token.INVALIDATED_METADATA_NAME, true);
    }

    private static RegisteredClient client() {
        return RegisteredClient.withId("rc-1")
                .clientId("sample-oidc-app")
                .clientName("示例应用")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri("https://app.example.com/callback")
                .scope("openid")
                .scope("profile")
                .build();
    }
}
