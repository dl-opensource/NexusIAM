package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 入站 {@code samlp:Response} 的结构解析与信任判定（本平台作为 SP）。
 *
 * <p>这一层的输入<b>完全来自外部</b>，所以用例都用纯 XML 手写字段，而不是复用签发器：
 * 签发器只会产出合规报文，会遮蔽「上游不遵循规范时的行为」。签名包裹攻击（XSW）
 * 依赖的正是解析器取错元素，而 {@code SamlResponseBuilder} 永远构造不出那种形态。</p>
 *
 * <p>与 {@code SamlUpstreamProviderAdapterTest} 的分工：那边用真实签发的报文验「端到端能否信任」，
 * 这边验「每一条 require 判定自身是否真的会触发」。所有夹具时间都取同一个 {@link #NOW}，
 * 并把它显式传给每个 require 方法，这样时效判定不依赖测试实际执行在哪一秒，
 * 字符串替换也才能命中（同名字段多处出现时，靠不同偏移量区分）。</p>
 */
class SamlResponseParserTest {

    private static final String ACS = "https://auth.example.com/sso/upstream/acme-saml/callback";
    private static final String SP_ENTITY_ID = "https://auth.example.com/sso/upstream/acme-saml/saml";
    private static final String IDP_ENTITY_ID = "https://idp.example.com/saml2";
    private static final String AUTHN_REQUEST_ID = "_acme-authn-request-1";
    private static final String NAME_ID = "saml-subject-0001";
    private static final String RESPONSE_ID = "_acme-response-1";
    private static final String ASSERTION_ID = "_acme-assertion-1";

    /** 时效判定的基准时刻：夹具与断言都用它，绝不各自取当前时间。 */
    private static final Instant NOW = Instant.now();

    private static final String RESPONSE_INSTANT = SamlTime.format(NOW);
    /** 断言的签发时刻刻意与 Response 差 2 秒，替换才能只命中想改的那一处。 */
    private static final String ASSERTION_INSTANT = SamlTime.format(NOW.minus(2, ChronoUnit.MINUTES).plusSeconds(118));
    private static final String CONDITIONS_NOT_BEFORE = SamlTime.format(NOW.minus(5, ChronoUnit.MINUTES));
    private static final String CONDITIONS_NOT_ON_OR_AFTER = SamlTime.format(NOW.plus(5, ChronoUnit.MINUTES));
    /** bearer 的存活时刻刻意与 Conditions 不同，便于单独替换其中一处。 */
    private static final String CONFIRMATION_NOT_ON_OR_AFTER = SamlTime.format(NOW.plus(4, ChronoUnit.MINUTES));

    private static final String NAME_ID_ELEMENT =
            "<saml:NameID Format=\"" + SamlConstants.NAMEID_PERSISTENT + "\">" + NAME_ID + "</saml:NameID>";

    /** 默认那条 bearer 确认，测试通过整体替换它来构造缺字段/错字段的各种形状。 */
    private static final String DEFAULT_BEARER = bearer(AUTHN_REQUEST_ID, ACS, CONFIRMATION_NOT_ON_OR_AFTER);

    private static final String SUBJECT_BLOCK = "<saml:Subject>" + NAME_ID_ELEMENT + DEFAULT_BEARER + "</saml:Subject>";

    private static final String AUDIENCE_BLOCK =
            "<saml:AudienceRestriction><saml:Audience>" + SP_ENTITY_ID + "</saml:Audience></saml:AudienceRestriction>";

    private static final String DEFAULT_ATTRIBUTES =
            "<saml:AttributeStatement>" + attribute("mail", "zhangsan@example.com") + "</saml:AttributeStatement>";

    private static final String SUCCESS_STATUS =
            "<samlp:Status><samlp:StatusCode Value=\"" + SamlConstants.STATUS_SUCCESS + "\"/></samlp:Status>";

    // ================================================================== 结构解析

    @Test
    @DisplayName("合规报文按字段读齐：结构解析本身不做任何信任判定")
    void parsesWellFormedResponse() {
        SamlResponseParser.Response response = parse(validResponse());

        assertEquals(RESPONSE_ID, response.id());
        assertEquals(AUTHN_REQUEST_ID, response.inResponseTo());
        assertEquals(ACS, response.destination());
        assertEquals(IDP_ENTITY_ID, response.issuer());
        assertNotNull(response.issueInstant());
        assertTrue(response.status().isSuccess());
        assertEquals(1, response.assertions().size());
        assertEquals(0, response.encryptedCount());

        SamlResponseParser.Assertion assertion = assertionOf(response);
        assertEquals(ASSERTION_ID, assertion.id());
        assertEquals(NAME_ID, assertion.nameId().value());
        assertEquals(SamlConstants.NAMEID_PERSISTENT, assertion.nameId().format());
        assertEquals(IDP_ENTITY_ID, assertion.issuer());
        assertEquals(List.of(SP_ENTITY_ID), assertion.audiences());
        assertEquals(SamlTime.parse(CONDITIONS_NOT_BEFORE), assertion.notBefore());
        assertEquals(SamlTime.parse(CONDITIONS_NOT_ON_OR_AFTER), assertion.notOnOrAfter());
        assertEquals("_acme-session-1", assertion.sessionIndex());
        assertNotNull(assertion.authnInstant());
        assertEquals(SamlConstants.AC_PASSWORD_PROTECTED_TRANSPORT, assertion.authnContextClassRef());
    }

    @Test
    @DisplayName("根元素不是 samlp:Response：报错要带上实际元素，管理员要靠它判断上游发错了什么")
    void rejectsNonResponseRoot() {
        BizException error = assertThrows(BizException.class,
                () -> parse("<saml:Assertion xmlns:saml=\"" + SamlConstants.NS_SAML + "\" ID=\"a\"/>"));

        assertTrue(error.getMessage().contains("期望根元素 samlp:Response"), error.getMessage());
        assertTrue(error.getMessage().contains("Assertion"), error.getMessage());
    }

    @Test
    @DisplayName("Response 缺 ID 就无法定位签名引用，当场拒")
    void rejectsResponseWithoutId() {
        BizException error = assertThrows(BizException.class,
                () -> parse(validResponse().replace(" ID=\"" + RESPONSE_ID + "\"", "")));

        assertTrue(error.getMessage().contains("缺少 ID"), error.getMessage());
    }

    @Test
    @DisplayName("非 SAML 2.0 的 Version 拒收：1.1 的结构差异不是靠容忍能抹平的")
    void rejectsNonSaml2Version() {
        BizException error = assertThrows(BizException.class,
                () -> parse(validResponse().replace("Version=\"2.0\"", "Version=\"1.1\"")));

        assertTrue(error.getMessage().contains("仅支持 SAML 2.0"), error.getMessage());
    }

    @Test
    @DisplayName("没有 Status 或没有 StatusCode：不能当成成功放行")
    void rejectsMissingStatus() {
        BizException noStatus = assertThrows(BizException.class,
                () -> parse(validResponse().replace(SUCCESS_STATUS, "")));
        assertTrue(noStatus.getMessage().contains("缺少 samlp:Status"), noStatus.getMessage());

        BizException noCode = assertThrows(BizException.class,
                () -> parse(validResponse().replace(SUCCESS_STATUS, "<samlp:Status></samlp:Status>")));
        assertTrue(noCode.getMessage().contains("缺少 StatusCode"), noCode.getMessage());
    }

    @Test
    @DisplayName("Response 里没有断言：结构层返回空列表，把「要不要拒」的决定权留给上层")
    void assertionlessResponseParsesToEmptyList() {
        SamlResponseParser.Response response = parse(validResponse().replace(fullAssertion(), ""));

        assertTrue(response.assertions().isEmpty());
    }

    @Test
    @DisplayName("两个断言直接拒：挑哪一份正是攻击者能影响的")
    void rejectsMultipleAssertions() {
        String first = fullAssertion();
        String second = first.replace("ID=\"" + ASSERTION_ID + "\"", "ID=\"_other-assertion\"");

        BizException error = assertThrows(BizException.class,
                () -> parse(validResponse().replace(first, first + second)));

        assertTrue(error.getMessage().contains("无法确定应该消费哪一个"), error.getMessage());
    }

    @Test
    @DisplayName("断言不在 Response 的直接子位置：XSW 的经典形状，必须在解析阶段响")
    void rejectsAssertionInNestedPosition() {
        // 把断言放进 Extensions：getElementsByTagName 式查找会取到它，
        // 而签名验的是另一份内容，这正是签名包裹攻击的入口
        String wrapped = "<samlp:Extensions>" + fullAssertion() + "</samlp:Extensions>";

        BizException error = assertThrows(BizException.class,
                () -> parse(validResponse().replace(fullAssertion(), wrapped)));

        assertTrue(error.getMessage().contains("非直接子位置"), error.getMessage());
    }

    @Test
    @DisplayName("Response 里再嵌一个 Response：信任判定会被推到另一棵子树上，拒收")
    void rejectsNestedResponse() {
        String nestedResponse = validResponse()
                .replace(fullAssertion(), "")
                .replace(" ID=\"" + RESPONSE_ID + "\"", " ID=\"_inner-response\"");
        // 内层另带一份完整断言：避开「没有断言」干扰，确保响的是「嵌套 Response」这一条
        BizException error = assertThrows(BizException.class,
                () -> parse(validResponse().replace(fullAssertion(), nestedResponse + fullAssertion())));

        assertTrue(error.getMessage().contains("疑似签名包裹攻击"), error.getMessage());
    }

    @Test
    @DisplayName("文档里出现重复 ID：getElementById 只返回第一个，摘要可能被引到别处")
    void rejectsDuplicateId() {
        String first = fullAssertion();
        String duplicated = first.replace("ID=\"" + ASSERTION_ID + "\"", "ID=\"" + RESPONSE_ID + "\"");

        BizException error = assertThrows(BizException.class,
                () -> parse(validResponse().replace(first, duplicated)));

        assertTrue(error.getMessage().contains("重复的 ID"), error.getMessage());
    }

    @Test
    @DisplayName("Assertion 缺 ID：无法定位签名引用，也无法记重放账")
    void rejectsAssertionWithoutId() {
        String xml = validResponse().replace(" ID=\"" + ASSERTION_ID + "\"", "");
        SamlResponseParser.Response response = parse(xml);

        BizException error = assertThrows(BizException.class, () -> assertionOf(response));

        assertTrue(error.getMessage().contains("Assertion 缺少 ID"), error.getMessage());
    }

    @Test
    @DisplayName("Subject / NameID 缺失或重复：必须恰好一个，绝不猜")
    void rejectsAmbiguousRequiredElements() {
        BizException twoSubjects = assertThrows(BizException.class,
                () -> assertionOf(parse(validResponse().replace(SUBJECT_BLOCK, SUBJECT_BLOCK + SUBJECT_BLOCK))));
        assertTrue(twoSubjects.getMessage().contains("Assertion/Subject 必须恰好出现一次"), twoSubjects.getMessage());

        BizException noNameId = assertThrows(BizException.class,
                () -> assertionOf(parse(validResponse().replace(NAME_ID_ELEMENT, ""))));
        assertTrue(noNameId.getMessage().contains("Subject/NameID 必须恰好出现一次"), noNameId.getMessage());

        BizException noConditions = assertThrows(BizException.class, () -> assertionOf(parse(
                validResponse().replace("<saml:Conditions NotBefore=\"" + CONDITIONS_NOT_BEFORE + "\""
                        + " NotOnOrAfter=\"" + CONDITIONS_NOT_ON_OR_AFTER + "\">" + AUDIENCE_BLOCK + "</saml:Conditions>", ""))));
        assertTrue(noConditions.getMessage().contains("Assertion/Conditions 必须恰好出现一次"), noConditions.getMessage());
    }

    @Test
    @DisplayName("两个 AttributeStatement 拒收：属性来自哪一份会改变授权结果")
    void rejectsMultipleAttributeStatements() {
        String extra = "<saml:AttributeStatement>" + attribute("role", "admin") + "</saml:AttributeStatement>";

        BizException error = assertThrows(BizException.class,
                () -> assertionOf(parse(validResponse().replace(DEFAULT_ATTRIBUTES, DEFAULT_ATTRIBUTES + extra))));

        assertTrue(error.getMessage().contains("AttributeStatement"), error.getMessage());
    }

    // ================================================================== 加密断言

    /**
     * 回归锁：{@code saml:EncryptedAssertion} 挂在断言命名空间下，计数若写成 samlp 命名空间
     * 会恒为 0，使「本版本没有解密能力」这条拒绝始终不被触发，加密断言会表现为
     * 「响应里没有断言」这种指向错误方向的报错。
     */
    @Test
    @DisplayName("拒绝加密断言被计数并明确：不能退化成「响应里没有断言」")
    void countsEncryptedAssertionInAssertionNamespace() {
        String encrypted = "<saml:EncryptedAssertion><xenc:EncryptedData"
                + " xmlns:xenc=\"" + SamlConstants.NS_XENC + "\">"
                + "<xenc:CipherValue>AAAB</xenc:CipherValue></xenc:EncryptedData></saml:EncryptedAssertion>";

        SamlResponseParser.Response response = parse(validResponse().replace(fullAssertion(), encrypted));

        assertEquals(1, response.encryptedCount(), "加密断言必须被数到，哪怕它替换的是原来明文断言的位置");
        assertTrue(response.assertions().isEmpty());

        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.rejectEncryptedAssertion(response));
        assertTrue(error.getMessage().contains("EncryptedAssertion"), error.getMessage());
        assertTrue(error.getMessage().contains("关闭"),
                "报错要给出可执行的下一步，否则管理员只能盲猜：" + error.getMessage());
    }

    @Test
    @DisplayName("明文断言不会被误判成加密断言")
    void plainResponseIsNotRejectedAsEncrypted() {
        SamlResponseParser.Response response = parse(validResponse());

        SamlResponseParser.rejectEncryptedAssertion(response);

        assertEquals(0, response.encryptedCount());
    }

    // ================================================================== 状态

    @Test
    @DisplayName("失败状态带上上游原文：管理员要靠它区分「用户被拒」和「配置错了」")
    void failureStatusCarriesUpstreamReason() {
        String xml = validResponse().replace(SUCCESS_STATUS, "<samlp:Status>"
                + "<samlp:StatusCode Value=\"" + SamlConstants.STATUS_RESPONDER + "\">"
                + "<samlp:StatusCode Value=\"" + SamlConstants.STATUS_REQUEST_DENIED + "\"/></samlp:StatusCode>"
                + "<samlp:StatusMessage>账户已被锁定</samlp:StatusMessage></samlp:Status>");

        SamlResponseParser.Status status = parse(xml).status();

        assertFalse(status.isSuccess(), "只要顶层不是 Success 就算失败");
        assertEquals(SamlConstants.STATUS_REQUEST_DENIED, status.secondLevel(),
                "嵌套的第二级 StatusCode 才是真正的原因，不能只看到顶层 Responder");

        BizException error = assertThrows(BizException.class, () -> SamlResponseParser.requireSuccess(status));
        assertTrue(error.getMessage().contains("Responder / RequestDenied: 账户已被锁定"), error.getMessage());
    }

    @Test
    @DisplayName("兄弟形式的第二级 StatusCode 同样能读出；上游什么都没说时不能报空串")
    void statusFallbacksAreHonest() {
        SamlResponseParser.Status sibling = parse(validResponse().replace(SUCCESS_STATUS, "<samlp:Status>"
                + "<samlp:StatusCode Value=\"" + SamlConstants.STATUS_REQUESTER + "\"/>"
                + "<samlp:StatusCode Value=\"" + SamlConstants.STATUS_NO_PASSIVE + "\"/></samlp:Status>")).status();

        assertEquals(SamlConstants.STATUS_NO_PASSIVE, sibling.secondLevel());

        assertEquals("上游未给出原因", new SamlResponseParser.Status(null, null, null).describe(),
                "上游沉默时也要给一句人话，否则错误页是空的，值班无从判断发生了什么");
    }

    // ================================================================== 时效

    @Test
    @DisplayName("Response 来自未来：疑似重放或上游时钟严重偏差")
    void rejectsResponseFromFuture() {
        SamlResponseParser.Response response = parse(validResponse()
                .replace("IssueInstant=\"" + RESPONSE_INSTANT + "\"",
                        "IssueInstant=\"" + SamlTime.format(NOW.plus(20, ChronoUnit.MINUTES)) + "\""));

        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireResponseFresh(response, NOW));

        assertTrue(error.getMessage().contains("在未来"), error.getMessage());
    }

    @Test
    @DisplayName("Response 新鲜度窗口：窗口外拒，时钟偏移容忍内仍要放行（慢 IdP 是常态）")
    void responseFreshnessWindow() {
        SamlResponseParser.Response inside = parse(validResponse()
                .replace("IssueInstant=\"" + RESPONSE_INSTANT + "\"",
                        "IssueInstant=\"" + SamlTime.format(NOW.minus(10, ChronoUnit.MINUTES)) + "\""));
        SamlResponseParser.requireResponseFresh(inside, NOW);

        SamlResponseParser.Response outside = parse(validResponse()
                .replace("IssueInstant=\"" + RESPONSE_INSTANT + "\"",
                        "IssueInstant=\"" + SamlTime.format(NOW.minus(30, ChronoUnit.MINUTES)) + "\""));
        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireResponseFresh(outside, NOW));

        assertTrue(error.getMessage().contains("新鲜度窗口"), error.getMessage());
    }

    @Test
    @DisplayName("Response 没有 IssueInstant：时效判定没有依据，直接拒")
    void rejectsResponseWithoutIssueInstant() {
        SamlResponseParser.Response response = parse(validResponse()
                .replace("IssueInstant=\"" + RESPONSE_INSTANT + "\"", ""));

        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireResponseFresh(response, NOW));

        assertTrue(error.getMessage().contains("缺少 IssueInstant"), error.getMessage());
    }

    @Test
    @DisplayName("断言没有 NotOnOrAfter 等于没有有效期，不接受")
    void rejectsAssertionWithoutNotOnOrAfter() {
        SamlResponseParser.Assertion assertion = assertionOf(parse(validResponse()
                .replace("NotOnOrAfter=\"" + CONDITIONS_NOT_ON_OR_AFTER + "\"", "")));

        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireConditionsValid(assertion, NOW));

        assertTrue(error.getMessage().contains("无法判活期"), error.getMessage());
    }

    @Test
    @DisplayName("断言过期与尚未生效分别报错：两者的处置动作完全不同")
    void assertionValidityWindowErrorsDiffer() {
        SamlResponseParser.Assertion expired = assertionOf(parse(validResponse()
                .replace("NotOnOrAfter=\"" + CONDITIONS_NOT_ON_OR_AFTER + "\"",
                        "NotOnOrAfter=\"" + SamlTime.format(NOW.minus(20, ChronoUnit.MINUTES)) + "\"")));
        BizException expiredError = assertThrows(BizException.class,
                () -> SamlResponseParser.requireConditionsValid(expired, NOW));
        assertTrue(expiredError.getMessage().contains("断言已过期"), expiredError.getMessage());

        SamlResponseParser.Assertion future = assertionOf(parse(validResponse()
                .replace("NotBefore=\"" + CONDITIONS_NOT_BEFORE + "\"",
                        "NotBefore=\"" + SamlTime.format(NOW.plus(20, ChronoUnit.MINUTES)) + "\"")));
        BizException futureError = assertThrows(BizException.class,
                () -> SamlResponseParser.requireConditionsValid(future, NOW));
        assertTrue(futureError.getMessage().contains("尚未生效"), futureError.getMessage());
        assertTrue(futureError.getMessage().contains("时钟"),
                "尚未生效几乎总是上游时钟问题，报错要指这个方向：" + futureError.getMessage());
    }

    // ================================================================== 受众

    @Test
    @DisplayName("没有 AudienceRestriction 也拒：少了它，同一 IdP 面向其它 SP 的断言就能换本平台会话")
    void rejectsAssertionWithoutAudience() {
        SamlResponseParser.Assertion assertion = assertionOf(parse(validResponse().replace(AUDIENCE_BLOCK, "")));

        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireAudience(assertion, SP_ENTITY_ID));

        assertTrue(error.getMessage().contains("AudienceRestriction"), error.getMessage());
    }

    @Test
    @DisplayName("Audience 必须含本平台 entityID；多受众里含本平台即通过")
    void audienceMustContainOurSpEntityId() {
        SamlResponseParser.Assertion others = assertionOf(parse(validResponse()
                .replace(AUDIENCE_BLOCK, "<saml:AudienceRestriction>"
                        + "<saml:Audience>https://other-sp.example.com/saml</saml:Audience></saml:AudienceRestriction>")));
        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireAudience(others, SP_ENTITY_ID));
        assertTrue(error.getMessage().contains("不含本平台"), error.getMessage());
        assertTrue(error.getMessage().contains("other-sp"), "要把上游实际给的受众列出来，否则无从对照：" + error.getMessage());

        SamlResponseParser.Assertion multiple = assertionOf(parse(validResponse()
                .replace(AUDIENCE_BLOCK, "<saml:AudienceRestriction>"
                        + "<saml:Audience>https://other-sp.example.com/saml</saml:Audience>"
                        + "<saml:Audience>" + SP_ENTITY_ID + "</saml:Audience></saml:AudienceRestriction>")));
        SamlResponseParser.requireAudience(multiple, SP_ENTITY_ID);
    }

    // ================================================================== bearer 确认

    @Test
    @DisplayName("Recipient 必须逐字等于本次 ACS：这一项由本站控制，不可绕过")
    void recipientMustMatchAcsExactly() {
        SamlResponseParser.Assertion assertion = assertionOf(parse(validResponse()
                .replace(DEFAULT_BEARER, bearer(AUTHN_REQUEST_ID, ACS + "/extra", CONFIRMATION_NOT_ON_OR_AFTER))));

        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireBearerConfirmation(assertion, ACS, AUTHN_REQUEST_ID, NOW));

        assertTrue(error.getMessage().contains("Recipient"), error.getMessage());
    }

    @Test
    @DisplayName("缺 InResponseTo 一律拒：本平台只支持 SP-Initiated，请求关联是防重放的主要依据")
    void rejectsConfirmationWithoutInResponseTo() {
        SamlResponseParser.Assertion assertion = assertionOf(parse(validResponse()
                .replace(DEFAULT_BEARER, bearer(null, ACS, CONFIRMATION_NOT_ON_OR_AFTER))));

        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireBearerConfirmation(assertion, ACS, AUTHN_REQUEST_ID, NOW));

        assertTrue(error.getMessage().contains("SP-Initiated"), error.getMessage());
    }

    @Test
    @DisplayName("InResponseTo 与本次发起的 AuthnRequest ID 不符：跨会话冒用的入口")
    void rejectsConfirmationOfAnotherRequest() {
        SamlResponseParser.Assertion assertion = assertionOf(parse(validResponse()
                .replace(DEFAULT_BEARER,
                        bearer("_another-login", ACS, CONFIRMATION_NOT_ON_OR_AFTER))));

        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireBearerConfirmation(assertion, ACS, AUTHN_REQUEST_ID, NOW));

        assertTrue(error.getMessage().contains("不匹配"), error.getMessage());
    }

    @Test
    @DisplayName("bearer 确认必须恰好一个：零个和两个都拒，不做「取第一个」这种危险兜底")
    void requiresExactlyOneBearerConfirmation() {
        SamlResponseParser.Assertion none = assertionOf(parse(validResponse().replace(DEFAULT_BEARER, "")));
        BizException noneError = assertThrows(BizException.class,
                () -> SamlResponseParser.requireBearerConfirmation(none, ACS, AUTHN_REQUEST_ID, NOW));
        assertTrue(noneError.getMessage().contains("恰好有一个 bearer"), noneError.getMessage());
        assertTrue(noneError.getMessage().contains("实际 0 个"),
                "数量要写在报错里，管理员才知道是上游没发还是发了两个：" + noneError.getMessage());

        SamlResponseParser.Assertion two = assertionOf(parse(validResponse()
                .replace(DEFAULT_BEARER, DEFAULT_BEARER + bearer(AUTHN_REQUEST_ID, ACS, CONFIRMATION_NOT_ON_OR_AFTER))));
        BizException twoError = assertThrows(BizException.class,
                () -> SamlResponseParser.requireBearerConfirmation(two, ACS, AUTHN_REQUEST_ID, NOW));
        assertTrue(twoError.getMessage().contains("实际 2 个"), twoError.getMessage());
    }

    @Test
    @DisplayName("holder-of-key 不当 bearer 用：本项目没有客户端证书通道，失败也不放宽")
    void holderOfKeyIsNotTreatedAsBearer() {
        String holderOfKey = DEFAULT_BEARER.replace("Method=\"" + SamlConstants.CM_BEARER + "\"",
                "Method=\"urn:oasis:names:tc:SAML:2.0:cm:holder-of-key\"");

        SamlResponseParser.Assertion assertion = assertionOf(parse(validResponse().replace(DEFAULT_BEARER, holderOfKey)));

        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireBearerConfirmation(assertion, ACS, AUTHN_REQUEST_ID, NOW));
        assertTrue(error.getMessage().contains("实际 0 个"), error.getMessage());
    }

    @Test
    @DisplayName("SubjectConfirmationData 自己也要判活期，不能只看 Conditions")
    void rejectsExpiredConfirmationData() {
        SamlResponseParser.Assertion assertion = assertionOf(parse(validResponse()
                .replace(DEFAULT_BEARER, bearer(AUTHN_REQUEST_ID, ACS,
                        SamlTime.format(NOW.minus(20, ChronoUnit.MINUTES))))));

        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireBearerConfirmation(assertion, ACS, AUTHN_REQUEST_ID, NOW));

        assertTrue(error.getMessage().contains("SubjectConfirmationData 已过期"), error.getMessage());
    }

    // ================================================================== Issuer

    @Test
    @DisplayName("Response 与 Assertion 的 Issuer 不一致：两处声明不能同时可信")
    void rejectsInconsistentIssuers() {
        SamlResponseParser.Response response = parse(validResponse());
        Element assertionElement = response.assertions().get(0);
        // 必得在 parseAssertion 之前改：Assertion 是 record，issuer 在解析那一刻就已定格
        SamlXmlSupport.firstChild(assertionElement, SamlConstants.NS_SAML, "Issuer")
                .setTextContent("https://another-idp.example.com");
        SamlResponseParser.Assertion assertion = SamlResponseParser.parseAssertion(assertionElement);

        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireIssuer(response, assertion, IDP_ENTITY_ID));

        assertTrue(error.getMessage().contains("不一致"), error.getMessage());
        assertTrue(error.getMessage().contains(IDP_ENTITY_ID) && error.getMessage().contains("another-idp"),
                "两个值都要打出来，否则只能靠猜：" + error.getMessage());
    }

    @Test
    @DisplayName("两处都没有 Issuer：无法确认身份提供方，不接受匿名断言")
    void rejectsIssuerlessResponse() {
        SamlResponseParser.Response response = parse(validResponse()
                .replace("<saml:Issuer>" + IDP_ENTITY_ID + "</saml:Issuer>", ""));
        SamlResponseParser.Assertion assertion = assertionOf(response);

        assertNull(response.issuer());
        assertNull(assertion.issuer());

        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireIssuer(response, assertion, IDP_ENTITY_ID));
        assertTrue(error.getMessage().contains("没有 Issuer"), error.getMessage());
    }

    @Test
    @DisplayName("Issuer 与登记的 entityID 不符：另一条上游的断言不能进到这条来")
    void rejectsUnknownIssuer() {
        SamlResponseParser.Response response = parse(validResponse());
        SamlResponseParser.Assertion assertion = assertionOf(response);

        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireIssuer(response, assertion, "https://idp.other.example"));

        assertTrue(error.getMessage().contains("不一致"), error.getMessage());
        assertTrue(error.getMessage().contains(IDP_ENTITY_ID),
                "把上游实际声明的 Issuer 打出来，是配置写错还是上游发错全靠这一行分辨：" + error.getMessage());
    }

    // ================================================================== Destination

    @Test
    @DisplayName("Destination 不符拒；省略则放行，由 Recipient 的强制校验兜底")
    void destinationIsCheckedWhenPresent() {
        SamlResponseParser.Response mismatched = parse(validResponse()
                .replace("Destination=\"" + ACS + "\"", "Destination=\"https://elsewhere.example.com/acs\""));
        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireDestination(mismatched, ACS));
        assertTrue(error.getMessage().contains("Destination"), error.getMessage());

        SamlResponseParser.Response omitted = parse(validResponse().replace("Destination=\"" + ACS + "\"", ""));
        SamlResponseParser.requireDestination(omitted, ACS);
        assertNull(omitted.destination(), "确有上游省略 Destination，这里刻意按宽松策略处理");
    }

    // ================================================================== 属性拍平

    @Test
    @DisplayName("属性拍平成 rawClaims：单值给字符串、多值给列表，映射配置对 OIDC 与 SAML 体验一致")
    void claimMapFlattensAttributes() {
        SamlResponseParser.Assertion assertion = assertionOf(parse(validResponse()
                .replace(DEFAULT_ATTRIBUTES, "<saml:AttributeStatement>"
                        + attribute("mail", "zhangsan@example.com")
                        + attribute("role", "dev", "ops")
                        + attribute("displayName", "张三")
                        + "<saml:Attribute></saml:Attribute>"
                        + "</saml:AttributeStatement>")));

        Map<String, Object> claims = assertion.toClaimMap();

        assertEquals("zhangsan@example.com", claims.get("mail"));
        assertEquals(List.of("dev", "ops"), claims.get("role"),
                "多值属性不能只留第一个，角色类少一个值就会让人少了权限");
        assertEquals("张三", claims.get("displayName"));
        assertEquals(NAME_ID, claims.get("nameID"), "目录型 IdP 常不给 email，主体标识本身才是稳定值");
        assertEquals("_acme-session-1", claims.get("sessionIndex"));
        assertFalse(claims.containsKey(null), "没有 Name 的属性项不能进映射表");
    }

    @Test
    @DisplayName("FriendlyName 作为别名可读，重复同名属性以第一个为准")
    void claimMapPrefersFirstValueAndAliasesFriendlyName() {
        SamlResponseParser.Assertion assertion = assertionOf(parse(validResponse()
                .replace(DEFAULT_ATTRIBUTES, "<saml:AttributeStatement>"
                        + "<saml:Attribute Name=\"dept\" NameFormat=\"" + SamlConstants.ATTRNAME_FORMAT_URI
                        + "\" FriendlyName=\"department\"><saml:AttributeValue>研发</saml:AttributeValue></saml:Attribute>"
                        + "<saml:Attribute Name=\"dept\"><saml:AttributeValue>财务</saml:AttributeValue></saml:Attribute>"
                        + "</saml:AttributeStatement>")));

        Map<String, Object> claims = assertion.toClaimMap();

        assertEquals("研发", claims.get("dept"), "重复同名属性保留第一个，不能让后面的值静默覆盖前面的");
        assertEquals("研发", claims.get("department"), "FriendlyName 让 attribute_mapping 可以用人名写");
    }

    @Test
    @DisplayName("上游真有 nameID 属性时不被 Subject/NameID 覆盖：显式属性更可能是映射目标")
    void claimMapDoesNotShadowExplicitNameIdAttribute() {
        SamlResponseParser.Assertion assertion = assertionOf(parse(validResponse()
                .replace(DEFAULT_ATTRIBUTES, "<saml:AttributeStatement>"
                        + attribute("nameID", "explicit-from-attribute") + "</saml:AttributeStatement>")));

        assertEquals("explicit-from-attribute", assertion.toClaimMap().get("nameID"));
    }

    // ================================================================== 验签入口

    @Test
    @DisplayName("元素上没有签名时返回 null：由调用方决定拒绝话术，验签本身不抛")
    void verifyAnySignatureNeedsASignature() {
        Element assertion = parse(validResponse()).assertions().get(0);
        List<PublicKey> candidates = List.of();

        assertNull(SamlResponseParser.verifyAnySignature(assertion, candidates));
        assertNull(SamlResponseParser.verifyAnySignature(assertion, Arrays.asList((PublicKey) null)));
        assertNull(SamlResponseParser.verifyAnySignature(null, candidates));
    }

    // ================================================================== 夹具

    private static SamlResponseParser.Response parse(String xml) {
        return SamlResponseParser.parseResponse(xml.getBytes(StandardCharsets.UTF_8));
    }

    private static SamlResponseParser.Assertion assertionOf(SamlResponseParser.Response response) {
        return SamlResponseParser.parseAssertion(response.assertions().get(0));
    }

    /** 除签名外全部合规的 Response：签名由 {@code SamlUpstreamProviderAdapterTest} 用真实签发覆盖。 */
    private static String validResponse() {
        return "<samlp:Response xmlns:samlp=\"" + SamlConstants.NS_SAMLP + "\""
                + " xmlns:saml=\"" + SamlConstants.NS_SAML + "\""
                + " ID=\"" + RESPONSE_ID + "\" Version=\"2.0\""
                + " IssueInstant=\"" + RESPONSE_INSTANT + "\""
                + " Destination=\"" + ACS + "\" InResponseTo=\"" + AUTHN_REQUEST_ID + "\">"
                + "<saml:Issuer>" + IDP_ENTITY_ID + "</saml:Issuer>"
                + SUCCESS_STATUS
                + fullAssertion()
                + "</samlp:Response>";
    }

    private static String fullAssertion() {
        return "<saml:Assertion xmlns:saml=\"" + SamlConstants.NS_SAML + "\""
                + " ID=\"" + ASSERTION_ID + "\" Version=\"2.0\""
                + " IssueInstant=\"" + ASSERTION_INSTANT + "\">"
                + "<saml:Issuer>" + IDP_ENTITY_ID + "</saml:Issuer>"
                + SUBJECT_BLOCK
                + "<saml:Conditions NotBefore=\"" + CONDITIONS_NOT_BEFORE + "\""
                + " NotOnOrAfter=\"" + CONDITIONS_NOT_ON_OR_AFTER + "\">"
                + AUDIENCE_BLOCK
                + "</saml:Conditions>"
                + "<saml:AuthnStatement SessionIndex=\"_acme-session-1\""
                + " AuthnInstant=\"" + ASSERTION_INSTANT + "\">"
                + "<saml:AuthnContext><saml:AuthnContextClassRef>"
                + SamlConstants.AC_PASSWORD_PROTECTED_TRANSPORT
                + "</saml:AuthnContextClassRef></saml:AuthnContext>"
                + "</saml:AuthnStatement>"
                + DEFAULT_ATTRIBUTES
                + "</saml:Assertion>";
    }

    /** 一个 saml:Attribute 里的多个 saml:AttributeValue；写成两个 Attribute 元素是另一回事（同名不同项）。 */
    private static String attribute(String name, String... values) {
        StringBuilder sb = new StringBuilder("<saml:Attribute Name=\"" + name + "\">");
        for (String value : values) {
            sb.append("<saml:AttributeValue>").append(value).append("</saml:AttributeValue>");
        }
        return sb.append("</saml:Attribute>").toString();
    }

    /** {@code null} 表示该属性不出现，用来构造「上游漏写字段」的各种形状。 */
    private static String bearer(String inResponseTo, String recipient, String notOnOrAfter) {
        return "<saml:SubjectConfirmation Method=\"" + SamlConstants.CM_BEARER + "\">"
                + "<saml:SubjectConfirmationData"
                + (notOnOrAfter == null ? "" : " NotOnOrAfter=\"" + notOnOrAfter + "\"")
                + (recipient == null ? "" : " Recipient=\"" + recipient + "\"")
                + (inResponseTo == null ? "" : " InResponseTo=\"" + inResponseTo + "\"")
                + "/></saml:SubjectConfirmation>";
    }
}
