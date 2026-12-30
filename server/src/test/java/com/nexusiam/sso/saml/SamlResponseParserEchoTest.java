package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 未被签名覆盖的上游原文不得原样回显（P3 的回归面）。
 *
 * <p>{@code StatusMessage} 在 {@code Response} 这一层，而签名完全可能只覆盖 {@code Assertion}；
 * {@code Destination} 也是上游自己填的。这两段文本都会被渲染进给用户看的 HTML 错误页，
 * 因此成为攻击者可控的反射内容：带标签、带链接、或者一大段重复文本。状态码 URN 本身
 * 已足够区分「用户被拒」和「配置错误」，自由文本只作补充说明。</p>
 *
 * <p>{@code Destination} 那条改成只写日志、不进异常消息：排查需要的值在日志里完整保留，
 * 而错误页不必复述攻击者自己发送的内容。</p>
 */
class SamlResponseParserEchoTest {

    private static final String ACS = "https://auth.example.com/sso/upstream/acme/corp-saml/callback";
    private static final String AUTHN_FAILED = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed";

    @Test
    @DisplayName("StatusMessage 里的标签与控制字符被移除：错误页是 HTML，回显之前必须先清除")
    void statusMessageIsFlattenedBeforeItReachesThePage() {
        SamlResponseParser.Status status = new SamlResponseParser.Status(
                AUTHN_FAILED, null, "<script>alert(1)</script>\u0000<a href=\"//evil\">点我</a>");

        String described = status.describe();

        assertFalse(described.contains("<"), described);
        assertFalse(described.contains(">"), described);
        assertFalse(described.contains("\u0000"), described);
        assertTrue(described.contains("AuthnFailed"),
                "状态码 URN 必须留着，管理员靠它区分用户被拒和配置错了：" + described);
    }

    @Test
    @DisplayName("超长消息截断：一条错误说明不该把整页错误内容撑成一次放大攻击")
    void oversizedStatusMessageIsTruncated() {
        SamlResponseParser.Status status = new SamlResponseParser.Status(
                AUTHN_FAILED, null, "x".repeat(5_000));

        String described = status.describe();

        assertTrue(described.length() < 300, "实际长度 " + described.length());
        assertTrue(described.endsWith("..."), described.substring(described.length() - 10));
    }

    @Test
    @DisplayName("整段都是控制字符时等同于上游没给原因：不留一个「: 」的空尾巴")
    void onlyControlCharactersReadsAsNoReasonAtAll() {
        SamlResponseParser.Status status = new SamlResponseParser.Status(AUTHN_FAILED, null, "\u0000\u0001\u0002");

        assertEquals("AuthnFailed", status.describe(), status.describe());
    }

    @Test
    @DisplayName("只剩一对尖括号时给可读占位，而不是一个孤零的「: 」")
    void nothingLeftAfterFlatteningReadsAsAPlaceholder() {
        SamlResponseParser.Status status = new SamlResponseParser.Status(AUTHN_FAILED, null, "<>");

        assertTrue(status.describe().contains("不含可展示内容"), status.describe());
    }

    @Test
    @DisplayName("Destination 不一致时不回显上游填的值：异常消息会被渲染成 HTML 给浏览器看")
    void destinationMismatchDoesNotReflectTheAttackerControlledValue() {
        SamlResponseParser.Response response = response("<svg onload=alert(1)>http://169.254.169.254/meta");

        BizException error = assertThrows(BizException.class,
                () -> SamlResponseParser.requireDestination(response, ACS));

        assertFalse(error.getMessage().contains("169.254.169.254"), error.getMessage());
        assertFalse(error.getMessage().contains("svg"), error.getMessage());
        assertTrue(error.getMessage().contains("已记入服务端日志"),
                "不回显原文，但必须告诉管理员去哪里能看到实际值：" + error.getMessage());
    }

    @Test
    @DisplayName("Destination 逐字等于本次 ACS 时放行；省略时按宽松策略放行，Recipient 那把锁仍在")
    void matchingOrAbsentDestinationIsAccepted() {
        SamlResponseParser.requireDestination(response(ACS), ACS);
        SamlResponseParser.requireDestination(response(null), ACS);

        assertEquals(ACS, response(ACS).destination());
    }

    private static SamlResponseParser.Response response(String destination) {
        return new SamlResponseParser.Response("_acme_response_1", "_acme_request_1", destination,
                Instant.now(), "https://idp.example.com/saml2",
                new SamlResponseParser.Status(SamlConstants.STATUS_SUCCESS, null, null),
                null, List.of(), 0);
    }
}
