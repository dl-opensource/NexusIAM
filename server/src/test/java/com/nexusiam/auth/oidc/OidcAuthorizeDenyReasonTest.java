package com.nexusiam.auth.oidc;

import com.nexusiam.common.api.ErrorCode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 授权拒绝原因标记，以及它如何决定错误页上的文案。
 *
 * <p>断言的是一条误诊：日志为
 * {@code 拒绝应用授权模式判定: appId=1 tenantId=1 errorCode=FORBIDDEN}（主体租户与应用租户相同，
 * 租户等值校验已通过），页面给出的却是「当前登录账号与发起登录的应用不属于同一个租户，
 * 请退出后使用对应租户的账号重新登录」。用户按提示操作后回到同一个页面，得到同一个错误结论。
 * 根因是 {@code access_denied} 这一个协议错误码对应四种成因，而文案只按码取。</p>
 */
class OidcAuthorizeDenyReasonTest {

    @Test
    @DisplayName("每个原因的 URN 都能原样解回来：标记是提供方与渲染方唯一的接头")
    void everyReasonRoundTripsThroughItsUrn() {
        for (OidcAuthorizeDenyReason reason : OidcAuthorizeDenyReason.values()) {
            String uri = reason.uri();
            assertTrue(uri.startsWith("urn:nexusiam:authorize-denied:"), uri);
            assertSame(reason, OidcAuthorizeDenyReason.fromUri(uri),
                    "uri() 与 fromUri() 必须严格互逆，否则拒绝原因会在渲染方静默退化成通用文案");
        }
    }

    @Test
    @DisplayName("只认自己命名空间下的标记：外部可控的 error_uri 不会被当成原因渲染")
    void aForeignUriIsNotAReason() {
        assertNull(OidcAuthorizeDenyReason.fromUri(null));
        assertNull(OidcAuthorizeDenyReason.fromUri("https://evil.example.com/deny"));
        assertNull(OidcAuthorizeDenyReason.fromUri("urn:nexusiam:authorize-denied:whatever"),
                "后缀不认识时必须返回 null，让渲染方走通用文案，而不是猜一个具体理由");
    }

    @Test
    @DisplayName("guard 的四种拒绝码各归一个原因，认不出的返回 null")
    void guardErrorCodesMapToReasons() {
        assertSame(OidcAuthorizeDenyReason.GRANT_REQUIRED, OidcAuthorizeDenyReason.of(ErrorCode.FORBIDDEN));
        assertSame(OidcAuthorizeDenyReason.POLICY_DENIED, OidcAuthorizeDenyReason.of(ErrorCode.POLICY_DENIED));
        assertSame(OidcAuthorizeDenyReason.MODE_UNKNOWN, OidcAuthorizeDenyReason.of(ErrorCode.OPERATION_NOT_ALLOWED));
        assertSame(OidcAuthorizeDenyReason.UNAUTHENTICATED, OidcAuthorizeDenyReason.of(ErrorCode.UNAUTHENTICATED));
        assertNull(OidcAuthorizeDenyReason.of(null));
        assertNull(OidcAuthorizeDenyReason.of(ErrorCode.TENANT_FORBIDDEN));
    }

    // ======================= 错误页文案 =======================

    @Test
    @DisplayName("EXPLICIT 缺授权行不能再讲成跨租户，且要给出下一步动作")
    void aMissingAppGrantIsNotReportedAsCrossTenant() {
        OidcAuthorizeErrorResponseHandler.Copy copy = deniedFor(OidcAuthorizeDenyReason.GRANT_REQUIRED);

        assertFalse(copy.detail().contains("不属于同一个租户"),
                "同租户的 EXPLICIT 拒绝被讲成用错租户，用户退出重登只会得到同一个假答案");
        assertTrue(copy.detail().contains("应用授权") && copy.detail().contains("ALL"),
                "这一类拒绝的处置办法是「去应用授权授一行」或「把授权模式改成 ALL」，页面必须写出来");
    }

    @Test
    @DisplayName("真跨租户那条保留原话，四种成因各自得到不同的话")
    void eachReasonGetsItsOwnCopy() {
        OidcAuthorizeErrorResponseHandler.Copy crossTenant = deniedFor(OidcAuthorizeDenyReason.CROSS_TENANT);
        assertTrue(crossTenant.detail().contains("不属于同一个租户"));
        assertTrue(crossTenant.detail().contains("重新登录"));

        assertNotEquals(crossTenant.title(), deniedFor(OidcAuthorizeDenyReason.POLICY_DENIED).title());
        assertNotEquals(crossTenant.title(), deniedFor(OidcAuthorizeDenyReason.MODE_UNKNOWN).title());
        assertNotEquals(crossTenant.title(), deniedFor(OidcAuthorizeDenyReason.UNAUTHENTICATED).title());
        assertNotEquals(deniedFor(OidcAuthorizeDenyReason.POLICY_DENIED).title(),
                deniedFor(OidcAuthorizeDenyReason.MODE_UNKNOWN).title());
    }

    @Test
    @DisplayName("没有标记的 access_denied 走通用文案：不替自己没把握的成因编理由")
    void anUnmarkedDenialStaysGeneric() {
        for (String uri : new String[]{null, "https://example.com/whatever"}) {
            OidcAuthorizeErrorResponseHandler.Copy copy = OidcAuthorizeErrorResponseHandler.copyOf("access_denied", uri);

            assertEquals("授权被拒绝", copy.title());
            assertFalse(copy.detail().contains("不属于同一个租户"),
                    "错误码相同不代表成因相同；断言成因需要标记，没标记就只说结论");
        }
    }

    @Test
    @DisplayName("其余错误码不受影响，仍按码取固定文案")
    void otherCodesKeepTheirOwnCopies() {
        assertEquals("应用未注册或已停用",
                OidcAuthorizeErrorResponseHandler.copyOf("invalid_client", null).title());
        assertEquals("登录请求参数不合法",
                OidcAuthorizeErrorResponseHandler.copyOf("invalid_request", null).title());
        assertEquals("授权无法继续", OidcAuthorizeErrorResponseHandler.copyOf(null, null).title());
    }

    private static OidcAuthorizeErrorResponseHandler.Copy deniedFor(OidcAuthorizeDenyReason reason) {
        return OidcAuthorizeErrorResponseHandler.copyOf("access_denied", reason.uri());
    }
}
