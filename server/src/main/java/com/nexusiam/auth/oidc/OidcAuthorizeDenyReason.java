package com.nexusiam.auth.oidc;

import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.common.api.ErrorCode;

import java.util.Locale;

/**
 * 授权端点上「系统主动拒绝」的原因标记。
 *
 * <p><b>为什么要它。</b>{@link OidcTenantIsolationProvider} 的四条拒绝与
 * {@link AppAccessGuard} 的三种判定全都汇到同一个协议错误码 {@code access_denied}，
 * 而 {@link OidcAuthorizeErrorResponseHandler} 只能按错误码取文案，因此
 * 「应用是 EXPLICIT 且该主体未被授权」这种最常见的情形被渲染为
 * 「登录账号与应用不属于同一个租户，请退出后用对应租户的账号重新登录」。
 * 用户按该提示退出重登后回到同一个页面，得到同一个错误结论。
 * 对应的日志是 {@code 拒绝应用授权模式判定: tenantId=1 errorCode=FORBIDDEN}
 * （主体与应用同租户），页面却提示跨租户。</p>
 *
 * <p><b>为什么挂在 {@code OAuth2Error.uri} 上而不是换错误码。</b>错误码是协议字段：
 * {@code access_denied} 是 RFC 6749 §4.1.2.1 为「资源所有者或服务器拒绝授权」定义的值，
 * 换成自定义码会使 RP 侧的标准错误处理无法识别，也会使
 * {@code OidcEndpointObservationFilter} 按码做的分类一起失效。
 * {@code error_uri} 在规范里是「面向人的补充说明地址」，而 RFC 允许 URI 引用，
 * URN 是合法的 URI 引用，因此这里放一个本平台命名空间下的 URN：
 * 它不会被当作可点击地址渲染（页面上只输出固定词表），也不会传给 RP，
 * 拒绝路径的令牌参数恒为 {@code null}，{@code redirectToClientIfPossible} 直接短路。</p>
 *
 * <p><b>安全边界。</b>{@link #fromUri} 只认本枚举产出的字面量，任何别的内容一律返回
 * {@code null}，由调用方回落到通用文案。这一条不能省：{@code error_uri} 是错误对象上的自由文本，
 * 未来若有第三个地方造出 {@code access_denied} 并塞了 URL 进来，
 * 直接把它渲染进页面就等于把外部可控字符串交给了浏览器。</p>
 */
public enum OidcAuthorizeDenyReason {

    /** 主体租户与应用租户不相等，且两个租户之间没有生效的联邦授权。 */
    CROSS_TENANT,
    /**
     * 两个租户之间有生效的联邦授权，但发起登录的应用不在它的 {@code allowed_app_ids} 里。
     * 与 {@link #CROSS_TENANT} 分开：那一条的处置是「换账号」，这一条换账号也没用，
     * 要平台管理员把应用加进联邦授权的应用清单。
     */
    FEDERATION_APP_DENIED,
    /** 应用授权模式为 EXPLICIT，而主体在 {@code nxi_app_grant} 里没有对应行。 */
    GRANT_REQUIRED,
    /** 应用授权模式为 POLICY，PDP 判出不允许登录这个应用。 */
    POLICY_DENIED,
    /** {@code nxi_app.authorization_mode} 是一个认不出来的值。 */
    MODE_UNKNOWN,
    /** 判定所需主体缺失，无法回答「谁要登录这个应用」。 */
    UNAUTHENTICATED;

    private static final String URN_PREFIX = "urn:nexusiam:authorize-denied:";

    /** 写进 {@code OAuth2Error.uri} 的标记，与 {@link #fromUri} 一一对应。 */
    public String uri() {
        return URN_PREFIX + name().toLowerCase(Locale.ROOT).replace('_', '-');
    }

    /**
     * {@code AppAccessGuard} 的拒绝码翻译成原因标记。
     *
     * <p>{@code FORBIDDEN} 对应 guard 里 {@code explicit()} 那一条唯一出口，
     * 未识别的错误码返回 {@code null}：给出通用文案优于为 guard 的新分支推测一个成因。</p>
     */
    public static OidcAuthorizeDenyReason of(ErrorCode errorCode) {
        if (errorCode == null) {
            return null;
        }
        return switch (errorCode) {
            case FORBIDDEN -> GRANT_REQUIRED;
            case POLICY_DENIED -> POLICY_DENIED;
            case OPERATION_NOT_ALLOWED -> MODE_UNKNOWN;
            case UNAUTHENTICATED -> UNAUTHENTICATED;
            default -> null;
        };
    }

    /** 从 {@code error_uri} 取回原因；前缀不符或后缀不认识时返回 {@code null}，绝不返回猜测值。 */
    public static OidcAuthorizeDenyReason fromUri(String uri) {
        if (uri == null || !uri.startsWith(URN_PREFIX)) {
            return null;
        }
        String slug = uri.substring(URN_PREFIX.length()).replace('-', '_').toUpperCase(Locale.ROOT);
        for (OidcAuthorizeDenyReason reason : values()) {
            if (reason.name().equals(slug)) {
                return reason;
            }
        }
        return null;
    }
}
