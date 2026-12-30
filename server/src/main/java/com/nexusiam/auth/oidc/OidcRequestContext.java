package com.nexusiam.auth.oidc;

import com.nexusiam.common.api.TraceContext;
import com.nexusiam.common.util.IpUtils;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * 协议请求的维度快照。
 *
 * <p><b>必须在请求线程上捕获</b>：{@code RequestContextHolder} 是 ThreadLocal，
 * {@code AsyncConfig} 的 TaskDecorator 只传 MDC、租户上下文与安全上下文，不传它
 * （{@code NhiUsageRecorder.RequestInfo} 是同一个理由、同一个写法）。装饰器与端点过滤器都在
 * 请求线程上调用 {@link #capture}，随后把结果交给异步落库。</p>
 *
 * <p>{@code clientId} 有两个来源：{@code client_secret_post} 与授权端点走表单/查询参数，
 * {@code client_secret_basic} 走 {@code Authorization} 头。读参数是安全的——SAS 自己也用
 * {@code OAuth2EndpointUtils.getFormParameters}，底层是 {@code request.getParameterMap()}，
 * Tomcat 解析一次就缓存，先后读到的是同一份。<b>Basic 头里冒号后面那半段是客户端密钥，
 * 解出来只用于定位冒号，绝不进日志、不进记录、不进异常消息。</b></p>
 */
public record OidcRequestContext(String endpoint, String clientId, String grantType, String scope,
                                 String ip, String userAgent, String sessionId, String traceId) {

    /** 过滤器把自己捕获的这份挂在 request 上，装饰器直接复用，避免两边各解一次 Basic 头。 */
    public static final String ATTRIBUTE = OidcRequestContext.class.getName();

    /**
     * 装饰器在 {@code /oauth2/revoke} 上真的作废了一条授权时，把授权 id 写进这个属性。
     *
     * <p>RFC 7009 要求「令牌不存在」也回 200，SAS 于是既不写库也不留痕——
     * 光看响应状态分不清「吊销成功」与「吊销了一个不存在的令牌」。过滤器在 finally 里读这个属性：
     * 有值就是真吊销，没值就是 {@code REVOKE_UNKNOWN_TOKEN}。</p>
     */
    public static final String ATTR_REVOKED_AUTHORIZATION_ID = OidcRequestContext.class.getName() + ".revoked";

    /**
     * RP-Initiated Logout 成功后，{@link OidcLogoutResponseHandler} 把已认证的
     * {@code OidcLogoutAuthenticationToken} 挂在这个属性上。
     *
     * <p>登出这一跳必须靠它才归得到人：{@code OidcLogoutAuthenticationProvider} 从不写库，
     * 装饰器看不见；而 {@code /connect/logout} 的 {@code client_id} 参数是可选的，
     * 权威的客户端在 id_token 的 {@code aud} 里、主体在令牌的 principal 上，
     * 都只有响应处理器够得着。</p>
     */
    public static final String ATTR_LOGOUT_TOKEN = OidcRequestContext.class.getName() + ".logout";

    private static final String UNKNOWN_ENDPOINT = "/";
    private static final String BASIC_PREFIX = "Basic ";

    public static OidcRequestContext unknown() {
        return new OidcRequestContext(UNKNOWN_ENDPOINT, null, null, null, null, null, null,
                TraceContext.currentTraceId());
    }

    /** 读当前请求线程上的协议上下文；非 HTTP 线程回落到 {@link #unknown()}。 */
    public static OidcRequestContext current() {
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        if (!(attributes instanceof ServletRequestAttributes servletAttributes)) {
            return unknown();
        }
        HttpServletRequest request = servletAttributes.getRequest();
        Object cached = request.getAttribute(ATTRIBUTE);
        if (cached instanceof OidcRequestContext context) {
            return context;
        }
        return capture(request);
    }

    public static OidcRequestContext capture(HttpServletRequest request) {
        if (request == null) {
            return unknown();
        }
        String userAgent = request.getHeader("User-Agent");
        // 授权端点上有会话（用户已登录），令牌端点上通常没有——那是应用后端发起的
        String sessionId = request.getSession(false) == null ? null : request.getSession(false).getId();
        return new OidcRequestContext(
                truncate(request.getRequestURI(), 64),
                resolveClientId(request),
                truncate(param(request, "grant_type"), 100),
                truncate(param(request, "scope"), 1000),
                IpUtils.clientIp(request),
                userAgent == null ? null : truncate(userAgent, 512),
                sessionId,
                TraceContext.currentTraceId());
    }

    /**
     * 同一条链上有多个过滤器要看这份快照时用它：先到的捕获并挂上，后到的直接复用。
     * 与 {@link #current()} 的区别是不依赖 {@code RequestContextHolder}，
     * 因此在本链最前面（安全上下文尚未建立）也能用。
     */
    public static OidcRequestContext captureOrReuse(HttpServletRequest request) {
        if (request != null && request.getAttribute(ATTRIBUTE) instanceof OidcRequestContext cached) {
            return cached;
        }
        OidcRequestContext context = capture(request);
        if (request != null) {
            request.setAttribute(ATTRIBUTE, context);
        }
        return context;
    }

    private static String resolveClientId(HttpServletRequest request) {
        String fromParameter = param(request, "client_id");
        if (fromParameter != null && !fromParameter.isBlank()) {
            return truncate(fromParameter, 100);
        }
        return truncate(clientIdOfBasicHeader(request.getHeader("Authorization")), 100);
    }

    /**
     * 从 {@code Authorization: Basic …} 里只取 client_id。
     *
     * <p>解不出来一律返回 null，不抛异常：这是一条观测路径，
     * 一个畸形请求头不该让令牌签发失败。</p>
     */
    static String clientIdOfBasicHeader(String header) {
        if (header == null || !header.regionMatches(true, 0, BASIC_PREFIX, 0, BASIC_PREFIX.length())) {
            return null;
        }
        try {
            String decoded = new String(Base64.getDecoder()
                    .decode(header.substring(BASIC_PREFIX.length()).trim()), StandardCharsets.UTF_8);
            int colon = decoded.indexOf(':');
            String rawId = colon < 0 ? decoded : decoded.substring(0, colon);
            // RFC 6749 §2.3.1：Basic 里的 client_id 与 client_secret 都是 form-urlencoded
            return URLDecoder.decode(rawId, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException | IndexOutOfBoundsException e) {
            return null;
        }
    }

    /**
     * 读一个请求参数。
     *
     * <p>对 {@code application/x-www-form-urlencoded} 的 POST，这一次调用会让 Tomcat 解析并缓存整个表单，
     * SAS 随后从 {@code getParameterMap()} 读到的是同一份缓存，因此不会破坏
     * {@code client_secret_post} 的客户端认证。JSON 请求体不触发这一次解析，
     * 因此往本链上加一个收 JSON 的端点也不会被这里读到参数。</p>
     */
    private static String param(HttpServletRequest request, String name) {
        try {
            return request.getParameter(name);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}
