package com.nexusiam.sso.cas.support;

/**
 * CAS 规范定义的错误码。校验失败时必须放在
 * {@code <cas:authenticationFailure code="...">} 中，HTTP 状态码保持 200 ——
 * 老版本 CAS 客户端只解析 XML 里的 code，返回 4xx 会让它们直接崩溃。
 */
public final class CasErrorCodes {

    /** 必填参数缺失或格式非法 */
    public static final String INVALID_REQUEST = "INVALID_REQUEST";

    /** 票据不存在、已过期或已被消费 */
    public static final String INVALID_TICKET = "INVALID_TICKET";

    /** 校验请求里的 service 与签发票据时绑定的 service 不一致 */
    public static final String INVALID_SERVICE = "INVALID_SERVICE";

    /** pgtUrl 不是 HTTPS、不在白名单内、解析到内网地址或回调握手失败 */
    public static final String INVALID_PROXY_CALLBACK = "INVALID_PROXY_CALLBACK";

    /** service 未在注册表中登记或未启用 */
    public static final String UNAUTHORIZED_SERVICE = "UNAUTHORIZED_SERVICE";

    /**
     * 应用授权模式拒绝：服务本身已登记且启用，但当前账号无权进入它关联的应用
     * （EXPLICIT 无授权行 / POLICY 拒绝 / 无法识别的模式）。
     *
     * <p>这个码<b>只出现在审计与 /cas/login 的拒绝页上</b>，不会出现在校验响应里——
     * CAS 规范没有为「登录者无权进入该应用」定义码，向
     * {@code <cas:authenticationFailure>} 写入自定义码会使旧客户端把它当成未知错误。</p>
     */
    public static final String ACCESS_DENIED = "ACCESS_DENIED";

    /** 需要重新认证（renew）但凭据不满足 */
    public static final String INVALID_CREDENTIALS = "INVALID_CREDENTIALS";

    private CasErrorCodes() {
    }
}
