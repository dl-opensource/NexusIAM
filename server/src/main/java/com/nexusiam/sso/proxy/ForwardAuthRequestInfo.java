package com.nexusiam.sso.proxy;

import lombok.Builder;
import lombok.Data;

/**
 * 从代理子请求头里还原出来的「被代理的原始请求」信息。
 *
 * <p>网关发过来的头并不统一，本类是归一化后的结果，判定与试算（simulate）都只依赖它，
 * 不再直接读 HttpServletRequest，从而保证两条路径逻辑完全一致。</p>
 */
@Data
@Builder
public class ForwardAuthRequestInfo {

    /** http / https，来自 X-Forwarded-Proto / X-Forwarded-Scheme，缺失时取容器值 */
    private String scheme;

    /** 原始 Host（可能带端口），用于拼回完整 URL */
    private String hostHeader;

    /** 小写、去端口的 host，用于与 match_host 比对 */
    private String matchHost;

    /** 原始路径，始终以 / 开头，不含 query */
    private String path;

    /** 原始 query string，可能为 null */
    private String query;

    /** 原始方法，来自 X-Forwarded-Method / X-Original-Method，缺失时取子请求自身方法 */
    private String method;

    /** 还原出的完整原始 URL：scheme://hostHeader/path?query */
    private String originalUrl;

    /** 路径信息取自哪个头，便于运维排查「网关到底发了什么」 */
    private String pathSourceHeader;

    /** 是否检测到了任何代理原始 URL 头；false 表示这可能是浏览器直连本端点 */
    private boolean fromProxyHeader;

    /** Accept 头是否包含 text/html（顶级浏览器导航的典型特征） */
    private boolean acceptHtml;

    /** 网关是否显式声明 X-Auth-Mode: subrequest */
    private boolean explicitSubrequest;

    /** 网关是否显式声明 X-Auth-Mode: browser */
    private boolean explicitBrowser;

    /**
     * 调用方是否在本端点上带了 {@code ?redirect=1}。
     *
     * <p>Traefik 的 {@code forwardAuth} 没有给授权请求追加自定义头的开关，
     * 所以无法发送 {@code X-Auth-Mode: browser}；这个查询参数是它唯一的「未登录时直接 302」开关。
     * Traefik 会把授权服务的非 2xx 响应原样返回客户端，浏览器能跟随该 302。
     * Nginx / Envoy 的子请求会把 3xx 当成错误，<b>绝不能</b>用这个参数。</p>
     */
    private boolean redirectParam;

    /**
     * 是否按子请求处理。
     *
     * <p>Nginx {@code auth_request} 只接受 2xx / 401 / 403，子请求返回 3xx 会被 Nginx 当成 500，
     * 所以子请求模式下本端点<b>绝不能</b>重定向。这里比「有原始 URI 头且 Accept 不含 text/html」
     * 的直觉判断更保守：只要检测到了代理原始 URL 头，除非网关显式声明 {@code X-Auth-Mode: browser}
     * 或调用方带了 {@code ?redirect=1}，一律按子请求处理。原因是 Nginx 的 auth_request 子请求
     * 会原样继承浏览器发来的 {@code Accept: text/html,...}，按 Accept 判断会把真实的子请求
     * 误判成浏览器直连并返回 302，最终表现为上游 500。</p>
     */
    private boolean subrequest;

    /**
     * 是否允许在未认证时用 302 代替 401。为 true 的条件是：网关没有显式声明
     * {@code X-Auth-Mode: subrequest}，且满足以下任一——显式声明 {@code X-Auth-Mode: browser}、
     * 带了 {@code ?redirect=1}、或者是浏览器直连本端点（没有任何代理原始 URL 头）且 Accept 含 text/html。
     */
    private boolean redirectAllowed;

    /** 还原过程中发现的异常（例如原始 URL 头里含换行），仅作提示，不阻断判定 */
    private String warning;
}
