package com.nexusiam.sso.federation.provider;

import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.sso.federation.vo.UpstreamTestResultVO;

/**
 * 上游身份提供方适配器。
 *
 * <p>三个方法对应三段生命周期：</p>
 * <ol>
 *   <li>{@link #catalog()} —— 管理端动态表单的字段契约。<b>必须与 {@code authenticate} 实际读取的
 *       键严格一致</b>，否则会出现「表单填了但后端读不到」的静默故障。</li>
 *   <li>{@link #planAuthorize} —— 构造上游授权页地址。state/nonce 由调用方生成并保管，
 *       适配器只负责把它们放进 URL。</li>
 *   <li>{@link #authenticate} —— 用授权码换 token、取 userinfo，归一化成 {@link ProviderUserInfo}。</li>
 * </ol>
 *
 * <p>所有出站 HTTP 必须走 {@link FederationHttpClient}：它统一设置连接/读取超时、
 * 限制重试次数、做 SSRF 拦截，并把上游原始错误保留下来。适配器不得自行 new 连接。</p>
 */
public interface ProviderAdapter {

    /** 该适配器负责的 {@code nxi_upstream_idp.type} 值，大写。 */
    String type();

    /** 配置契约。 */
    ProviderCatalogVO catalog();

    /** 构造上游授权页跳转地址。 */
    AuthorizePlan planAuthorize(ProviderConfig config, String redirectUri, String state, String nonce);

    /** 完成授权码换 token + 取用户信息，归一化返回。 */
    ProviderUserInfo authenticate(ProviderConfig config, ProviderCallbackContext context);

    /**
     * 真实地连一次上游，验证 client_id/secret 配对了没有。
     *
     * <p>不允许返回硬编码的 success：这里必须实际发出请求，并把上游返回的错误原文带回来。</p>
     */
    UpstreamTestResultVO verify(ProviderConfig config);
}
