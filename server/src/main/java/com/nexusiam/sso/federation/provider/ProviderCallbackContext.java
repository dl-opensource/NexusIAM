package com.nexusiam.sso.federation.provider;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 回调阶段传给适配器的上下文：授权码 + 从 state 记录里恢复的一次性数据。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class ProviderCallbackContext {

    /** 授权码；CAS 场景为 null，改用 {@link #ticket}。 */
    private String authorizationCode;

    /** CAS 服务票据。 */
    private String ticket;

    /**
     * SAML 上游经 HTTP-POST 绑定提交的 {@code SAMLResponse} 表单字段（Base64，未解码）。
     *
     * <p>它是唯一一类「浏览器直接递交身份凭据」的回执，因此适配器内部必须把
     * 验签、时效、受众、Recipient 全部做完才能往下走。</p>
     */
    private String samlResponse;

    /** 回调带回的 state，必须与 Redis 中记录一致（由调用方校验后才进到这里）。 */
    private String state;

    /** authorize 阶段签发的 nonce，OIDC 类适配器要用它校验 id_token。 */
    private String nonce;

    /** 与 authorize 阶段完全一致的回调地址；不一致会导致上游换 token 失败。 */
    private String redirectUri;

    /** PKCE code_verifier。 */
    private String codeVerifier;

    /** authorize 阶段存下来的其它附加数据。 */
    @Builder.Default
    private Map<String, String> extraState = new LinkedHashMap<>();

    public String code() {
        return authorizationCode != null && !authorizationCode.isBlank() ? authorizationCode : ticket;
    }
}
