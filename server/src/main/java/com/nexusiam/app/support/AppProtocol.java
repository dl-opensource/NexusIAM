package com.nexusiam.app.support;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;

/**
 * 应用协议枚举。DDL 注释里 SAML 写作 "SAML"，此处以 SAML2 为规范值并兼容旧写法。
 */
public enum AppProtocol {

    OIDC,
    SAML2,
    CAS,
    JWT,
    PROXY,
    FORWARD_AUTH,
    OAUTH2_PROXY,
    API;

    /** 需要签发 client_id / client_secret 的协议。 */
    public boolean requiresClientCredential() {
        return this == OIDC || this == OAUTH2_PROXY || this == API;
    }

    /** 需要校验回调地址的协议。 */
    public boolean supportsRedirectUri() {
        return this == OIDC || this == OAUTH2_PROXY || this == API || this == PROXY || this == FORWARD_AUTH;
    }

    /**
     * 会签发带 {@code sub} 的 JWT、因而适配「按应用配置 sub 来源」的协议。
     *
     * <p>比 {@link #requiresClientCredential()} 多出 {@link #JWT} 一档：JWT 直发没有 client 凭据、
     * 也没有注册客户端，但它的令牌里同样有 {@code sub}，而接入方正是拿这个值索引自己的本地账号。
     * 少这一档的后果很具体 —— 界面上配置了 {@code subSource} 却在校验里被静默丢弃，
     * 令牌里永远只有数字主键。</p>
     */
    public boolean supportsSubjectSource() {
        return requiresClientCredential() || this == JWT;
    }

    /** 会真正读出 {@code jwt_config} 的协议：JWT 直发是它唯一的读者。 */
    public boolean issuesDirectTokens() {
        return this == JWT;
    }

    public static AppProtocol parse(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new BizException(ErrorCode.PROTOCOL_UNSUPPORTED, "应用协议不能为空");
        }
        String normalized = raw.trim().toUpperCase().replace('-', '_');
        if ("SAML".equals(normalized)) {
            normalized = SAML2.name();
        }
        for (AppProtocol protocol : values()) {
            if (protocol.name().equals(normalized)) {
                return protocol;
            }
        }
        throw new BizException(ErrorCode.PROTOCOL_UNSUPPORTED, "不支持的应用协议: " + raw);
    }
}
