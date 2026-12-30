package com.nexusiam.sso.federation.provider;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * OAuth2/OIDC 令牌响应。
 *
 * <p>{@code raw} 保留上游原文（去掉凭据后）用于错误诊断；
 * {@code accessToken}/{@code idToken} 等字段绝不会被写进日志或审计。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class ProviderTokenResponse {

    private String accessToken;
    private String tokenType;
    private Integer expiresIn;
    private String refreshToken;
    private String idToken;
    private String scope;

    /** 上游额外返回的非敏感字段，例如微信的 openid/unionid、企业微信的 userid。 */
    @Builder.Default
    private Map<String, Object> extras = new LinkedHashMap<>();

    public String extra(String key) {
        Object value = extras.get(key);
        return value == null || String.valueOf(value).isBlank() ? null : String.valueOf(value).trim();
    }

    /** 从任意结构化响应构造，自动识别各家字段名的差异。 */
    public static ProviderTokenResponse from(Map<String, Object> source) {
        ProviderTokenResponseBuilder builder = ProviderTokenResponse.builder()
                .accessToken(FederationHttpResponse.pick(source, "access_token", "accessToken"))
                .tokenType(FederationHttpResponse.pick(source, "token_type", "tokenType"))
                .refreshToken(FederationHttpResponse.pick(source, "refresh_token", "refreshToken"))
                .idToken(FederationHttpResponse.pick(source, "id_token", "idToken"))
                .scope(FederationHttpResponse.pick(source, "scope"));
        String expiresIn = FederationHttpResponse.pick(source, "expires_in", "expiresIn", "expireIn");
        if (expiresIn != null) {
            try {
                builder.expiresIn((int) Double.parseDouble(expiresIn));
            } catch (NumberFormatException ignored) {
                // 上游给了非数字的过期时间，不影响主流程，忽略即可
                builder.expiresIn(null);
            }
        }
        Map<String, Object> extras = new LinkedHashMap<>();
        source.forEach((key, value) -> {
            if (!RESERVED.contains(key)) {
                extras.put(key, value);
            }
        });
        builder.extras(extras);
        return builder.build();
    }

    private static final List<String> RESERVED = List.of(
            "access_token", "accessToken", "token_type", "tokenType", "expires_in", "expiresIn", "expireIn",
            "refresh_token", "refreshToken", "id_token", "idToken", "scope");
}
