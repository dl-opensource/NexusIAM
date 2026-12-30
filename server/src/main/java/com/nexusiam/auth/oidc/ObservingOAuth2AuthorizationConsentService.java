package com.nexusiam.auth.oidc;

import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * {@link OAuth2AuthorizationConsentService} 的观测装饰器。
 *
 * <p>同意的<b>写入完全发生在 SAS 内部</b>：{@code OAuth2AuthorizationCodeRequestAuthenticationProvider}
 * 在用户点了「同意」之后自己调 {@code save}，我方代码从不主动写它
 * （{@code OAuth2ConsentController} 只读不写）。所以想审计「谁对哪个应用同意了哪些 scope」，
 * 除了装饰这个 Bean 没有别的口子。</p>
 *
 * <p>与 {@link ObservingOAuth2AuthorizationService} 一样<b>不是 {@code @Component}</b>：
 * 由 {@code SecurityConfig.authorizationConsentService(...)} 直接 new 出来作为那个 {@code @Bean}
 * 的返回值，保证该类型在上下文里仍然只有一个 Bean。</p>
 */
@Slf4j
public class ObservingOAuth2AuthorizationConsentService implements OAuth2AuthorizationConsentService {

    private final OAuth2AuthorizationConsentService delegate;
    private final OidcTokenRecordService recorder;
    private final OidcTokenProperties properties;

    public ObservingOAuth2AuthorizationConsentService(OAuth2AuthorizationConsentService delegate,
                                                      OidcTokenRecordService recorder,
                                                      OidcTokenProperties properties) {
        this.delegate = delegate;
        this.recorder = recorder;
        this.properties = properties;
    }

    @Override
    public void save(OAuth2AuthorizationConsent authorizationConsent) {
        OidcRequestContext context = capture();
        delegate.save(authorizationConsent);
        record(authorizationConsent, true, context);
    }

    @Override
    public void remove(OAuth2AuthorizationConsent authorizationConsent) {
        OidcRequestContext context = capture();
        delegate.remove(authorizationConsent);
        record(authorizationConsent, false, context);
    }

    @Override
    public OAuth2AuthorizationConsent findById(String registeredClientId, String principalName) {
        return delegate.findById(registeredClientId, principalName);
    }

    private OidcRequestContext capture() {
        if (!properties.isEnabled()) {
            return null;
        }
        try {
            return OidcRequestContext.current();
        } catch (RuntimeException e) {
            log.debug("捕获同意事件的请求上下文失败: {}", e.getMessage());
            return null;
        }
    }

    /** 先委托后记录；记录失败只留日志，绝不影响同意本身。 */
    private void record(OAuth2AuthorizationConsent consent, boolean granted, OidcRequestContext context) {
        if (!properties.isEnabled() || consent == null) {
            return;
        }
        try {
            recorder.observeConsent(consent.getRegisteredClientId(), consent.getPrincipalName(),
                    scopesOf(consent), granted, context);
        } catch (RuntimeException e) {
            log.debug("记录 OIDC 授权同意失败: {}", e.getMessage());
        }
    }

    /**
     * 同意过的 scope。
     *
     * <p>{@code OAuth2AuthorizationConsent.getScopes()} 内部就是把 {@code SCOPE_} 前缀的
     * {@code GrantedAuthority} 剥出名字（{@code OAuth2ConsentController} 读的也是它），
     * 与 JDBC 实现落到 {@code oauth2_authorization_consent.authorities} 那一列的是同一份数据。</p>
     */
    static Set<String> scopesOf(OAuth2AuthorizationConsent consent) {
        Set<String> scopes = consent == null ? null : consent.getScopes();
        return scopes == null ? Set.of() : new LinkedHashSet<>(scopes);
    }
}
