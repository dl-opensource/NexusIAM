package com.nexusiam.auth.oidc;

import com.nexusiam.auth.oidc.entity.OidcTokenRecordEntity;
import com.nexusiam.identity.principal.UserPrincipal;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * {@link OAuth2AuthorizationService} 的观测装饰器。
 *
 * <p>这是整条 OIDC 链路上<b>唯一</b>的状态变更挂载点，而且是穷举验证过的：SAS 1.3.3 的 jar 里
 * 只有 12 个类调用 {@code save}/{@code remove}，没有任何其它写入路径；同时它<b>一处
 * {@code ApplicationEvent} 都不发</b>，所以事件监听这条路根本不存在。除 fork 之外只有装饰。</p>
 *
 * <p><b>为什么不是 {@code @Component}</b>：它由 {@code SecurityConfig.authorizationService(...)}
 * 直接 new 出来并作为那个 {@code @Bean} 的返回值，好让上下文里 {@code OAuth2AuthorizationService}
 * 这个类型<b>仍然只有一个 Bean</b>——SAS 的 configurer 是按类型取的，多一个就取不到；
 * {@code OAuth2ConsentController} 也注入它，拿到装饰器同样透明（它只调 {@code findByToken}）。
 * 同一个理由也是 {@code AppClientSecretEncoder} 绝不能注册成 {@code @Bean} 的原因。</p>
 *
 * <p><b>顺序：先委托，后记录。</b>委托抛出的异常一律原样往外传——观测失败可以忍，
 * 令牌签发失败不能忍，反过来则绝对不行。记录本身全程包在 try/catch 里，
 * 照 {@code MachineCredentialFilter} 的 finally 写法。</p>
 */
@Slf4j
public class ObservingOAuth2AuthorizationService implements OAuth2AuthorizationService {

    private final OAuth2AuthorizationService delegate;
    private final OidcTokenRecordService recorder;
    private final OidcTokenProperties properties;

    public ObservingOAuth2AuthorizationService(OAuth2AuthorizationService delegate,
                                               OidcTokenRecordService recorder,
                                               OidcTokenProperties properties) {
        this.delegate = delegate;
        this.recorder = recorder;
        this.properties = properties;
    }

    @Override
    public void save(OAuth2Authorization authorization) {
        Observation observation = observeBefore(authorization, false);
        delegate.save(authorization);
        if (observation == null) {
            return;
        }
        // /oauth2/revoke 恒回 200（RFC 7009 要求「令牌不存在」也回 200），
        // 端点过滤器光看状态分不清「吊销成功」与「吊销了一个不存在的令牌」。
        // 这里把命中的授权 id 挂回 request，过滤器在 finally 里读它。
        markRevocationHit(observation);
        flush(observation);
    }

    @Override
    public void remove(OAuth2Authorization authorization) {
        Observation observation = observeBefore(authorization, true);
        delegate.remove(authorization);
        if (observation != null) {
            flush(observation);
        }
    }

    @Override
    public OAuth2Authorization findById(String id) {
        return delegate.findById(id);
    }

    @Override
    public OAuth2Authorization findByToken(String token, OAuth2TokenType tokenType) {
        // 刻意不记录：findByToken 同时被内省、吊销、授权码换令牌、同意页的 state 查询调用，
        // 在这里记等于把每一次令牌端点交互都复制一份，而且分不清是谁在查。
        // 内省那一跳由端点过滤器记（SAS 内省时从不写库，仅过滤器可观测）。
        return delegate.findByToken(token, tokenType);
    }

    /**
     * 委托之前把落库要用的东西全部抽出来。
     *
     * <p>必须同步做：{@code OAuth2Authorization.getAttributes()} 返回的是可变 Map，
     * 不能假设它在 {@code save} 返回、控制权交回 SAS 之后还保持原样。
     * 抽出来的都是不可变的普通值（哈希、时间戳、字符串），可以安全地交给异步线程。</p>
     *
     * @return 总闸关闭或抽取失败时返回 null，此时完全退化成透传
     */
    private Observation observeBefore(OAuth2Authorization authorization, boolean removal) {
        if (!properties.isEnabled() || authorization == null) {
            return null;
        }
        try {
            OidcRequestContext context = OidcRequestContext.current();
            OidcTokenRecordService.TokenSnapshot snapshot = OidcTokenRecordService.snapshotOf(authorization);
            UserPrincipal principal = OidcTokenRecordService.principalOf(authorization);
            OidcTokenRecordEntity existing = recorder.loadExisting(snapshot.authorizationId());
            OidcTokenPhaseClassifier.SaveOutcome outcome = removal
                    ? OidcTokenPhaseClassifier.classifyRemove(context.endpoint())
                    : OidcTokenPhaseClassifier.classifySave(authorization,
                    existing == null ? null : existing.getTokenIssuedAt(),
                    context.endpoint(), context.grantType(), OidcRevocationScope.currentSource());
            return new Observation(existing, snapshot, outcome, context, principal,
                    OidcTokenPhaseClassifier.isRevoke(context.endpoint()));
        } catch (RuntimeException e) {
            log.debug("抽取 OIDC 授权快照失败，本次跳过记录: {}", e.getMessage());
            return null;
        }
    }

    private void markRevocationHit(Observation observation) {
        if (!observation.revocationEndpoint()) {
            return;
        }
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        if (attributes instanceof ServletRequestAttributes servletAttributes) {
            servletAttributes.getRequest().setAttribute(OidcRequestContext.ATTR_REVOKED_AUTHORIZATION_ID,
                    observation.snapshot().authorizationId());
        }
    }

    /**
     * 把素材交给异步落库。
     *
     * <p>这里不 try/catch：{@code observe} 是 {@code @Async} 的，异常发生在异步线程里，
     * 且它自身已 swallow-and-log。需要在此兜底的是 {@link #observeBefore}，
     * 那一段运行在协议线程上。</p>
     */
    private void flush(Observation observation) {
        recorder.observe(observation.existing(), observation.snapshot(), observation.outcome(),
                observation.context(), observation.principal());
    }

    /** 一次 save/remove 的全部素材，都在请求线程上抽好，随后整体交给异步落库。 */
    private record Observation(OidcTokenRecordEntity existing,
                               OidcTokenRecordService.TokenSnapshot snapshot,
                               OidcTokenPhaseClassifier.SaveOutcome outcome,
                               OidcRequestContext context,
                               UserPrincipal principal,
                               boolean revocationEndpoint) {
    }
}
