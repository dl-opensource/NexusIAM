package com.nexusiam.auth.oidc;

import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEvents;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

/**
 * 应用消失时，一并终结其名下的 OIDC 令牌台账。
 *
 * <p><b>补的是一个绕过观测的写入路径。</b>{@code OidcClientRegistrar.remove} 用
 * {@code jdbcTemplate} 硬删 {@code oauth2_authorization}、{@code oauth2_authorization_consent}、
 * {@code oauth2_registered_client} 三张表，<b>完全不经过 {@code OAuth2AuthorizationService}</b>，
 * 所以装饰器一次都看不到。不补这一步会在台账里留下大量 {@code status=ACTIVE} 的失效行：
 * 管控页面仍列出它们、{@code /userinfo} 继续放行它们、{@code APP_DELETED} 这个吊销来源永远不可达。</p>
 *
 * <p><b>为什么走事件而不是直接在 {@code OidcClientRegistrar} 里调用</b>：那样会使 {@code app} 包
 * 反向依赖 {@code auth.oidc}，而这两个包之间只有 {@code auth → app} 一个方向
 * （{@code SecurityConfig} 用了 {@code AppClientSecretEncoder} 与 {@code OidcClaimCatalog}）。
 * 事件监听不新增依赖方向，而且是本仓既有的做法（{@code SessionRevocationListener}、
 * {@code AccountDisposalListener} 都是这个形状）。</p>
 *
 * <p><b>为什么 {@code APP_UPDATED} 也要监听</b>：注册客户端被删除不止「应用被删除」一种情况。
 * {@code OidcClientRegistrar.sync} 在协议换成 SAML2 / CAS / JWT、应用被停用或归档、
 * client_id 被更换这三种情况下都会调用 {@code remove}，而它们发出的都是 {@code app.updated}。
 * 仅凭事件类型无法区分，因此用 {@link OidcTokenGovernanceService#appOidcClientMissing}
 * 这一个判据统一覆盖：注册客户端仍存在时不做处理，不存在时终结台账。</p>
 *
 * <p>{@code AFTER_COMMIT}：应用变更已落库、注册客户端已删除后才执行。
 * 在事务内执行时，回滚后台账已被标为吊销，那批令牌无法恢复。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AppRemovalTokenListener {

    private final OidcTokenGovernanceService governanceService;

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onIdentityEvent(IdentityEvent event) {
        if (event == null) {
            return;
        }
        String type = event.getEventType();
        boolean deleted = IdentityEvents.APP_DELETED.equals(type);
        if (!deleted && !IdentityEvents.APP_UPDATED.equals(type)) {
            return;
        }
        Long appId = asLong(event.getPayload().get("appId"));
        if (appId == null) {
            return;
        }
        try {
            if (deleted) {
                governanceService.markRevokedByAppId(appId, "应用已删除");
                return;
            }
            // 编辑应用是高频动作，绝大多数情况下注册客户端还在，此时必须是零副作用：
            // 轮换密钥、改回调地址、改令牌有效期都不该动用户手里的令牌
            if (governanceService.appOidcClientMissing(appId)) {
                governanceService.markRevokedByAppId(appId,
                        "应用的 OIDC 注册客户端已注销（协议变更、应用停用或 client_id 更换）");
            }
        } catch (RuntimeException e) {
            log.warn("应用变更后同步 OIDC 令牌台账失败: appId={}, eventType={}, err={}",
                    appId, type, e.getMessage());
        }
    }

    private static Long asLong(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value instanceof String text && !text.isBlank()) {
            try {
                return Long.parseLong(text.trim());
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }
}
