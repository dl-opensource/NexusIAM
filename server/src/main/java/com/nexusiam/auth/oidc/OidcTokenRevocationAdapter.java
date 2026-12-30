package com.nexusiam.auth.oidc;

import com.nexusiam.session.spi.TokenRevocationPort;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * {@link TokenRevocationPort} 的实现，把会话处置转成一次令牌批量吊销。
 *
 * <p>单独一个适配类而不是让 {@link OidcTokenGovernanceService} 直接 implements 端口：
 * 端口在 {@code session.spi}，实现在 {@code auth.oidc}，中间这一层让「会话模块只知道端口、
 * 令牌模块只提供实现」这件事在类型上看得见，也让端口将来若要加方法时不必动管控服务。</p>
 */
@Component
@RequiredArgsConstructor
public class OidcTokenRevocationAdapter implements TokenRevocationPort {

    private final OidcTokenGovernanceService governanceService;

    @Override
    public int revokeAllOfUser(Long tenantId, Long userId, String revokeSource, String reason, String actor) {
        // governanceService.revokeForDisposal 内部已捕获所有异常并留了日志，
        // 会话吊销不会因为令牌这边出错而回滚
        return governanceService.revokeForDisposal(tenantId, userId, revokeSource, reason, actor);
    }
}
