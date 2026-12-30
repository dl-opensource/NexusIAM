package com.nexusiam.auth.spi;

import com.nexusiam.identity.principal.UserPrincipal;

import java.util.Optional;

/**
 * 非人类身份凭证校验端口。由 NHI 模块实现，安全层只依赖此接口，
 * 保证 API Key / 服务账号 / Agent 令牌能在不引入模块耦合的前提下接入过滤链。
 */
public interface MachineCredentialValidator {

    /** 通过 X-Api-Key 头认证服务账号或 Agent。 */
    Optional<UserPrincipal> authenticateByApiKey(String apiKey);

    /**
     * 通过 Bearer 令牌认证。实现方可自行决定接受不透明 API Key
     * 还是 OAuth2 访问令牌；不支持时返回 empty。
     */
    Optional<UserPrincipal> authenticateByBearerToken(String token);

    /** 记录一次凭证使用，用于 API Key 用量审计与限流。 */
    default void recordUsage(UserPrincipal principal, String path, String method, int status, long durationMs) {
    }
}
