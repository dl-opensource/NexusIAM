package com.nexusiam.auth.oidc.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 个人设置「我已授权的应用」里的一行：一个用户对一个应用的授权汇总。
 *
 * <p>从台账按 {@code (user_id, app_id)} 聚合而来，不是从 {@code oauth2_authorization_consent} 来的——
 * 后者只有 {@code (registered_client_id, principal_name)} 两个键，而 {@code principal_name} 是
 * <b>可改可复用的登录名</b>，用户改个名就对不上号了。台账里的 {@code user_id} 才是不变的那个。</p>
 *
 * <p>不需要同意页的应用（{@code requireAuthorizationConsent=false}）也会出现在这里，
 * 因为用户确实授权它拿到了令牌；此时 {@code consentAt} 为空，撤回的动作只是吊销令牌。</p>
 */
@Data
@Builder
@Schema(description = "我授权过的应用")
public class OidcAuthorizedAppVO {

    private Long appId;

    @Schema(description = "应用名。应用被删之后台账里仍留着当时那份，因此可能查不到对应应用")
    private String appName;

    private String clientId;

    @Schema(description = "同意过的 scope，逗号连接；从未需要同意时为空")
    private String scopes;

    @Schema(description = "该应用名下仍处于可吊销状态的授权数")
    private Integer liveTokens;

    @Schema(description = "该应用名下的授权总数")
    private Integer totalTokens;

    @Schema(description = "第一次拿到令牌的时间")
    private LocalDateTime firstIssuedAt;

    @Schema(description = "最近一次拿到令牌的时间")
    private LocalDateTime lastIssuedAt;

    @Schema(description = "同意时间；不需要同意页的应用为空")
    private LocalDateTime consentAt;

    @Schema(description = "这些授权对应的台账主键，撤回时按它逐条吊销")
    private List<Long> recordIds;
}
