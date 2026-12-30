package com.nexusiam.auth.oidc.vo;

import com.nexusiam.auth.oidc.OidcRevokeSource;
import com.nexusiam.auth.oidc.OidcTokenStatus;
import com.nexusiam.auth.oidc.entity.OidcTokenRecordEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 令牌台账的读模型。
 *
 * <p>不直接返回实体，是为了把六个 SHA-256 哈希收成一段短指纹：哈希本身是不可逆的、
 * 泄漏也无害，但整串 64 位十六进制摆在列表里既没用又占地方，
 * 管理员真正需要的是「两个地方看到的是不是同一个令牌」这种对得上号的短标识。</p>
 *
 * <p>{@code live} 与 {@code revocationEnforced} 是服务端算好再给的，不让前端自己拼判定条件——
 * 「哪些来源真的会让 /userinfo 拒绝」这条规则属于后端，前端复制一份就一定会漂移。</p>
 */
@Data
@Schema(description = "OIDC 令牌授权台账")
public class OidcTokenRecordVO {

    @Schema(description = "台账主键")
    private Long id;

    @Schema(description = "oauth2_authorization.id，链路流水按它串联")
    private String authorizationId;

    private Long tenantId;
    private Long appId;
    private String clientId;
    private String appName;
    private Long userId;
    private String principalName;
    private String grantType;
    private String scopes;
    private String sessionId;
    private String ip;
    private String userAgent;
    private String traceId;

    @Schema(description = "访问令牌指纹：SHA-256 的前 16 位，仅用于核对是不是同一个令牌")
    private String accessTokenFingerprint;

    @Schema(description = "是否带刷新令牌")
    private Boolean refreshTokenPresent;

    @Schema(description = "是否带 id_token")
    private Boolean idTokenPresent;

    private LocalDateTime consentAt;
    private LocalDateTime codeIssuedAt;
    private LocalDateTime codeConsumedAt;
    private LocalDateTime tokenIssuedAt;
    private LocalDateTime lastRefreshedAt;
    private Integer refreshCount;
    private LocalDateTime revokedAt;
    private String revokedBy;
    private String revokedReason;
    private String revokeSource;
    private LocalDateTime expiresAt;
    private String status;
    private LocalDateTime createdAt;

    @Schema(description = "是否仍处于可吊销状态")
    private Boolean live;

    @Schema(description = "该吊销来源是否真的会让 /userinfo 拒绝这个令牌")
    private Boolean revocationEnforced;

    @Schema(description = "访问令牌是否已过期")
    private Boolean expired;

    public static OidcTokenRecordVO of(OidcTokenRecordEntity entity, LocalDateTime now) {
        OidcTokenRecordVO vo = new OidcTokenRecordVO();
        vo.setId(entity.getId());
        vo.setAuthorizationId(entity.getAuthorizationId());
        vo.setTenantId(entity.getTenantId());
        vo.setAppId(entity.getAppId());
        vo.setClientId(entity.getClientId());
        vo.setAppName(entity.getAppName());
        vo.setUserId(entity.getUserId());
        vo.setPrincipalName(entity.getPrincipalName());
        vo.setGrantType(entity.getGrantType());
        vo.setScopes(entity.getScopes());
        vo.setSessionId(entity.getSessionId());
        vo.setIp(entity.getIp());
        vo.setUserAgent(entity.getUserAgent());
        vo.setTraceId(entity.getTraceId());
        vo.setAccessTokenFingerprint(fingerprint(entity.getAccessTokenHash()));
        vo.setRefreshTokenPresent(entity.getRefreshTokenHash() != null);
        vo.setIdTokenPresent(entity.getIdTokenHash() != null);
        vo.setConsentAt(entity.getConsentAt());
        vo.setCodeIssuedAt(entity.getCodeIssuedAt());
        vo.setCodeConsumedAt(entity.getCodeConsumedAt());
        vo.setTokenIssuedAt(entity.getTokenIssuedAt());
        vo.setLastRefreshedAt(entity.getLastRefreshedAt());
        vo.setRefreshCount(entity.getRefreshCount());
        vo.setRevokedAt(entity.getRevokedAt());
        vo.setRevokedBy(entity.getRevokedBy());
        vo.setRevokedReason(entity.getRevokedReason());
        vo.setRevokeSource(entity.getRevokeSource());
        vo.setExpiresAt(entity.getExpiresAt());
        vo.setStatus(entity.getStatus());
        vo.setCreatedAt(entity.getCreatedAt());
        vo.setLive(OidcTokenStatus.isLive(entity.getStatus()));
        vo.setRevocationEnforced(OidcRevokeSource.enforcesUserinfoDenial(entity.getRevokeSource()));
        vo.setExpired(entity.getExpiresAt() != null && now != null && entity.getExpiresAt().isBefore(now));
        return vo;
    }

    /**
     * 取哈希前 16 位当指纹；不足以反推原值，但足够让两处记录对得上号。
     *
     * <p>公开给 {@link OidcTokenRevealVO} 复用：明文回显必须给出与台账列表<b>完全相同</b>的指纹，
     * 管理员靠这段短标识核对弹窗里的令牌是否对应列表上那一行，因此算法在本类收口一次。</p>
     */
    public static String fingerprint(String hash) {
        return hash == null || hash.length() < 16 ? hash : hash.substring(0, 16);
    }
}
