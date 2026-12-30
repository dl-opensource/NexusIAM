package com.nexusiam.session.impl;

import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.session.impl.entity.SessionEntity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 管理员强制下线必须连带吊销该用户的 OIDC 令牌（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>仅终止会话不构成完整处置：应用侧持有的 refresh token 仍可无限续期，
 * 强制下线失陷账号并未切断其访问。</p>
 *
 * <p>联动不得挂进 {@code SessionService#revoke}——用户自助登出走同一条路径，
 * 而控制台自身是一个 OIDC 客户端（{@code nexusiam-console}，PKCE），
 * 自助登出联动会吊销它自己的令牌，吊销其全部应用的令牌也超出必要范围。
 * 因此联动挂在管理端这一层：管理员处置覆盖全部访问凭据，用户自助退出只终止当前会话。</p>
 */
class SessionControllerForceLogoutTest {

    private static final Long TENANT = 1L;
    private static final Long ADMIN_ID = 7L;
    private static final Long TARGET_USER_ID = 42L;
    private static final String SESSION_ID = "session-1";

    private SessionService sessionService;
    private SessionController controller;

    @BeforeEach
    void setUp() {
        sessionService = mock(SessionService.class);
        controller = new SessionController(sessionService, mock(SessionPolicyService.class),
                mock(SingleLogoutService.class));
        when(sessionService.findEntity(SESSION_ID)).thenReturn(session());
        when(sessionService.revokeTokensOfUser(any(), any(), any())).thenReturn(3);
        authenticate(admin());
    }

    private static void authenticate(UserPrincipal principal) {
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, List.of()));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("管理员强制下线：会话终止之外，还要吊销该用户的 OIDC 令牌")
    void adminForceLogoutRevokesTheUserTokens() {
        Map<String, Object> result = controller.revoke(SESSION_ID, null).getData();

        verify(sessionService).revoke(SESSION_ID, SessionEntity.REASON_ADMIN);
        verify(sessionService).revokeTokensOfUser(TENANT, TARGET_USER_ID, SessionEntity.REASON_ADMIN);
        assertEquals(3, result.get("revokedTokens"), "被吊销的令牌条数要如实回给管理员，否则他无从确认处置是否到位");
    }

    @Test
    @DisplayName("强制下线并发起单点登出：同样要吊销令牌")
    void adminForceLogoutWithSingleLogoutAlsoRevokesTokens() {
        SessionController.RevokeRequest request = new SessionController.RevokeRequest();
        request.setSingleLogout(true);
        when(sessionService.singleLogout(SESSION_ID, SessionEntity.REASON_SLO)).thenReturn(2);

        controller.revoke(SESSION_ID, request);

        verify(sessionService).singleLogout(SESSION_ID, SessionEntity.REASON_SLO);
        // 令牌联动用的仍是管理端给的原因（SLO 是机制，不是处置原因）
        verify(sessionService).revokeTokensOfUser(TENANT, TARGET_USER_ID, SessionEntity.REASON_ADMIN);
    }

    @Test
    @DisplayName("用户自助终止自己的会话：不联动令牌")
    void selfServiceLogoutLeavesTokensAlone() {
        // 自助端点的调用者必须是会话所属主体本人
        authenticate(UserPrincipal.builder()
                .id(TARGET_USER_ID)
                .tenantId(TENANT)
                .username("target.user")
                .principalType(UserPrincipal.TYPE_USER)
                .build());

        controller.revokeMine(SESSION_ID);

        verify(sessionService).revoke(SESSION_ID, SessionEntity.REASON_USER);
        verify(sessionService, never()).revokeTokensOfUser(any(), any(), any());
    }

    private static SessionEntity session() {
        SessionEntity entity = new SessionEntity();
        entity.setId(SESSION_ID);
        entity.setTenantId(TENANT);
        entity.setUserId(TARGET_USER_ID);
        entity.setPrincipalName("target.user");
        entity.setPrincipalType(SessionEntity.PRINCIPAL_USER);
        entity.setStatus(SessionEntity.STATUS_ACTIVE);
        return entity;
    }

    private static UserPrincipal admin() {
        return UserPrincipal.builder()
                .id(ADMIN_ID)
                .tenantId(TENANT)
                .username("admin")
                .principalType(UserPrincipal.TYPE_USER)
                .tenantAdmin(Boolean.TRUE)
                .build();
    }
}
