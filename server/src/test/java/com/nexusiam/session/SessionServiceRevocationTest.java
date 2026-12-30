package com.nexusiam.session;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.device.DeviceService;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.risk.impl.GeoLocationService;
import com.nexusiam.session.impl.SessionPolicyService;
import com.nexusiam.session.impl.SessionProperties;
import com.nexusiam.session.impl.SessionRedisStore;
import com.nexusiam.session.impl.SessionService;
import com.nexusiam.session.impl.SingleLogoutService;
import com.nexusiam.session.impl.entity.SessionEntity;
import com.nexusiam.session.impl.mapper.SessionMapper;
import com.nexusiam.session.spi.TokenRevocationPort;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * {@code revokeAllOfUser} 的会话保留语义（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>自助改密不再校验旧口令，补偿控制是「其它设备的会话一律终止」。「其它」意味着发起改密的
 * 那条会话必须保留：它既不能被 {@code revokeInternal} 改成 REVOKED，也不能被 Redis 那一轮
 * 一并删除——缓存缺失而库里仍为 ACTIVE 时，下一次心跳需回落 DB 重建，用户会观察到一次状态抖动。</p>
 *
 * <p>本文件还固定另一条边界：<b>哪条路径会联动吊销该用户的 OIDC 令牌、哪条不会。</b>
 * 仅终止会话不构成完整处置——应用持有的 refresh token 仍可无限续期，强制下线失陷账号
 * 并未切断其访问。但联动的挂载位置受限：用户自助登出走单会话的 {@code revoke}，
 * 而控制台自身是一个 OIDC 客户端（{@code nexusiam-console}，PKCE），自助登出联动会
 * 吊销它自己的令牌。该取舍为既定产品决策，因此两条路径都需要用例覆盖。</p>
 */
class SessionServiceRevocationTest {

    private static final Long TENANT = 1L;
    private static final Long USER_ID = 42L;
    private static final String KEPT = "session-kept";
    private static final String OTHER = "session-other";
    private static final String REDIS_ONLY = "session-redis-only";

    private SessionMapper sessionMapper;
    private SessionRedisStore redisStore;
    private TokenRevocationPort tokenRevocationPort;
    private SessionService service;

    /** LambdaQueryWrapper / LambdaUpdateWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, SessionEntity.class);
    }

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        sessionMapper = mock(SessionMapper.class);
        redisStore = mock(SessionRedisStore.class);
        tokenRevocationPort = mock(TokenRevocationPort.class);
        SessionProperties properties = mock(SessionProperties.class);
        SessionPolicyService policyService = mock(SessionPolicyService.class);
        // 本类固定会话保留与令牌联动语义，单点登出保持关闭
        when(policyService.resolveForSession(any(), any(), any()))
                .thenReturn(SessionPolicyService.EffectivePolicy.builder().sloEnabled(false).build());
        service = new SessionService(properties, sessionMapper, redisStore, policyService,
                mock(SingleLogoutService.class), mock(DeviceService.class), mock(GeoLocationService.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class),
                Optional.<NotificationPort>empty(), Optional.of(tokenRevocationPort), Runnable::run,
                mock(ObjectProvider.class), mock(ObjectProvider.class), mock(ObjectProvider.class));
    }

    @Test
    @DisplayName("被保留的那条既不进 revokeInternal 也不被 Redis 清掉")
    void exceptedSessionSurvivesBothSweeps() {
        when(sessionMapper.selectList(any())).thenReturn(List.of(session(KEPT), session(OTHER)));
        when(redisStore.sessionIdsOf(TENANT, USER_ID))
                .thenReturn(new LinkedHashSet<>(List.of(KEPT, OTHER, REDIS_ONLY)));

        service.revokeAllOfUser(TENANT, USER_ID, SessionEntity.REASON_PASSWORD_CHANGED, KEPT);

        // revokeInternal 每条写一次状态：被保留的那条没有进入，所以只有 OTHER 一次
        verify(sessionMapper, times(1)).update(isNull(), any());
        verify(redisStore, never()).remove(KEPT);
        verify(redisStore, never()).removeFromIndex(TENANT, USER_ID, KEPT);
        // OTHER 同时存在于库和 Redis 索引里，会被 revokeInternal 与后面那轮各删一次，此为预期行为
        verify(redisStore, atLeastOnce()).remove(OTHER);
        // 只存在于 Redis 索引里的会话（库里那行已经不是 ACTIVE）仍要清，且只由后面那轮清
        verify(redisStore, times(1)).remove(REDIS_ONLY);
    }

    @Test
    @DisplayName("exceptSessionId 为 null 时名下会话一条不留")
    void nullExceptionRevokesEverything() {
        when(sessionMapper.selectList(any())).thenReturn(List.of(session(KEPT), session(OTHER)));
        when(redisStore.sessionIdsOf(TENANT, USER_ID)).thenReturn(new LinkedHashSet<>(List.of(KEPT, OTHER)));

        service.revokeAllOfUser(TENANT, USER_ID, SessionEntity.REASON_PASSWORD_CHANGED, null);

        verify(sessionMapper, times(2)).update(isNull(), any());
        verify(redisStore, atLeastOnce()).remove(KEPT);
        verify(redisStore, atLeastOnce()).remove(OTHER);
        verify(redisStore).removeFromIndex(TENANT, USER_ID, KEPT);
        verify(redisStore).removeFromIndex(TENANT, USER_ID, OTHER);
    }

    @Test
    @DisplayName("被保留的会话状态不动，其余写成 REVOKED 并带上吊销原因")
    void keptSessionStaysActiveAndOthersRecordTheReason() {
        SessionEntity kept = session(KEPT);
        SessionEntity other = session(OTHER);
        when(sessionMapper.selectList(any())).thenReturn(List.of(kept, other));
        when(redisStore.sessionIdsOf(TENANT, USER_ID)).thenReturn(new LinkedHashSet<>(List.of(KEPT, OTHER)));

        service.revokeAllOfUser(TENANT, USER_ID, SessionEntity.REASON_PASSWORD_CHANGED, KEPT);

        assertEquals(SessionEntity.STATUS_ACTIVE, kept.getStatus());
        assertNull(kept.getLogoutReason());
        assertEquals(SessionEntity.STATUS_REVOKED, other.getStatus());
        assertEquals(SessionEntity.REASON_PASSWORD_CHANGED, other.getLogoutReason());
    }

    @Test
    @DisplayName("tenantId / userId 缺失时直接返回，不做任何查询")
    void missingTenantOrUserIsANoOp() {
        service.revokeAllOfUser(null, USER_ID, SessionEntity.REASON_PASSWORD_CHANGED, null);
        service.revokeAllOfUser(TENANT, null, SessionEntity.REASON_PASSWORD_CHANGED, null);

        verifyNoInteractions(sessionMapper, redisStore, tokenRevocationPort);
    }

    // ============================== 会话处置 → OIDC 令牌联动 ==============================

    @Test
    @DisplayName("批量处置会联动吊销令牌，且不论有几个会话都只扇出一次")
    void bulkDisposalRevokesTokensExactlyOnce() {
        when(sessionMapper.selectList(any())).thenReturn(List.of(session(KEPT), session(OTHER)));
        when(redisStore.sessionIdsOf(TENANT, USER_ID)).thenReturn(new LinkedHashSet<>(List.of(KEPT, OTHER)));

        service.revokeAllOfUser(TENANT, USER_ID, SessionEntity.REASON_ADMIN, null);

        // 联动挂在 revokeAllOfUser 这一层而不是 revokeInternal：挂载位置错误会按会话数扇出 N 次全量清扫
        verify(tokenRevocationPort, times(1)).revokeAllOfUser(eq(TENANT), eq(USER_ID),
                eq(TokenRevocationPort.SOURCE_SESSION_LINKED), any(), isNull());
    }

    @Test
    @DisplayName("单会话吊销（用户自助登出走的就是这条）不联动令牌")
    void singleSessionRevocationLeavesTokensAlone() {
        when(sessionMapper.selectById(OTHER)).thenReturn(session(OTHER));

        service.revoke(OTHER, SessionEntity.REASON_USER);

        // 控制台自身是一个 OIDC 客户端（nexusiam-console，PKCE）：自助登出联动会吊销它自己的令牌，
        // 且对只退出某一个应用的用户而言，吊销其全部应用的令牌超出必要范围
        verifyNoInteractions(tokenRevocationPort);
    }

    @Test
    @DisplayName("联动吊销失败不影响已经完成的会话吊销")
    void tokenRevocationFailureDoesNotUndoTheSessionRevocation() {
        SessionEntity other = session(OTHER);
        when(sessionMapper.selectList(any())).thenReturn(List.of(other));
        when(redisStore.sessionIdsOf(TENANT, USER_ID)).thenReturn(new LinkedHashSet<>(List.of(OTHER)));
        when(tokenRevocationPort.revokeAllOfUser(any(), any(), any(), any(), any()))
                .thenThrow(new IllegalStateException("令牌模块炸了"));

        service.revokeAllOfUser(TENANT, USER_ID, SessionEntity.REASON_ADMIN, null);

        // 会话已经终止，这是既成事实。异常不得上抛，避免调用方误判处置失败
        assertEquals(SessionEntity.STATUS_REVOKED, other.getStatus(), "会话必须已经被吊销");
    }

    private static SessionEntity session(String id) {
        SessionEntity entity = new SessionEntity();
        entity.setId(id);
        entity.setTenantId(TENANT);
        entity.setUserId(USER_ID);
        entity.setPrincipalName("synced.user");
        entity.setPrincipalType(SessionEntity.PRINCIPAL_USER);
        entity.setStatus(SessionEntity.STATUS_ACTIVE);
        return entity;
    }
}
