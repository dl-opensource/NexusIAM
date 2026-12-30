package com.nexusiam.auth.oidc;

import com.nexusiam.common.tenant.AppTenantDirectory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 设备码短码 → 租户 的三跳查询。
 *
 * <p>断言两件事：</p>
 * <ol>
 *   <li><b>必须按 {@code user_code} 单列查询。</b>tokenType 传 null 时 JDBC 实现会用五列 OR 比较，
 *       在一个匿名可达的端点上等于全表扫描。本测试用 {@code ArgumentCaptor} 断言参数值，
 *       改成 null 会立刻失败。</li>
 *   <li><b>查不到一律 empty，不抛异常。</b>短码输入错误、已过期、注册客户端已被删除都属于正常输入范围，
 *       过滤器据此回落下一档，由 SAS 自身按 {@code invalid_grant} 报错。</li>
 * </ol>
 */
class DeviceCodeTenantDirectoryImplTest {

    private OAuth2AuthorizationService authorizationService;
    private RegisteredClientRepository registeredClientRepository;
    private AppTenantDirectory appTenantDirectory;
    private DeviceCodeTenantDirectoryImpl directory;

    @BeforeEach
    void setUp() {
        authorizationService = mock(OAuth2AuthorizationService.class);
        registeredClientRepository = mock(RegisteredClientRepository.class);
        appTenantDirectory = mock(AppTenantDirectory.class);
        directory = new DeviceCodeTenantDirectoryImpl(authorizationService, registeredClientRepository,
                appTenantDirectory);
    }

    @Test
    @DisplayName("短码命中的授权记录 → 注册客户端 → 应用归属租户")
    void resolvesTheOwnerTenantThroughTheAuthorizationRecord() {
        RegisteredClient client = mock(RegisteredClient.class);
        when(client.getClientId()).thenReturn("hzy-app");
        OAuth2Authorization authorization = mock(OAuth2Authorization.class);
        when(authorization.getRegisteredClientId()).thenReturn("reg-1");

        when(authorizationService.findByToken(eq("WDJB-MJHT"), any(OAuth2TokenType.class))).thenReturn(authorization);
        when(registeredClientRepository.findById("reg-1")).thenReturn(client);
        when(appTenantDirectory.tenantIdOfClient("hzy-app")).thenReturn(Optional.of(9L));

        assertEquals(Optional.of(9L), directory.tenantIdOfUserCode("WDJB-MJHT"),
                "租户口径必须复用 AppTenantDirectory：那是「client_id → 租户」的唯一权威来源");
    }

    @Test
    @DisplayName("按 user_code 单列查：tokenType 给成 null 会让 DAO 走五列 OR 扫表")
    void queriesTheUserCodeColumnExplicitly() {
        directory.tenantIdOfUserCode("WDJB-MJHT");

        ArgumentCaptor<OAuth2TokenType> captor = ArgumentCaptor.forClass(OAuth2TokenType.class);
        verify(authorizationService).findByToken(eq("WDJB-MJHT"), captor.capture());
        assertEquals("user_code", captor.getValue().getValue(),
                "OAuth2TokenType 按 value 比较；值写歪一个字母，JDBC 实现就会走到 else 分支抛 IllegalArgumentException");
    }

    @Test
    @DisplayName("空白输入不查库")
    void blankInputDoesNotHitTheStore() {
        assertTrue(directory.tenantIdOfUserCode(null).isEmpty());
        assertTrue(directory.tenantIdOfUserCode("   ").isEmpty());

        verifyNoInteractions(authorizationService);
    }

    @Test
    @DisplayName("短码查不到 / 注册客户端已被删：一律 empty，把报错留给设备码端点")
    void unresolvedInputsReturnEmpty() {
        when(authorizationService.findByToken(eq("NOPE-NOPE"), any(OAuth2TokenType.class))).thenReturn(null);
        assertTrue(directory.tenantIdOfUserCode("NOPE-NOPE").isEmpty());

        OAuth2Authorization orphan = mock(OAuth2Authorization.class);
        when(orphan.getRegisteredClientId()).thenReturn("gone");
        when(authorizationService.findByToken(eq("ORPH-AN12"), any(OAuth2TokenType.class))).thenReturn(orphan);
        when(registeredClientRepository.findById("gone")).thenReturn(null);
        assertTrue(directory.tenantIdOfUserCode("ORPH-AN12").isEmpty(),
                "授权记录还在、客户端被删是数据不一致：让 SAS 按 invalid_grant 拒绝，过滤器不抢它的话");
    }
}
