package com.nexusiam.identity;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.crypto.PasswordHasher;
import com.nexusiam.identity.entity.CredentialEntity;
import com.nexusiam.identity.entity.PasswordHistoryEntity;
import com.nexusiam.identity.entity.PasswordPolicyEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.CredentialMapper;
import com.nexusiam.identity.mapper.PasswordHistoryMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.service.PasswordPolicyService;
import com.nexusiam.identity.service.PasswordService;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * {@code setInitialPassword} 也必须发 {@code user.password.changed}（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>{@code SessionRevocationListener} 只依据这一条事件吊销该用户的其它会话。设置初始口令
 * 同样必须发布该事件，「用户此前没有口令因而不存在旧会话」的前提不成立：</p>
 * <ul>
 *   <li>CSV 导入命中<b>已存在</b>的用户时走该路径（{@code UserService#importCsv}），
 *       口令被替换的用户此时可能在线；</li>
 *   <li>首次设置口令的情形同样存在：从身份源同步进来的账号没有 {@code nxi_credential} 行，
 *       但可先以 Passkey / 魔法链接等无口令方式登录，再由管理员补充口令。</li>
 * </ul>
 *
 * <p>因此本类固定三项事实：事件必须发布；负载必须与其它改密路径同形（监听器只读 tenantId/userId/operator，
 * 形状不符会被静默跳过）；口令未落库时不得发布，否则一次失败的改密会使用户会话失效。</p>
 */
class PasswordServiceRevocationEventTest {

    private static final Long TENANT = 1L;
    private static final Long USER_ID = 42L;
    private static final String INITIAL_PASSWORD = "Init-123!";
    private static final String SELF_SERVICE_PASSWORD = "N3w-Password!";
    private static final String OPERATOR = "admin";
    private static final String NEW_HASH = "$2a$10$refreshed";

    private CredentialMapper credentialMapper;
    private PasswordHistoryMapper historyMapper;
    private UserMapper userMapper;
    private PasswordPolicyService policyService;
    private AuditService auditService;
    private IdentityEventPublisher eventPublisher;
    private PasswordService service;

    /** LambdaQueryWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, CredentialEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
        TableInfoHelper.initTableInfo(assistant, PasswordHistoryEntity.class);
    }

    @BeforeEach
    void setUp() {
        credentialMapper = mock(CredentialMapper.class);
        historyMapper = mock(PasswordHistoryMapper.class);
        userMapper = mock(UserMapper.class);
        policyService = mock(PasswordPolicyService.class);
        auditService = mock(AuditService.class);
        eventPublisher = mock(IdentityEventPublisher.class);
        PasswordHasher passwordHasher = mock(PasswordHasher.class);
        service = new PasswordService(credentialMapper, historyMapper, userMapper, passwordHasher,
                policyService, auditService, eventPublisher);

        when(passwordHasher.hash(any(), any())).thenReturn(NEW_HASH);
        when(passwordHasher.algorithmOf(any())).thenReturn("bcrypt");
        when(policyService.validate(any(), any(), any())).thenReturn(List.of());
        when(policyService.validateForUser(any(), any(), any(), any())).thenReturn(List.of());
        when(policyService.getEffectivePolicy(any())).thenReturn(new PasswordPolicyEntity());
        when(historyMapper.selectList(any())).thenReturn(List.of());
        when(userMapper.selectOne(any())).thenReturn(user());
    }

    @Test
    @DisplayName("给已存在的用户设口令（CSV 导入更新）：发出 user.password.changed，旧会话才会被吊销")
    void settingPasswordForExistingUserPublishesRevocationEvent() {
        // 已有 credential 行 = 这不是"首次"，正是 CSV 导入更新已有用户时的形状
        when(credentialMapper.selectOne(any())).thenReturn(credential());

        service.setInitialPassword(TENANT, USER_ID, INITIAL_PASSWORD, true, OPERATOR);

        // 还原成缺陷形态（落库时按 user.password.set 跳过发布），下面这行就是"Wanted but not invoked"
        IdentityEvent event = capturedEvent();
        assertEquals(IdentityEvents.USER_PASSWORD_CHANGED, event.getEventType());
        assertEquals(TENANT, event.getTenantId());
        // 监听器只凭 tenantId + userId 定位要吊销的会话，缺一个它就 log 一句然后什么都不做
        assertEquals(USER_ID, event.getPayload().get("userId"));
        assertEquals(Boolean.TRUE, event.getPayload().get("mustChangePassword"));
        assertEquals(OPERATOR, event.getPayload().get("operator"));
        verify(credentialMapper).updateById(any(CredentialEntity.class));
        // 审计口径不变：该记录仍为 user.password.set，新增事件不得改变审计类型
        verify(auditService).record(argThat((AuditEvent audit) -> "user.password.set".equals(audit.getEventType())));
    }

    @Test
    @DisplayName("同步用户首次设口令（没有 credential 行）：同样发事件——无口令方式登进来的会话也要下线")
    void firstPasswordWithoutCredentialRowAlsoPublishes() {
        when(credentialMapper.selectOne(any())).thenReturn(null);

        service.setInitialPassword(TENANT, USER_ID, INITIAL_PASSWORD, true, OPERATOR);

        verify(credentialMapper).insert(any(CredentialEntity.class));
        IdentityEvent event = capturedEvent();
        assertEquals(IdentityEvents.USER_PASSWORD_CHANGED, event.getEventType());
        assertEquals(USER_ID, event.getPayload().get("userId"));
    }

    @Test
    @DisplayName("事件负载与自助改密完全同形：监听器不需要、也不应该分辨是谁改的口令")
    void payloadIsShapedExactlyLikeSelfServiceChange() {
        when(credentialMapper.selectOne(any())).thenReturn(credential());

        service.setInitialPassword(TENANT, USER_ID, INITIAL_PASSWORD, true, OPERATOR);
        IdentityEvent initial = capturedEvent();

        clearInvocations(eventPublisher);
        service.changePassword(TENANT, USER_ID, SELF_SERVICE_PASSWORD);
        IdentityEvent selfService = capturedEvent();

        assertEquals(selfService.getEventType(), initial.getEventType());
        assertEquals(selfService.getTenantId(), initial.getTenantId());
        assertEquals(selfService.getPayload().keySet(), initial.getPayload().keySet());
        assertEquals(selfService.getPayload().get("userId"), initial.getPayload().get("userId"));
    }

    @Test
    @DisplayName("策略不通过时既不落库也不发事件：口令没变，不该把人踢下线")
    void policyViolationPublishesNothing() {
        when(credentialMapper.selectOne(any())).thenReturn(credential());
        when(policyService.validate(any(), any(), any())).thenReturn(List.of("口令长度不足"));

        BizException exception = assertThrows(BizException.class,
                () -> service.setInitialPassword(TENANT, USER_ID, INITIAL_PASSWORD, true, OPERATOR));

        assertEquals(ErrorCode.PASSWORD_POLICY_VIOLATION, exception.getErrorCode());
        verify(credentialMapper, never()).insert(any(CredentialEntity.class));
        verify(credentialMapper, never()).updateById(any(CredentialEntity.class));
        verify(historyMapper, never()).insert(any(PasswordHistoryEntity.class));
        verify(eventPublisher, never()).publish(any(IdentityEvent.class));
    }

    // ------------------------------------------------------------------ 夹具

    private IdentityEvent capturedEvent() {
        ArgumentCaptor<IdentityEvent> captor = ArgumentCaptor.forClass(IdentityEvent.class);
        verify(eventPublisher).publish(captor.capture());
        return captor.getValue();
    }

    private static CredentialEntity credential() {
        CredentialEntity credential = new CredentialEntity();
        credential.setId(7L);
        credential.setTenantId(TENANT);
        credential.setUserId(USER_ID);
        credential.setType("PASSWORD");
        credential.setAlgorithm("bcrypt");
        credential.setSecret("$2a$10$previous");
        credential.setStatus("ACTIVE");
        credential.setPrimaryFlag(1);
        return credential;
    }

    private static UserEntity user() {
        UserEntity user = new UserEntity();
        user.setId(USER_ID);
        user.setTenantId(TENANT);
        user.setUsername("synced.user");
        return user;
    }
}
