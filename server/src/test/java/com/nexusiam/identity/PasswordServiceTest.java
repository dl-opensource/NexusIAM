package com.nexusiam.identity;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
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

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 自助改密不再校验旧口令后的行为（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>产品要求：个人设置中修改口令不填写旧口令，补偿控制是吊销该用户的其它会话。
 * 不校验旧口令使该路径同时覆盖首次设置口令：从外部数据源同步进来的用户
 * 没有 {@code nxi_credential} 行，对其而言该操作是首次设置口令而非修改口令，
 * 对 credential 的无条件解引用会使这批用户无法登录。</p>
 */
class PasswordServiceTest {

    private static final Long TENANT = 1L;
    private static final Long USER_ID = 42L;
    private static final String NEW_PASSWORD = "N3w-Password!";
    private static final String CURRENT_HASH = "$2a$10$current";

    private CredentialMapper credentialMapper;
    private PasswordHistoryMapper historyMapper;
    private UserMapper userMapper;
    private PasswordHasher passwordHasher;
    private PasswordPolicyService policyService;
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
        passwordHasher = mock(PasswordHasher.class);
        policyService = mock(PasswordPolicyService.class);
        service = new PasswordService(credentialMapper, historyMapper, userMapper, passwordHasher,
                policyService, mock(AuditService.class), mock(IdentityEventPublisher.class));
        when(policyService.validateForUser(any(), any(), any(), any())).thenReturn(List.of());
        when(policyService.getEffectivePolicy(any())).thenReturn(policyWithoutExpiry());
        when(historyMapper.selectList(any())).thenReturn(List.of());
        when(userMapper.selectOne(any())).thenReturn(user());
    }

    @Test
    @DisplayName("没有 credential 行的同步用户可以首次设置口令")
    void userWithoutCredentialCanSetFirstPassword() {
        when(credentialMapper.selectOne(any())).thenReturn(null);

        service.changePassword(TENANT, USER_ID, NEW_PASSWORD);

        verify(credentialMapper).insert(any(CredentialEntity.class));
        verify(historyMapper).insert(any(PasswordHistoryEntity.class));
        verify(userMapper).updateById(any(UserEntity.class));
    }

    @Test
    @DisplayName("新口令与当前口令相同时仍然拒绝")
    void newPasswordIdenticalToCurrentIsRejected() {
        when(credentialMapper.selectOne(any())).thenReturn(credential());
        when(passwordHasher.matches(NEW_PASSWORD, CURRENT_HASH, "bcrypt", null)).thenReturn(true);

        BizException exception = assertThrows(BizException.class,
                () -> service.changePassword(TENANT, USER_ID, NEW_PASSWORD));

        assertEquals(ErrorCode.PASSWORD_HISTORY_CONFLICT, exception.getErrorCode());
        verify(credentialMapper, never()).insert(any(CredentialEntity.class));
        verify(credentialMapper, never()).updateById(any(CredentialEntity.class));
        verify(historyMapper, never()).insert(any(PasswordHistoryEntity.class));
    }

    @Test
    @DisplayName("已有口令的用户改密走更新而不是插入")
    void existingCredentialIsUpdatedNotInserted() {
        when(credentialMapper.selectOne(any())).thenReturn(credential());
        when(passwordHasher.matches(NEW_PASSWORD, CURRENT_HASH, "bcrypt", null)).thenReturn(false);

        service.changePassword(TENANT, USER_ID, NEW_PASSWORD);

        verify(credentialMapper).updateById(any(CredentialEntity.class));
        verify(credentialMapper, never()).insert(any(CredentialEntity.class));
        verify(historyMapper).insert(any(PasswordHistoryEntity.class));
    }

    @Test
    @DisplayName("策略不通过时不落库")
    void policyViolationIsRejectedBeforeAnythingIsWritten() {
        when(credentialMapper.selectOne(any())).thenReturn(null);
        when(policyService.validateForUser(eq(TENANT), eq(USER_ID), eq(NEW_PASSWORD), any()))
                .thenReturn(List.of("口令长度不足"));

        BizException exception = assertThrows(BizException.class,
                () -> service.changePassword(TENANT, USER_ID, NEW_PASSWORD));

        assertEquals(ErrorCode.PASSWORD_POLICY_VIOLATION, exception.getErrorCode());
        verify(credentialMapper, never()).insert(any(CredentialEntity.class));
        verify(historyMapper, never()).insert(any(PasswordHistoryEntity.class));
    }

    private static CredentialEntity credential() {
        CredentialEntity credential = new CredentialEntity();
        credential.setId(7L);
        credential.setTenantId(TENANT);
        credential.setUserId(USER_ID);
        credential.setType("PASSWORD");
        credential.setAlgorithm("bcrypt");
        credential.setSecret(CURRENT_HASH);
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

    /** 过期天数为空即「口令永不过期」，此时 store 同时清除 password_expired_at。 */
    private static PasswordPolicyEntity policyWithoutExpiry() {
        return new PasswordPolicyEntity();
    }
}
