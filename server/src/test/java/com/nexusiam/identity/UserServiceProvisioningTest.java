package com.nexusiam.identity;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.dto.UserCreateRequest;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.PasswordPolicyService;
import com.nexusiam.identity.service.PasswordService;
import com.nexusiam.identity.service.TenantService;
import com.nexusiam.identity.service.UserAttributeService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.identity.spi.UserWritePort;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;

/**
 * 身份源建号时的首登改密标记（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>外部身份源不提供可同步的口令，这批账号在 {@code nxi_credential} 中没有行，口令登录只返回
 * BAD_CREDENTIALS，与口令输入错误无法区分，用户无法登录且无法得知原因。因此
 * {@code createFromSource} 在没有 rawPassword 时写入 {@code must_change_password=1}，
 * 由魔法链接 / Passkey 等无口令入口引导用户设置口令。</p>
 *
 * <p>另一项约束：该标记不得作用于管理员建号与自助注册。将列默认值改为 1 不可行：
 * {@code create} 在唯一的 insert 之前无条件写入该列，DDL 默认值不会被读取；
 * 且 schema 全部为 {@code CREATE TABLE IF NOT EXISTS}，对已安装的库是空操作。</p>
 */
class UserServiceProvisioningTest {

    private static final Long TENANT = 1L;
    private static final Long USER_ID = 42L;
    private static final Long SOURCE_ID = 7L;
    private static final String USERNAME = "synced.user";
    private static final String OPERATOR = "sync-job";

    private UserMapper userMapper;
    private UserAttributeService attributeService;
    private PasswordService passwordService;
    private UserService service;

    /** LambdaQueryWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserOrgEntity.class);
    }

    @BeforeEach
    void setUp() {
        userMapper = mock(UserMapper.class);
        attributeService = mock(UserAttributeService.class);
        passwordService = mock(PasswordService.class);
        UserOrgMapper userOrgMapper = mock(UserOrgMapper.class);
        service = new UserService(userMapper, userOrgMapper, mock(OrgMapper.class),
                mock(GroupMemberMapper.class), mock(OrgService.class), attributeService, passwordService,
                mock(PasswordPolicyService.class), mock(TenantService.class), mock(AuditService.class),
                mock(IdentityEventPublisher.class),
                new TransactionTemplate(mock(PlatformTransactionManager.class)),
                mock(SubjectRoleService.class), new AuthzCacheInvalidator(mock(AuthzCache.class)));

        when(attributeService.validate(anyLong(), any(), any())).thenReturn(Map.of());
        // 自增主键由数据库回填，脱离 DB 时手工补上，否则 createFromSource 拿到 null userId
        when(userMapper.insert(any(UserEntity.class))).thenAnswer(invocation -> {
            invocation.getArgument(0, UserEntity.class).setId(USER_ID);
            return 1;
        });
    }

    @Test
    @DisplayName("同步进来且没有口令的用户被打上首登必须改密标记")
    void syncedUserWithoutPasswordIsFlaggedMustChange() {
        service.upsertFromSource(upsertRequest(null));

        UserEntity written = capturedUpdate();
        assertEquals(Integer.valueOf(1), written.getMustChangePassword());
        assertEquals(SOURCE_ID, written.getIdSourceId());
        // 没有口令就没有 credential 行，这条路径不能去调 setInitialPassword
        verify(passwordService, never()).setInitialPassword(anyLong(), anyLong(), any(), anyBoolean(), any());
    }

    @Test
    @DisplayName("同步进来且带口令的用户走 setInitialPassword，标记由它写，这里不重复写")
    void syncedUserWithPasswordGoesThroughInitialPasswordInstead() {
        service.upsertFromSource(upsertRequest("Init-123!"));

        // setInitialPassword 的第四个参数就是 mustChange，标记由它落库；
        // createFromSource 再写一次等于两条 UPDATE 抢同一列
        assertNull(capturedUpdate().getMustChangePassword());
        verify(passwordService).setInitialPassword(TENANT, USER_ID, "Init-123!", true, OPERATOR);
    }

    @Test
    @DisplayName("管理员建号默认不写入标记：自助注册与普通建号不受影响")
    void adminCreatedUserIsNotFlaggedUnlessAsked() {
        UserCreateRequest request = new UserCreateRequest();
        request.setUsername("self.registered");

        service.create(TENANT, request);

        assertEquals(Integer.valueOf(0), capturedInsert().getMustChangePassword());
    }

    @Test
    @DisplayName("管理员建号显式要求首登改密时照写 1")
    void adminCreatedUserKeepsTheExplicitFlag() {
        UserCreateRequest request = new UserCreateRequest();
        request.setUsername("self.registered");
        request.setMustChangePassword(true);

        service.create(TENANT, request);

        assertEquals(Integer.valueOf(1), capturedInsert().getMustChangePassword());
    }

    // ------------------------------------------------------------------ 夹具

    private static UserWritePort.UserUpsertRequest upsertRequest(String rawPassword) {
        return UserWritePort.UserUpsertRequest.builder()
                .tenantId(TENANT)
                .username(USERNAME)
                .email("synced.user@example.com")
                .rawPassword(rawPassword)
                .idSourceId(SOURCE_ID)
                .externalId("ext-42")
                .operator(OPERATOR)
                .build();
    }

    /**
     * {@code createFromSource} 写下的那条 UPDATE。
     *
     * <p>{@code bindOrgs} 也会用 {@code updateById} 写一次 primaryOrgId，所以不能只 verify 一次；
     * 按 idSourceId 认出身份源那条——这个字段只有 {@code createFromSource} 会带。</p>
     */
    private UserEntity capturedUpdate() {
        ArgumentCaptor<UserEntity> captor = ArgumentCaptor.forClass(UserEntity.class);
        verify(userMapper, atLeastOnce()).updateById(captor.capture());
        return captor.getAllValues().stream()
                .filter(entity -> SOURCE_ID.equals(entity.getIdSourceId()))
                .findFirst()
                .orElseThrow(() -> new AssertionError(
                        "没有一条 UPDATE 带 idSourceId，说明 createFromSource 根本没走到写库那一步"));
    }

    private UserEntity capturedInsert() {
        ArgumentCaptor<UserEntity> captor = ArgumentCaptor.forClass(UserEntity.class);
        verify(userMapper).insert(captor.capture());
        return captor.getValue();
    }
}
