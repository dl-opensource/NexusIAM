package com.nexusiam.bootstrap;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.app.service.SigningKeyService;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.dto.UserCreateRequest;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.PasswordService;
import com.nexusiam.identity.service.TenantService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.policy.service.PolicySeedProvider;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 平台管理员使用公开默认口令时必须被强制改密。
 *
 * <p>默认口令 {@code Nexusiam@2026} 随仓库公开，而引导账号默认 {@code mustChangePassword=false}，
 * 任何人都能登录平台超管。改 {@code BOOTSTRAP_ADMIN_PASSWORD} 不解决存量账号：播种只给不存在的
 * 管理员建号，不覆盖已有口令，库里仍是那个公开值。</p>
 */
class DataBootstrapAdminPasswordTest {

    private static final Long TENANT = 1L;
    private static final Long ROOT_ORG = 10L;
    private static final Long ADMIN_ID = 100L;

    private UserMapper userMapper;
    private UserService userService;
    private PasswordService passwordService;
    private DataBootstrap bootstrap;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
        TableInfoHelper.initTableInfo(assistant, OrgEntity.class);
        TableInfoHelper.initTableInfo(assistant, TenantEntity.class);
    }

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        userMapper = mock(UserMapper.class);
        userService = mock(UserService.class);
        passwordService = mock(PasswordService.class);
        bootstrap = new DataBootstrap(
                mock(TenantMapper.class),
                mock(OrgMapper.class),
                userMapper,
                mock(TenantService.class),
                mock(OrgService.class),
                userService,
                passwordService,
                mock(PermissionService.class),
                mock(RoleService.class),
                mock(ObjectProvider.class),
                mock(ObjectProvider.class),
                mock(ObjectProvider.class),
                mock(ObjectProvider.class),
                mock(ObjectProvider.class),
                mock(JdbcTemplate.class));
        ReflectionTestUtils.setField(bootstrap, "adminUsername", "admin");
        ReflectionTestUtils.setField(bootstrap, "adminEmail", "admin@nexusiam.local");
        when(userService.create(anyLong(), any())).thenReturn(ADMIN_ID);
    }

    // ============================== 首次播种 ==============================

    @Test
    @DisplayName("用公开默认口令建管理员：必须首登改密，否则这把钥匙一直有效")
    void creatingAdminWithPublishedPasswordRequiresChange() {
        ReflectionTestUtils.setField(bootstrap, "adminPassword", DataBootstrap.PUBLISHED_ADMIN_PASSWORD);
        when(userMapper.selectOne(any())).thenReturn(null);

        bootstrap.ensureAdmin(TENANT, ROOT_ORG);

        UserCreateRequest request = capturedCreateRequest();
        assertTrue(request.getMustChangePassword(), "公开默认口令不能免改密");
        assertEquals(DataBootstrap.PUBLISHED_ADMIN_PASSWORD, request.getRawPassword());
    }

    @Test
    @DisplayName("用自定义口令建管理员：不强制改密，交付后可直接登录")
    void creatingAdminWithCustomPasswordKeepsLoginSmooth() {
        ReflectionTestUtils.setField(bootstrap, "adminPassword", "Str0ng-Admin-Pwd");
        when(userMapper.selectOne(any())).thenReturn(null);

        bootstrap.ensureAdmin(TENANT, ROOT_ORG);

        assertFalse(capturedCreateRequest().getMustChangePassword());
    }

    // ============================== 存量账号 ==============================

    @Test
    @DisplayName("存量管理员还在用公开默认口令：补上首登改密标记")
    void existingAdminStillOnPublishedPasswordGetsFlagged() {
        ReflectionTestUtils.setField(bootstrap, "adminPassword", "Str0ng-Admin-Pwd");
        when(userMapper.selectOne(any())).thenReturn(existingAdmin(0));
        when(passwordService.verifyPassword(TENANT, ADMIN_ID, DataBootstrap.PUBLISHED_ADMIN_PASSWORD))
                .thenReturn(true);

        bootstrap.ensureAdmin(TENANT, ROOT_ORG);

        ArgumentCaptor<LambdaUpdateWrapper<UserEntity>> captor = wrapperCaptor();
        verify(userMapper).update(any(), captor.capture());
        assertTrue(captor.getValue().getSqlSet().contains("must_change_password"),
                captor.getValue().getSqlSet());
        // 存量账号不该被重新建一遍
        verify(userService, never()).create(anyLong(), any());
    }

    @Test
    @DisplayName("存量管理员已改过口令：不动它的标记，不打扰运维")
    void existingAdminWithCustomPasswordIsLeftAlone() {
        ReflectionTestUtils.setField(bootstrap, "adminPassword", "Str0ng-Admin-Pwd");
        when(userMapper.selectOne(any())).thenReturn(existingAdmin(0));
        when(passwordService.verifyPassword(TENANT, ADMIN_ID, DataBootstrap.PUBLISHED_ADMIN_PASSWORD))
                .thenReturn(false);

        bootstrap.ensureAdmin(TENANT, ROOT_ORG);

        verify(userMapper, never()).update(any(), any());
    }

    @Test
    @DisplayName("核验口令时抛异常：按「不是默认口令」处理，不把正常账号挡在门外")
    void verificationFailureDoesNotBlockStartup() {
        ReflectionTestUtils.setField(bootstrap, "adminPassword", "Str0ng-Admin-Pwd");
        when(userMapper.selectOne(any())).thenReturn(existingAdmin(0));
        when(passwordService.verifyPassword(anyLong(), anyLong(), anyString()))
                .thenThrow(new IllegalStateException("credential table unavailable"));

        bootstrap.ensureAdmin(TENANT, ROOT_ORG);

        verify(userMapper, never()).update(any(), any());
    }

    @Test
    @DisplayName("存量管理员已经是「必须改密」：不重复写库")
    void alreadyFlaggedAdminIsNotUpdatedAgain() {
        ReflectionTestUtils.setField(bootstrap, "adminPassword", "Str0ng-Admin-Pwd");
        when(userMapper.selectOne(any())).thenReturn(existingAdmin(1));

        bootstrap.ensureAdmin(TENANT, ROOT_ORG);

        verify(userMapper, never()).update(any(), any());
        verify(passwordService, never()).verifyPassword(anyLong(), anyLong(), anyString());
    }

    // ============================== 夹具 ==============================

    private static UserEntity existingAdmin(int mustChangePassword) {
        UserEntity user = new UserEntity();
        user.setId(ADMIN_ID);
        user.setTenantId(TENANT);
        user.setUsername("admin");
        user.setMustChangePassword(mustChangePassword);
        return user;
    }

    private UserCreateRequest capturedCreateRequest() {
        ArgumentCaptor<UserCreateRequest> captor = ArgumentCaptor.forClass(UserCreateRequest.class);
        verify(userService).create(anyLong(), captor.capture());
        return captor.getValue();
    }

    @SuppressWarnings("unchecked")
    private ArgumentCaptor<LambdaUpdateWrapper<UserEntity>> wrapperCaptor() {
        return ArgumentCaptor.forClass(LambdaUpdateWrapper.class);
    }
}
