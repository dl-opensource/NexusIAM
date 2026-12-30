package com.nexusiam.sso.federation.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.meta.IamFieldCatalog;
import com.nexusiam.sso.federation.dto.UpstreamIdpSaveRequest;
import com.nexusiam.sso.federation.entity.UpstreamIdpEntity;
import com.nexusiam.sso.federation.mapper.UpstreamIdpMapper;
import com.nexusiam.sso.federation.provider.FederationCache;
import com.nexusiam.sso.federation.provider.ProviderAdapter;
import com.nexusiam.sso.federation.provider.ProviderRegistry;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.UserLinkMapper;
import com.nexusiam.sync.service.SourceConfigSecrets;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 上游 IdP 的 {@code defaultRoles} 在保存期的存在性校验（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>覆盖「配置能保存、运行时静默失效」这一缺陷：不校验这一串角色时，
 * 填错编码、填已删除的角色、甚至填别的租户的角色 id，都能保存成功并在控制台原样回显。
 * 运行时 {@code FederationLoginService.grantDefaultRoles} 对无法识别的角色只记一条 warn 就跳过，
 * 于是这条上游之后每一次 JIT 建号的用户都静默少一个角色——现场唯一的线索在登录日志里，
 * 而管理员会去排查角色本身。</p>
 *
 * <p>校验必须与运行时同源：{@code SubjectTypes.splitTokens} 把纯数字当角色 ID、其余当角色编码，
 * 可见范围是 {@code RoleService} 的「本租户 + 平台下发」。两边规则一旦分叉，
 * 就会出现「保存时通过、登录时跳过」的偏差，所以这里连平台内置角色一起放行。</p>
 */
class UpstreamIdpDefaultRolesValidationTest {

    private static final Long TENANT = 7L;
    private static final Long IDP_ID = 31L;
    private static final String TYPE = "OIDC";

    /** 本租户自己的角色，用 ID 写。 */
    private static final Long OWN_ROLE_ID = 501L;
    /** 别的租户的真实角色 ID：{@code RoleService} 的租户范围会把它过滤掉。 */
    private static final Long FOREIGN_ROLE_ID = 502L;
    /** 库里根本没有这个角色 ID。 */
    private static final Long GHOST_ROLE_ID = 900501L;
    /** 平台下发的内置角色，用编码写：必须放行，否则内置角色永远配不进默认角色。 */
    private static final String PLATFORM_ROLE_CODE = "SECURITY_ADMIN";
    private static final Long PLATFORM_ROLE_ID = 12L;
    private static final String GHOST_ROLE_CODE = "NOT_A_ROLE";

    private UpstreamIdpMapper idpMapper;
    private RoleService roleService;
    private SourceConfigSecrets secrets;
    private UpstreamIdpService service;

    /** create 走的是实体 insert，不涉及列名解析，但与另一个测试类共用 JVM，表元数据一并初始化。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UpstreamIdpEntity.class);
    }

    @BeforeEach
    void setUp() {
        idpMapper = mock(UpstreamIdpMapper.class);
        roleService = mock(RoleService.class);
        secrets = mock(SourceConfigSecrets.class);
        ProviderAdapter adapter = mock(ProviderAdapter.class);
        when(adapter.type()).thenReturn(TYPE);
        // 不声明任何 config 字段：本测试考的是角色校验，不是配置契约校验
        when(adapter.catalog()).thenReturn(ProviderCatalogVO.builder().type(TYPE).fields(List.of()).build());

        ProviderRegistry providerRegistry = mock(ProviderRegistry.class);
        when(providerRegistry.require(TYPE)).thenReturn(adapter);

        service = new UpstreamIdpService(idpMapper, mock(UserLinkMapper.class), mock(IdSourceMapper.class),
                providerRegistry, secrets,
                mock(FederationCache.class), mock(AuditService.class), mock(TenantResolver.class),
                mock(OrgService.class), roleService, mock(IamFieldCatalog.class));

        when(secrets.mergeSecrets(any(), any())).thenAnswer(call -> call.getArgument(0));
        when(secrets.encryptTree(eq(TENANT), any())).thenAnswer(call -> call.getArgument(1));
        when(idpMapper.selectCount(any())).thenReturn(0L);
        // 默认放行本租户与平台下发的角色，每个用例只把要考的那一个改成查不到
        when(roleService.rolesByIds(eq(TENANT), any()))
                .thenReturn(List.of(RoleEntity.builder().id(OWN_ROLE_ID).tenantId(TENANT).code("STAFF").build()));
        when(roleService.findRoleId(eq(TENANT), eq(PLATFORM_ROLE_CODE))).thenReturn(Optional.of(PLATFORM_ROLE_ID));
    }

    // ============================== 新建 ==============================

    @Test
    @DisplayName("新建时填了不存在的角色编码：拒绝，且一行都不许写库")
    void createRejectsUnknownRoleCode() {
        BizException e = assertThrows(BizException.class,
                () -> service.create(TENANT, request(List.of(GHOST_ROLE_CODE))));

        assertEquals(ErrorCode.NOT_FOUND, e.getErrorCode());
        assertTrue(e.getMessage().contains(GHOST_ROLE_CODE), "报错必须点名是哪个角色，否则管理员只能逐个试");
        verify(idpMapper, never()).insert(any(UpstreamIdpEntity.class));
    }

    @Test
    @DisplayName("新建时填了已删除的角色 ID：拒绝——它比编码更隐蔽，界面上只有一串数字")
    void createRejectsDeletedRoleId() {
        when(roleService.rolesByIds(eq(TENANT), any())).thenReturn(List.of());

        BizException e = assertThrows(BizException.class,
                () -> service.create(TENANT, request(List.of(String.valueOf(GHOST_ROLE_ID)))));

        assertEquals(ErrorCode.NOT_FOUND, e.getErrorCode());
        assertTrue(e.getMessage().contains(String.valueOf(GHOST_ROLE_ID)));
        verify(idpMapper, never()).insert(any(UpstreamIdpEntity.class));
    }

    @Test
    @DisplayName("新建时填了别的租户的真实角色 ID：拒绝，保存期是唯一能拦住跨租户引用的一道")
    void createRejectsRoleOfAnotherTenant() {
        // RoleService 的租户范围（本租户 + 平台）会把 FOREIGN_ROLE_ID 过滤掉，等价于「查不到」
        when(roleService.rolesByIds(eq(TENANT), any())).thenReturn(List.of());

        BizException e = assertThrows(BizException.class,
                () -> service.create(TENANT, request(List.of(String.valueOf(FOREIGN_ROLE_ID)))));

        assertEquals(ErrorCode.NOT_FOUND, e.getErrorCode());
        verify(idpMapper, never()).insert(any(UpstreamIdpEntity.class));
    }

    @Test
    @DisplayName("ID 与编码混填、且都能查到：放行，落库的是归一化后的那一串")
    void createAcceptsOwnAndPlatformRoles() {
        service.create(TENANT, request(List.of(String.valueOf(OWN_ROLE_ID), PLATFORM_ROLE_CODE)));

        ArgumentCaptor<UpstreamIdpEntity> captor = ArgumentCaptor.forClass(UpstreamIdpEntity.class);
        verify(idpMapper).insert(captor.capture());
        assertEquals(OWN_ROLE_ID + "," + PLATFORM_ROLE_CODE, captor.getValue().getDefaultRoles(),
                "运行时按同一套规则解析这一串，保存期放行的必须就是它将来认得的");
    }

    @Test
    @DisplayName("一个角色都不填：不去查角色表，且 default_roles 落成 NULL 而不是空串")
    void createWithoutRolesSkipsValidation() {
        service.create(TENANT, request(List.of()));

        verifyNoInteractions(roleService);
        ArgumentCaptor<UpstreamIdpEntity> captor = ArgumentCaptor.forClass(UpstreamIdpEntity.class);
        verify(idpMapper).insert(captor.capture());
        assertNull(captor.getValue().getDefaultRoles());
    }

    // ============================== 更新 ==============================

    @Test
    @DisplayName("编辑时把默认角色改成查不到的角色：拒绝，且不许发出那条 UPDATE")
    void updateRejectsUnknownDefaultRoles() {
        when(idpMapper.selectOne(any())).thenReturn(stored());
        when(roleService.findRoleId(eq(TENANT), eq(GHOST_ROLE_CODE))).thenReturn(Optional.empty());

        BizException e = assertThrows(BizException.class,
                () -> service.update(TENANT, IDP_ID, request(List.of(GHOST_ROLE_CODE))));

        assertEquals(ErrorCode.NOT_FOUND, e.getErrorCode());
        assertTrue(e.getMessage().contains(GHOST_ROLE_CODE));
        verify(idpMapper, never()).update(any(), any());
        verify(idpMapper, never()).updateById(any(UpstreamIdpEntity.class));
    }

    @Test
    @DisplayName("编辑时清空默认角色：放行——清空正是这次要修的能力，不能反过来被校验挡住")
    void updateAllowsClearingDefaultRoles() {
        when(idpMapper.selectOne(any())).thenReturn(stored());

        service.update(TENANT, IDP_ID, request(List.of()));

        verifyNoInteractions(roleService);
        verify(idpMapper).update(any(), any());
    }

    // ============================== 桩与断言辅助 ==============================

    private static UpstreamIdpEntity stored() {
        return UpstreamIdpEntity.builder()
                .id(IDP_ID)
                .tenantId(TENANT)
                .code("corp-oidc")
                .name("公司 OIDC")
                .type(TYPE)
                .config("{}")
                .accountLinkPolicy("AUTO_BY_EMAIL")
                .autoProvision(1)
                .defaultRoles("STAFF")
                .jitEnabled(1)
                .showOnLoginPage(1)
                .sortNo(0)
                .status("ACTIVE")
                .build();
    }

    /** {@code autoProvision} 留空走默认值，{@code targetOrgId} 留空以免把落地组织校验拖进用例。 */
    private static UpstreamIdpSaveRequest request(List<String> defaultRoles) {
        UpstreamIdpSaveRequest request = new UpstreamIdpSaveRequest();
        request.setCode("corp-oidc");
        request.setName("公司 OIDC");
        request.setType(TYPE);
        request.setConfig(Map.of());
        request.setDefaultRoles(defaultRoles);
        return request;
    }
}
