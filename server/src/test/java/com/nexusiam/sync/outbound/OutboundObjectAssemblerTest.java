package com.nexusiam.sync.outbound;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.authz.entity.PermissionEntity;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.entity.RolePermissionEntity;
import com.nexusiam.authz.mapper.PermissionMapper;
import com.nexusiam.authz.mapper.RoleMapper;
import com.nexusiam.authz.mapper.RolePermissionMapper;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.SourceConfig;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.entity.UserLinkEntity;
import com.nexusiam.sync.mapper.UserLinkMapper;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * {@code OutboundObjectAssembler}：五类非用户对象如何从 IAM 存储装配成出站载荷。
 *
 * <p>最关键的一组断言是<b>应用隔离</b>。角色、权限点与角色权限关系一律按
 * {@code AppScopes.namespaceOf(source.targetAppId)} 收窄，这不是可选的过滤条件：
 * 一个租户里同时存在 IAM 平台自身（{@code app_id = 0}）与多个业务应用的角色，
 * 身份源只描述了其中一个命名空间，漏掉这个过滤等于在客户方的库里额外生成另一套权限模型
 * （{@link #rolesAreNarrowedToTheSourcesAppNamespace}、
 * {@link #aSourceWithoutALandingAppMeansThePlatformNamespaceNotNoFilter}）。</p>
 *
 * <p>第二组是<b>不静默</b>：触到行数上限要报 {@code truncated}（{@link #hittingTheCapIsReportedNotSilent}），
 * 两端解析不出的关系行要计进 {@code skipped}（{@link #rolePermissionsOnlyResolveInsideTheNamespace}），
 * 命中数正好等于上限时不许误报截断（{@link #exactlyAtTheCapIsNotTruncated}）。</p>
 */
class OutboundObjectAssemblerTest {

    private static final Long TENANT = 7L;
    private static final Long SOURCE_ID = 42L;
    private static final Long APP_ID = 300L;
    private static final Long OTHER_SOURCE_ID = 43L;

    private OrgMapper orgMapper;
    private UserMapper userMapper;
    private UserOrgMapper userOrgMapper;
    private RoleMapper roleMapper;
    private PermissionMapper permissionMapper;
    private RolePermissionMapper rolePermissionMapper;
    private UserLinkMapper userLinkMapper;
    private OutboundObjectAssembler assembler;

    /** LambdaQueryWrapper 会即时把方法引用解析成列名，脱离 Spring/MyBatis 时需手工初始化表元数据。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, OrgEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserOrgEntity.class);
        TableInfoHelper.initTableInfo(assistant, RoleEntity.class);
        TableInfoHelper.initTableInfo(assistant, PermissionEntity.class);
        TableInfoHelper.initTableInfo(assistant, RolePermissionEntity.class);
    }

    @BeforeEach
    void setUp() {
        orgMapper = mock(OrgMapper.class);
        userMapper = mock(UserMapper.class);
        userOrgMapper = mock(UserOrgMapper.class);
        roleMapper = mock(RoleMapper.class);
        permissionMapper = mock(PermissionMapper.class);
        rolePermissionMapper = mock(RolePermissionMapper.class);
        userLinkMapper = mock(UserLinkMapper.class);
        assembler = new OutboundObjectAssembler(orgMapper, userMapper, userOrgMapper, roleMapper,
                permissionMapper, rolePermissionMapper, userLinkMapper);
    }

    // ============================== 应用隔离 ==============================

    @Test
    @DisplayName("角色按身份源的落地应用收窄：app_id 必须出现在查询条件里")
    void rolesAreNarrowedToTheSourcesAppNamespace() {
        givenRoles(role(1L, "AUDITOR", null, null));

        assembler.assemble(source(APP_ID), config(), SyncConstants.OBJECT_ROLE, List.of());

        LambdaQueryWrapper<RoleEntity> wrapper = roleWrapper();
        assertTrue(capturedSql(wrapper).contains("app_id"), capturedSql(wrapper));
        assertTrue(capturedParams(wrapper).containsValue(APP_ID),
                "绑定值里必须有那个应用 ID: " + capturedParams(wrapper));
    }

    @Test
    @DisplayName("没配落地应用意味着平台命名空间 0，而不是「不加过滤」")
    void aSourceWithoutALandingAppMeansThePlatformNamespaceNotNoFilter() {
        givenRoles(role(1L, "AUDITOR", null, null));

        assembler.assemble(source(null), config(), SyncConstants.OBJECT_ROLE, List.of());

        LambdaQueryWrapper<RoleEntity> wrapper = roleWrapper();
        assertTrue(capturedSql(wrapper).contains("app_id"),
                "少了这个条件，一个租户里全部业务应用的角色都会被推进同一张表");
        assertTrue(capturedParams(wrapper).containsValue(0L),
                "null 与 0 在这里是两件事：null 会拼出 app_id = null，一行都匹配不上: "
                        + capturedParams(wrapper));
    }

    @Test
    @DisplayName("权限点用同一个命名空间收窄")
    void permissionsAreNarrowedToTheSameNamespace() {
        givenPermissions(permission(11L, "user:read", null, null));

        assembler.assemble(source(APP_ID), config(), SyncConstants.OBJECT_PERMISSION, List.of());

        LambdaQueryWrapper<PermissionEntity> wrapper = permissionWrapper();
        assertTrue(capturedSql(wrapper).contains("app_id"), capturedSql(wrapper));
        assertTrue(capturedParams(wrapper).containsValue(APP_ID), capturedParams(wrapper).toString());
    }

    @Test
    @DisplayName("关系表两端只在本命名空间里查：跨命名空间的授权行解析不出，计进 skipped 而不是失败")
    void rolePermissionsOnlyResolveInsideTheNamespace() {
        givenRoles(role(1L, "AUDITOR", null, null));
        givenPermissions(permission(11L, "user:read", null, null));
        // 第二条关系指向一个不在本命名空间里的权限点，permissionIdMap 查不到它
        givenRolePermissions(relation(1L, 11L, null), relation(1L, 999L, null));

        OutboundObjectAssembler.Assembled assembled =
                assembler.assemble(source(APP_ID), config(), SyncConstants.OBJECT_ROLE_PERMISSION, List.of());

        assertEquals(1, assembled.size());
        assertEquals(1, assembled.skipped(),
                "nxi_role_permission 没有外键约束，历史数据里可能留着跨命名空间的授权行；"
                        + "判成 FAILED 会让一次本来成功的推送显示成 PARTIAL，管理员却无从下手");
        assertFalse(assembled.truncated());
    }

    @Test
    @DisplayName("本命名空间一个角色都没有：连关系表都不查，直接返回空")
    void noRolesInTheNamespaceMeansNoRelationQueryAtAll() {
        givenRoles();

        OutboundObjectAssembler.Assembled assembled =
                assembler.assemble(source(APP_ID), config(), SyncConstants.OBJECT_ROLE_PERMISSION, List.of());

        assertTrue(assembled.objects().isEmpty());
        verifyNoInteractions(rolePermissionMapper);
    }

    @Test
    @DisplayName("组织没有 app_id 这一维：推送范围是本租户全部组织，不按落地组织子树收窄")
    void orgsAreScopedToTheTenantOnly() {
        givenOrgs(org(1L, "ROOT", null, null, null));

        assembler.assemble(source(APP_ID), config(), SyncConstants.OBJECT_ORG, List.of());

        LambdaQueryWrapper<OrgEntity> wrapper = orgWrapper();
        assertFalse(capturedSql(wrapper).contains("app_id"), capturedSql(wrapper));
        assertFalse(capturedSql(wrapper).contains("path"),
                "nxi_org.path 的具体格式是内部口径，用它做前缀匹配一旦猜错就会静默漏推整棵子树");
    }

    // ============================== externalId 的同源规则 ==============================

    @Test
    @DisplayName("别的身份源写进去的 external_id 一律不推：否则 UPSERT 永远匹配不上，每轮都插一条新行")
    void externalIdFromAnotherSourceIsNeverPushed() {
        givenRoles(role(1L, "AUDITOR", "ext-from-ldap", OTHER_SOURCE_ID),
                role(2L, "OPERATOR", "ext-from-here", SOURCE_ID),
                role(3L, "IAM_NATIVE", null, null));

        OutboundObjectAssembler.Assembled assembled =
                assembler.assemble(source(APP_ID), config(), SyncConstants.OBJECT_ROLE, List.of());

        assertNull(assembled.objects().get(0).value("externalId"));
        assertEquals("ext-from-here", assembled.objects().get(1).value("externalId"));
        assertNull(assembled.objects().get(2).value("externalId"),
                "IAM 自建的角色没有外部标识——这正是词表把 code 标成「通常作为自然键」的原因");
    }

    @Test
    @DisplayName("上级组织的外部标识同样过同源判定，编码则照原样推")
    void parentOrgFieldsFollowTheSameRule() {
        // 父组织排在后面一页，装配器要按 ID 补查一次（selectList 那条路径）
        givenOrgs(org(2L, "CHILD", null, null, 1L));
        givenOrgsById(org(1L, "PARENT", "ext-parent", OTHER_SOURCE_ID, null));

        OutboundObjectAssembler.Assembled assembled =
                assembler.assemble(source(APP_ID), config(), SyncConstants.OBJECT_ORG, List.of());

        OutboundObject object = assembled.objects().get(0);
        assertEquals("PARENT", object.value("parentCode"));
        assertNull(object.value("parentExternalId"), "父组织的外部标识来自另一个身份源");
    }

    // ============================== 用户组织关系跟着用户范围走 ==============================

    @Test
    @DisplayName("用户范围为空：一条关系都不查，否则会把全租户的部门归属写进客户方的表")
    void anEmptyUserSelectionMeansNoRelationQuery() {
        OutboundObjectAssembler.Assembled assembled =
                assembler.assemble(source(APP_ID), config(), SyncConstants.OBJECT_USER_ORG, List.of());

        assertTrue(assembled.objects().isEmpty());
        assertFalse(assembled.truncated());
        verifyNoInteractions(userOrgMapper);
    }

    @Test
    @DisplayName("关系行按用户范围查，两端任一侧在 IAM 里已不存在的行计进 skipped")
    void relationsWithAMissingEndAreSkipped() {
        givenUserOrgs(userOrg(1L, 100L, null), userOrg(2L, 404L, null));
        givenUsers(user(100L, "alice", "uuid-alice", null, null));
        givenOrgsById(org(1L, "SALES", null, null, null));

        OutboundObjectAssembler.Assembled assembled = assembler.assemble(source(APP_ID), config(),
                SyncConstants.OBJECT_USER_ORG, List.of(100L, 404L));

        assertEquals(1, assembled.size());
        assertEquals(1, assembled.skipped(), "推过去只会在客户方的表里留一条指向空气的关系");
        OutboundObject object = assembled.objects().get(0);
        assertEquals("alice", object.value("username"));
        assertEquals("uuid-alice", object.value("userUuid"));
        assertEquals("SALES", object.value("orgCode"));
        assertEquals(0, object.value("primaryFlag"), "primaryFlag 为 null 时按兼职处理");
    }

    @Test
    @DisplayName("主组织标记按 1/0 推，绑定表里的 open_id 优先于用户行上的 external_id")
    void primaryFlagAndUserExternalIdPrecedence() {
        givenUserOrgs(userOrg(1L, 100L, 1));
        givenUsers(user(100L, "alice", "uuid-alice", "ext-on-user-row", SOURCE_ID));
        givenOrgsById(org(1L, "SALES", null, null, null));
        givenLinks(link(100L, "open-id-100"));

        OutboundObjectAssembler.Assembled assembled =
                assembler.assemble(source(APP_ID), config(), SyncConstants.OBJECT_USER_ORG, List.of(100L));

        OutboundObject object = assembled.objects().get(0);
        assertEquals(1, object.value("primaryFlag"));
        assertEquals("open-id-100", object.value("userExternalId"),
                "nxi_user_link 的 open_id 才是「这个用户在这个源里叫什么」的权威");
    }

    // ============================== 截断 ==============================

    @Test
    @DisplayName("触到 maxObjects 上限要报 truncated，绝不静默截断")
    void hittingTheCapIsReportedNotSilent() {
        Page<RoleEntity> page = new Page<>(1, 2);
        page.setRecords(List.of(role(1L, "A", null, null), role(2L, "B", null, null)));
        // COUNT 的结果是 3：还有一行没读出来
        page.setTotal(3);
        doReturn(page).when(roleMapper).selectPage(any(), any());

        OutboundObjectAssembler.Assembled assembled =
                assembler.assemble(source(APP_ID), config("maxObjects", "2"), SyncConstants.OBJECT_ROLE, List.of());

        assertEquals(2, assembled.size());
        assertTrue(assembled.truncated());
    }

    @Test
    @DisplayName("命中数正好等于上限不算截断：用 COUNT 的结果判，不是用 records.size()")
    void exactlyAtTheCapIsNotTruncated() {
        Page<RoleEntity> page = new Page<>(1, 2);
        page.setRecords(List.of(role(1L, "A", null, null), role(2L, "B", null, null)));
        page.setTotal(2);
        doReturn(page).when(roleMapper).selectPage(any(), any());

        OutboundObjectAssembler.Assembled assembled =
                assembler.assemble(source(APP_ID), config("maxObjects", "2"), SyncConstants.OBJECT_ROLE, List.of());

        assertFalse(assembled.truncated(), "误报截断会让管理员以为还有数据没推");
    }

    // ============================== 类型分派与取值 ==============================

    @Test
    @DisplayName("用户与未知类型一律拒：走到这两个分支说明调用方与连接器的口径不一致")
    void userAndUnknownTypesAreRejected() {
        IllegalArgumentException user = assertThrows(IllegalArgumentException.class,
                () -> assembler.assemble(source(APP_ID), config(), SyncConstants.OBJECT_USER, List.of()));
        assertTrue(user.getMessage().contains("OutboundUserAssembler"), user.getMessage());

        IllegalArgumentException unknown = assertThrows(IllegalArgumentException.class,
                () -> assembler.assemble(source(APP_ID), config(), "GROUP", List.of()));
        assertTrue(unknown.getMessage().contains("GROUP"), unknown.getMessage());
    }

    @Test
    @DisplayName("效果为空的关系按 ALLOW 推，与权限码展开时的口径一致")
    void aBlankEffectIsPushedAsAllow() {
        givenRoles(role(1L, "AUDITOR", null, null));
        givenPermissions(permission(11L, "user:read", null, null));
        givenRolePermissions(relation(1L, 11L, null), relation(1L, 11L, "  "));

        OutboundObjectAssembler.Assembled assembled =
                assembler.assemble(source(APP_ID), config(), SyncConstants.OBJECT_ROLE_PERMISSION, List.of());

        assertEquals(2, assembled.size());
        assertEquals(SyncConstants.EFFECT_ALLOW, assembled.objects().get(0).value("effect"));
        assertEquals(SyncConstants.EFFECT_ALLOW, assembled.objects().get(1).value("effect"));
    }

    @Test
    @DisplayName("单次上限的缺省值是公开的：控制台与校验共用同一常量")
    void theDefaultCapIsPublished() {
        assertEquals(50_000, OutboundObjectAssembler.DEFAULT_MAX_PUSH_OBJECTS);
    }

    // ============================== 桩与夹具 ==============================

    private static IdSourceEntity source(Long targetAppId) {
        IdSourceEntity source = new IdSourceEntity();
        source.setId(SOURCE_ID);
        source.setTenantId(TENANT);
        source.setType("DATABASE");
        source.setTargetAppId(targetAppId);
        return source;
    }

    /** 推送配置。{@code maxObjects} 是唯一会被这里读到的键，因此值一律按整数解析。 */
    private static SourceConfig config(String... keyThenIntValue) {
        Map<String, Object> push = new LinkedHashMap<>();
        for (int i = 0; i + 1 < keyThenIntValue.length; i += 2) {
            push.put(keyThenIntValue[i], Integer.parseInt(keyThenIntValue[i + 1]));
        }
        return SourceConfig.builder()
                .sourceId(SOURCE_ID)
                .tenantId(TENANT)
                .type("DATABASE")
                .reversePushConfig(push)
                .build();
    }

    private static RoleEntity role(Long id, String code, String externalId, Long idSourceId) {
        RoleEntity entity = new RoleEntity();
        entity.setId(id);
        entity.setTenantId(TENANT);
        entity.setAppId(APP_ID);
        entity.setCode(code);
        entity.setName(code);
        entity.setExternalId(externalId);
        entity.setIdSourceId(idSourceId);
        return entity;
    }

    private static PermissionEntity permission(Long id, String code, String externalId, Long idSourceId) {
        PermissionEntity entity = new PermissionEntity();
        entity.setId(id);
        entity.setTenantId(TENANT);
        entity.setAppId(APP_ID);
        entity.setCode(code);
        entity.setName(code);
        entity.setExternalId(externalId);
        entity.setIdSourceId(idSourceId);
        return entity;
    }

    private static RolePermissionEntity relation(Long roleId, Long permissionId, String effect) {
        RolePermissionEntity entity = new RolePermissionEntity();
        entity.setTenantId(TENANT);
        entity.setRoleId(roleId);
        entity.setPermissionId(permissionId);
        entity.setEffect(effect);
        return entity;
    }

    private static OrgEntity org(Long id, String code, String externalId, Long idSourceId, Long parentId) {
        OrgEntity entity = new OrgEntity();
        entity.setId(id);
        entity.setTenantId(TENANT);
        entity.setCode(code);
        entity.setName(code);
        entity.setExternalId(externalId);
        entity.setIdSourceId(idSourceId);
        entity.setParentId(parentId);
        return entity;
    }

    private static UserEntity user(Long id, String username, String uuid, String externalId, Long idSourceId) {
        UserEntity entity = new UserEntity();
        entity.setId(id);
        entity.setTenantId(TENANT);
        entity.setUsername(username);
        entity.setUuid(uuid);
        entity.setExternalId(externalId);
        entity.setIdSourceId(idSourceId);
        return entity;
    }

    private static UserOrgEntity userOrg(Long id, Long userId, Integer primaryFlag) {
        UserOrgEntity entity = new UserOrgEntity();
        entity.setId(id);
        entity.setTenantId(TENANT);
        entity.setUserId(userId);
        entity.setOrgId(1L);
        entity.setPrimaryFlag(primaryFlag);
        return entity;
    }

    private static UserLinkEntity link(Long userId, String openId) {
        UserLinkEntity entity = new UserLinkEntity();
        entity.setTenantId(TENANT);
        entity.setUserId(userId);
        entity.setProviderType("DATABASE");
        entity.setProviderId(SOURCE_ID);
        entity.setOpenId(openId);
        return entity;
    }

    @SafeVarargs
    private static <T> Page<T> page(T... records) {
        Page<T> page = new Page<>(1, records.length == 0 ? 10 : records.length);
        page.setRecords(List.of(records));
        page.setTotal(records.length);
        return page;
    }

    @SafeVarargs
    private final void givenRoles(RoleEntity... roles) {
        doReturn(page(roles)).when(roleMapper).selectPage(any(), any());
    }

    @SafeVarargs
    private final void givenPermissions(PermissionEntity... permissions) {
        doReturn(page(permissions)).when(permissionMapper).selectPage(any(), any());
    }

    @SafeVarargs
    private final void givenRolePermissions(RolePermissionEntity... relations) {
        doReturn(List.of(relations)).when(rolePermissionMapper).selectList(any());
    }

    @SafeVarargs
    private final void givenOrgs(OrgEntity... orgs) {
        doReturn(page(orgs)).when(orgMapper).selectPage(any(), any());
    }

    /** 关系装配与父组织补查走的都是 {@code orgMapper.selectList}，与分页那条路径分开桩。 */
    @SafeVarargs
    private final void givenOrgsById(OrgEntity... orgs) {
        doReturn(List.of(orgs)).when(orgMapper).selectList(any());
    }

    @SafeVarargs
    private final void givenUsers(UserEntity... users) {
        doReturn(List.of(users)).when(userMapper).selectList(any());
    }

    @SafeVarargs
    private final void givenUserOrgs(UserOrgEntity... relations) {
        doReturn(List.of(relations)).when(userOrgMapper).selectList(any());
    }

    @SafeVarargs
    private final void givenLinks(UserLinkEntity... links) {
        doReturn(List.of(links)).when(userLinkMapper).selectList(any());
    }

    @SuppressWarnings("unchecked")
    private LambdaQueryWrapper<RoleEntity> roleWrapper() {
        ArgumentCaptor<Wrapper<RoleEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(roleMapper).selectPage(any(), captor.capture());
        return (LambdaQueryWrapper<RoleEntity>) captor.getValue();
    }

    @SuppressWarnings("unchecked")
    private LambdaQueryWrapper<PermissionEntity> permissionWrapper() {
        ArgumentCaptor<Wrapper<PermissionEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(permissionMapper).selectPage(any(), captor.capture());
        return (LambdaQueryWrapper<PermissionEntity>) captor.getValue();
    }

    @SuppressWarnings("unchecked")
    private LambdaQueryWrapper<OrgEntity> orgWrapper() {
        ArgumentCaptor<Wrapper<OrgEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(orgMapper).selectPage(any(), captor.capture());
        return (LambdaQueryWrapper<OrgEntity>) captor.getValue();
    }

    /** 条件片段，占位符还原成 {@code ?}，空白归一——断言读它而不是读 SQL 排版。 */
    private static String capturedSql(LambdaQueryWrapper<?> wrapper) {
        return wrapper.getTargetSql().replaceAll("\\s+", " ");
    }

    private static Map<String, Object> capturedParams(LambdaQueryWrapper<?> wrapper) {
        return wrapper.getParamNameValuePairs();
    }
}
