package com.nexusiam.authz;

import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.mapper.PermissionMapper;
import com.nexusiam.authz.service.AppGrantService;
import com.nexusiam.authz.service.AuthzQueryService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AppScopes;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.SubjectScopeResolver;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 授权查询端口实现单元测试：角色→权限展开、缓存命中/回源、Redis 故障降级（纯 Mockito）。
 */
class AuthzQueryServiceTest {

    private static final Long TENANT = 7L;
    private static final Long USER_ID = 1L;
    private static final String SUBJECT_TYPE = "USER";

    private SubjectRoleService subjectRoleService;
    private RoleService roleService;
    private AppGrantService appGrantService;
    private SubjectScopeResolver scopeResolver;
    private PermissionMapper permissionMapper;
    private AuthzCache authzCache;
    private AuthzQueryService service;

    @BeforeEach
    void setUp() {
        subjectRoleService = mock(SubjectRoleService.class);
        roleService = mock(RoleService.class);
        appGrantService = mock(AppGrantService.class);
        scopeResolver = mock(SubjectScopeResolver.class);
        permissionMapper = mock(PermissionMapper.class);
        authzCache = mock(AuthzCache.class);
        service = new AuthzQueryService(subjectRoleService, roleService, appGrantService, scopeResolver,
                permissionMapper, authzCache);
    }

    @Test
    @DisplayName("有效角色经 nxi_role_permission 展开为权限编码并写入缓存")
    void expandsRolesToPermissionCodes() {
        when(authzCache.getPermissionCodes(TENANT, SUBJECT_TYPE, USER_ID)).thenReturn(null);
        when(subjectRoleService.effectiveRoleIds(TENANT, SUBJECT_TYPE, USER_ID))
                .thenReturn(new LinkedHashSet<>(List.of(100L, 101L)));
        when(permissionMapper.selectCodesByRoleIds(eq(TENANT), any(), anyLong()))
                .thenReturn(List.of("app:read", "app:write", "app:read"));

        Set<String> codes = service.permissionCodesOf(TENANT, SUBJECT_TYPE, USER_ID);

        assertEquals(Set.of("app:read", "app:write"), codes, "重复权限码必须去重");
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Collection<Long>> captor = ArgumentCaptor.forClass(Collection.class);
        verify(permissionMapper).selectCodesByRoleIds(eq(TENANT), captor.capture(), anyLong());
        assertEquals(Set.of(100L, 101L), new LinkedHashSet<>(captor.getValue()));
        verify(authzCache).putPermissionCodes(eq(TENANT), eq(SUBJECT_TYPE), eq(USER_ID), any());
    }

    @Test
    @DisplayName("控制台鉴权恒定只展开 IAM 平台档（app_id = 0）的权限码")
    void consoleAuthorizationOnlyExpandsThePlatformNamespace() {
        when(authzCache.getPermissionCodes(TENANT, SUBJECT_TYPE, USER_ID)).thenReturn(null);
        when(subjectRoleService.effectiveRoleIds(TENANT, SUBJECT_TYPE, USER_ID))
                .thenReturn(new LinkedHashSet<>(List.of(100L)));
        // 刻意用 anyLong() 放宽桩：断言 app_id 由下面那个 captor 单独负责，
        // 这样一旦回归，失败信息说的是「展开的应用档错了」，而不是「权限码列表为空」。
        when(permissionMapper.selectCodesByRoleIds(eq(TENANT), any(), anyLong()))
                .thenReturn(List.of("user:read"));

        assertEquals(Set.of("user:read"), service.permissionCodesOf(TENANT, SUBJECT_TYPE, USER_ID));

        ArgumentCaptor<Long> appCaptor = ArgumentCaptor.forClass(Long.class);
        verify(permissionMapper).selectCodesByRoleIds(eq(TENANT), any(), appCaptor.capture());
        assertEquals(AppScopes.PLATFORM_APP_ID, appCaptor.getValue().longValue(),
                "控制台鉴权只能展开 app_id = 0 这一档。放宽它，某个业务应用同步进来的同名权限码"
                        + "就会串进控制台鉴权——而 nxi:authz:perm:{tenant}:{type}:{id} 这个缓存键"
                        + "没有应用维度，缓存的永远是平台档。请恢复 AppScopes.PLATFORM_APP_ID");
    }

    @Test
    @DisplayName("按应用展开权限码只查该应用的命名空间，且一次都不碰平台档的缓存键")
    void appScopedExpansionBypassesThePlatformCache() {
        // 必须显式桩成 null：Mockito 对未打桩的 Set 返回值给的是空集合，
        // 不桩的话下面那句 permissionCodesOf 会被当成缓存命中直接返回，反证就成了空转
        when(authzCache.getPermissionCodes(TENANT, SUBJECT_TYPE, USER_ID)).thenReturn(null);
        when(subjectRoleService.effectiveRoleIds(TENANT, SUBJECT_TYPE, USER_ID))
                .thenReturn(new LinkedHashSet<>(List.of(100L)));
        when(permissionMapper.selectCodesByRoleIds(eq(TENANT), any(), anyLong()))
                .thenReturn(List.of("crm:read", "crm:write"));

        assertEquals(Set.of("crm:read", "crm:write"),
                service.appPermissionCodesOf(TENANT, SUBJECT_TYPE, USER_ID, 42L));

        ArgumentCaptor<Long> appCaptor = ArgumentCaptor.forClass(Long.class);
        verify(permissionMapper).selectCodesByRoleIds(eq(TENANT), any(), appCaptor.capture());
        assertEquals(42L, appCaptor.getValue().longValue(),
                "按应用展开必须拿应用自己的 id 当命名空间。传成 0 就是把控制台那套管理权限码"
                        + "（role:write 一类）发进业务应用的 access_token");

        // nxi:authz:perm:{tenant}:{type}:{id} 这个键没有应用维度：读它会把平台档的权限码
        // 当成应用档下发进令牌，写它会把应用档灌进控制台鉴权用的缓存并滞留整个 TTL
        verify(authzCache, never()).getPermissionCodes(any(), anyString(), any());
        verify(authzCache, never()).putPermissionCodes(any(), anyString(), any(), any());

        // 反证上面两句不是空断言：同一个缓存 mock，走控制台那一路时确实被读被写，
        // 而两个命名空间用的 appId 也确实不同
        service.permissionCodesOf(TENANT, SUBJECT_TYPE, USER_ID);
        verify(authzCache).getPermissionCodes(TENANT, SUBJECT_TYPE, USER_ID);
        verify(authzCache).putPermissionCodes(eq(TENANT), eq(SUBJECT_TYPE), eq(USER_ID), any());
        ArgumentCaptor<Long> both = ArgumentCaptor.forClass(Long.class);
        verify(permissionMapper, times(2)).selectCodesByRoleIds(eq(TENANT), any(), both.capture());
        assertEquals(List.of(42L, AppScopes.PLATFORM_APP_ID), both.getAllValues());
    }

    @Test
    @DisplayName("按应用展开时 appId 为 null 归到平台档，展开失败返回空集而不是抛出")
    void appScopedExpansionNormalizesNullAndSwallowsFailures() {
        when(subjectRoleService.effectiveRoleIds(TENANT, SUBJECT_TYPE, USER_ID))
                .thenReturn(new LinkedHashSet<>(List.of(100L)));
        when(permissionMapper.selectCodesByRoleIds(eq(TENANT), any(), eq(AppScopes.PLATFORM_APP_ID)))
                .thenReturn(List.of("user:read"));

        assertEquals(Set.of("user:read"), service.appPermissionCodesOf(TENANT, SUBJECT_TYPE, USER_ID, null));

        // 签发路径上抛出等于整条登录失败，少下发一个声明只是令牌里少个字段
        when(permissionMapper.selectCodesByRoleIds(eq(TENANT), any(), anyLong()))
                .thenThrow(new IllegalStateException("connection reset"));
        assertEquals(Set.of(),
                assertDoesNotThrow(() -> service.appPermissionCodesOf(TENANT, SUBJECT_TYPE, USER_ID, 42L)));
        verifyNoInteractions(authzCache);
    }

    @Test
    @DisplayName("按应用展开角色只出该应用命名空间的那些，平台档一个都不掺进来")
    void appScopedRoleExpansionKeepsOnlyTheRequestedNamespace() {
        when(subjectRoleService.effectiveRoles(TENANT, SUBJECT_TYPE, USER_ID)).thenReturn(List.of(
                role("TENANT_ADMIN", AppScopes.PLATFORM_APP_ID),
                // app_id 列是 NOT NULL DEFAULT 0，但历史行与手工插入仍可能是 null，
                // 归一化必须发生在比较的这一侧，否则平台角色会被错误排除
                role("LEGACY_ADMIN", null),
                role("crm-sales", 42L),
                role("crm-ops", 42L),
                role("erp-admin", 43L),
                role("   ", 42L),
                role(null, 42L)));

        assertEquals(Set.of("crm-sales", "crm-ops"),
                service.appRoleCodesOf(TENANT, SUBJECT_TYPE, USER_ID, 42L),
                "roles 声明只能装这个应用命名空间里的角色。放宽它，TENANT_ADMIN 这类 IAM 管理角色"
                        + "就会进业务应用的令牌，而下游 PEP 是照着 roles 判权的");

        // 反向也要钉：内置控制台客户端不是 OidcClientRegistrar 写下的，身上没有归属标记，
        // appId 传 null 必须归到平台档，而不是「什么都拿不到」
        assertEquals(Set.of("TENANT_ADMIN", "LEGACY_ADMIN"),
                service.appRoleCodesOf(TENANT, SUBJECT_TYPE, USER_ID, null),
                "appId 为 null 时必须按平台档解释，否则内置控制台客户端的 roles 会整份空掉");

        // nxi:authz:perm:{tenant}:{type}:{id} 这个键没有应用维度，读写它都会污染另一个命名空间
        verifyNoInteractions(authzCache, permissionMapper);
    }

    @Test
    @DisplayName("角色展开失败返回空集而不是抛出：这条跑在令牌签发里")
    void appScopedRoleExpansionSwallowsFailures() {
        when(subjectRoleService.effectiveRoles(TENANT, SUBJECT_TYPE, USER_ID))
                .thenThrow(new IllegalStateException("connection reset"));

        assertEquals(Set.of(),
                assertDoesNotThrow(() -> service.appRoleCodesOf(TENANT, SUBJECT_TYPE, USER_ID, 42L)),
                "签发路径上抛出等于整条登录失败，少一个角色声明只是令牌里少个字段");
        assertEquals(Set.of(), service.appRoleCodesOf(TENANT, SUBJECT_TYPE, null, 42L),
                "连主体 id 都没有时无从展开，也不该去查一次库");
        verifyNoInteractions(authzCache, permissionMapper);
    }

    @Test
    @DisplayName("缓存命中时不再访问数据库")
    void cacheHitSkipsDatabase() {
        when(authzCache.getPermissionCodes(TENANT, SUBJECT_TYPE, USER_ID))
                .thenReturn(new LinkedHashSet<>(List.of("cached:read")));

        Set<String> codes = service.permissionCodesOf(TENANT, SUBJECT_TYPE, USER_ID);

        assertEquals(Set.of("cached:read"), codes);
        verify(permissionMapper, never()).selectCodesByRoleIds(any(), any(), anyLong());
        verify(subjectRoleService, never()).effectiveRoleIds(any(), anyString(), any());
    }

    @Test
    @DisplayName("没有任何角色时返回空集，且不发起展开查询")
    void noRolesYieldsEmptyPermissions() {
        when(authzCache.getPermissionCodes(TENANT, SUBJECT_TYPE, USER_ID)).thenReturn(null);
        when(subjectRoleService.effectiveRoleIds(TENANT, SUBJECT_TYPE, USER_ID)).thenReturn(Set.of());

        assertTrue(service.permissionCodesOf(TENANT, SUBJECT_TYPE, USER_ID).isEmpty());
        verify(permissionMapper, never()).selectCodesByRoleIds(any(), any(), anyLong());
    }

    @Test
    @DisplayName("缓存组件抛异常时回落数据库直读，不向上抛出")
    void cacheFailureFallsBackToDatabase() {
        when(authzCache.getPermissionCodes(TENANT, SUBJECT_TYPE, USER_ID))
                .thenThrow(new IllegalStateException("redis connection refused"));
        doThrow(new IllegalStateException("redis connection refused"))
                .when(authzCache).putPermissionCodes(any(), anyString(), any(), any());
        when(subjectRoleService.effectiveRoleIds(TENANT, SUBJECT_TYPE, USER_ID))
                .thenReturn(new LinkedHashSet<>(List.of(100L)));
        when(permissionMapper.selectCodesByRoleIds(eq(TENANT), any(), anyLong())).thenReturn(List.of("app:read"));

        Set<String> codes = assertDoesNotThrow(() -> service.permissionCodesOf(TENANT, SUBJECT_TYPE, USER_ID));

        assertEquals(Set.of("app:read"), codes);
        verify(permissionMapper).selectCodesByRoleIds(eq(TENANT), any(), anyLong());
    }

    @Test
    @DisplayName("真实 AuthzCache 搭配不可用的 Redis 时，端口仍然返回数据库结果")
    void realCacheWithBrokenRedisDegradesGracefully() {
        StringRedisTemplate brokenRedis = mock(StringRedisTemplate.class);
        when(brokenRedis.opsForValue()).thenThrow(new IllegalStateException("connection refused"));
        AuthzCache realCache = new AuthzCache(brokenRedis);
        AuthzQueryService degraded = new AuthzQueryService(subjectRoleService, roleService, appGrantService,
                scopeResolver, permissionMapper, realCache);
        when(subjectRoleService.effectiveRoleIds(TENANT, SUBJECT_TYPE, USER_ID))
                .thenReturn(new LinkedHashSet<>(List.of(100L)));
        when(permissionMapper.selectCodesByRoleIds(eq(TENANT), any(), anyLong())).thenReturn(List.of("app:read"));

        Set<String> codes = assertDoesNotThrow(() -> degraded.permissionCodesOf(TENANT, SUBJECT_TYPE, USER_ID));

        assertEquals(Set.of("app:read"), codes);
        assertEquals("nxi:authz:perm:7:USER:1", AuthzCache.permissionKey(TENANT, SUBJECT_TYPE, USER_ID));
        assertDoesNotThrow(() -> realCache.evictSubject(TENANT, SUBJECT_TYPE, USER_ID));
        assertDoesNotThrow(() -> realCache.evictTenant(TENANT));
    }

    @Test
    @DisplayName("hasPermission 支持精确匹配、前缀通配与全通配")
    void hasPermissionSupportsWildcards() {
        when(authzCache.getPermissionCodes(TENANT, SUBJECT_TYPE, USER_ID))
                .thenReturn(new LinkedHashSet<>(List.of("app:*", "user:read")));

        assertTrue(service.hasPermission(TENANT, SUBJECT_TYPE, USER_ID, "app:finance:approve"));
        assertTrue(service.hasPermission(TENANT, SUBJECT_TYPE, USER_ID, "user:read"));
        assertFalse(service.hasPermission(TENANT, SUBJECT_TYPE, USER_ID, "role:delete"));
        assertFalse(service.hasPermission(TENANT, SUBJECT_TYPE, USER_ID, " "));
    }

    @Test
    @DisplayName("角色编码、组编码、应用授权与角色查询委派到对应服务")
    void delegatesToCollaborators() {
        when(subjectRoleService.effectiveRoleCodes(TENANT, SUBJECT_TYPE, USER_ID))
                .thenReturn(new LinkedHashSet<>(List.of("AUDITOR")));
        when(scopeResolver.groupCodesOf(TENANT, USER_ID)).thenReturn(new LinkedHashSet<>(List.of("dev", "sre")));
        when(appGrantService.grantedAppIdsOfUser(TENANT, USER_ID)).thenReturn(new LinkedHashSet<>(List.of(9L, 10L)));
        when(appGrantService.appRolesOf(TENANT, USER_ID, 9L)).thenReturn(List.of("finance-admin"));
        when(roleService.findRoleId(TENANT, "AUDITOR")).thenReturn(Optional.of(100L));

        assertEquals(Set.of("AUDITOR"), service.roleCodesOf(TENANT, SUBJECT_TYPE, USER_ID));
        assertEquals(Set.of("dev", "sre"), service.groupCodesOf(TENANT, USER_ID));
        assertEquals(Set.of(9L, 10L), service.grantedAppIdsOf(TENANT, USER_ID));
        assertEquals(List.of("finance-admin"), service.appRolesOf(TENANT, USER_ID, 9L));
        assertEquals(Optional.of(100L), service.findRoleId(TENANT, "AUDITOR"));
    }

    @Test
    @DisplayName("端口的授予/回收/职责分离方法委派到主体角色服务")
    void grantRevokeAndSodDelegate() {
        LocalDateTime expireAt = LocalDateTime.now().plusHours(2);
        when(subjectRoleService.checkSeparationOfDuty(TENANT, SUBJECT_TYPE, USER_ID, 100L))
                .thenReturn(List.of("AUDITOR"));

        service.grantRole(TENANT, "user", USER_ID, 100L, expireAt, "APPROVAL", "admin");
        verify(subjectRoleService).grant(TENANT, SUBJECT_TYPE, USER_ID, 100L, null, "APPROVAL",
                null, expireAt, null, null, "admin", false);

        service.revokeRole(TENANT, SUBJECT_TYPE, USER_ID, 100L, "离职清理", "admin");
        verify(subjectRoleService).revoke(TENANT, SUBJECT_TYPE, USER_ID, 100L, null, "离职清理", "admin");

        assertEquals(List.of("AUDITOR"),
                service.checkSeparationOfDuty(TENANT, SUBJECT_TYPE, USER_ID, 100L));
    }

    /** 命名空间过滤只读这两个字段，其余列留空即可。 */
    private static RoleEntity role(String code, Long appId) {
        return RoleEntity.builder().code(code).appId(appId).build();
    }
}
