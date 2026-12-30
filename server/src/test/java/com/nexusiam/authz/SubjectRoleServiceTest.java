package com.nexusiam.authz;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.dto.SubjectRoleGrantRequest;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.entity.SubjectRoleEntity;
import com.nexusiam.authz.mapper.SubjectRoleMapper;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;
import com.nexusiam.authz.support.SubjectScopeResolver;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.session.impl.RedisLockSupport;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 主体角色绑定的有效角色解析与职责分离单元测试（纯 Mockito，无 Spring 上下文/DB/Redis）。
 */
class SubjectRoleServiceTest {

    private static final Long TENANT = 7L;
    private static final Long USER_ID = 1L;
    private static final LocalDateTime NOW = LocalDateTime.now();

    private SubjectRoleMapper subjectRoleMapper;
    private RoleService roleService;
    private SubjectScopeResolver scopeResolver;
    private AuthzCache authzCache;
    private AuditService auditService;
    private IdentityEventPublisher eventPublisher;
    private SubjectRoleService service;

    /** 角色字典：id → 角色。expandRoles 的桩按传入 id 集合返回。 */
    private final Map<Long, RoleEntity> roleDict = Map.of(
            100L, role(100L, "AUDITOR"),
            101L, role(101L, "DEVELOPER"),
            103L, role(103L, "PLATFORM_READER"),
            500L, role(500L, "PAYMENT_APPROVER"));

    /** LambdaUpdateWrapper.set() 会即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, SubjectRoleEntity.class);
        TableInfoHelper.initTableInfo(assistant, RoleEntity.class);
    }

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        subjectRoleMapper = mock(SubjectRoleMapper.class);
        roleService = mock(RoleService.class);
        scopeResolver = mock(SubjectScopeResolver.class);
        authzCache = mock(AuthzCache.class);
        auditService = mock(AuditService.class);
        eventPublisher = mock(IdentityEventPublisher.class);
        ObjectProvider<UserDirectoryPort> directoryPort = mock(ObjectProvider.class);
        when(directoryPort.getIfAvailable()).thenReturn(null);
        service = new SubjectRoleService(subjectRoleMapper, roleService, scopeResolver,
                new AuthzCacheInvalidator(authzCache),
                auditService, eventPublisher, directoryPort, mock(RedisLockSupport.class));
    }

    @Test
    @DisplayName("有效角色合并直接授予、组继承、组织继承与平台级角色，并去重")
    void effectiveRoleCodesMergesDirectInheritedAndPlatformRoles() {
        when(scopeResolver.resolve(TENANT, "USER", USER_ID)).thenReturn(scope(Set.of("dev"), Set.of(20L), Set.of(300L)));
        when(subjectRoleMapper.selectList(any())).thenReturn(List.of(
                binding("USER", USER_ID, 100L, TENANT, null, NOW.minusDays(1)),
                binding("GROUP", 20L, 101L, TENANT, null, NOW.minusDays(1)),
                binding("ORG", 300L, 103L, 0L, null, NOW.minusDays(1)),
                // 同一角色经组与直接授予重复命中，必须去重
                binding("USER", USER_ID, 100L, TENANT, null, NOW.minusDays(1))));
        stubExpandRoles();

        Set<String> codes = service.effectiveRoleCodes(TENANT, "USER", USER_ID);

        assertEquals(Set.of("AUDITOR", "DEVELOPER", "PLATFORM_READER"), codes);
        assertEquals(3, service.effectiveRoleIds(TENANT, "USER", USER_ID).size());
    }

    @Test
    @DisplayName("已过期与未生效的绑定不会出现在任何读路径")
    void expiredAndNotYetEffectiveGrantsAreExcluded() {
        when(scopeResolver.resolve(TENANT, "USER", USER_ID)).thenReturn(emptyScope());
        when(subjectRoleMapper.selectList(any())).thenReturn(List.of(
                binding("USER", USER_ID, 100L, TENANT, NOW.minusHours(1), NOW.minusDays(1)),
                binding("USER", USER_ID, 101L, TENANT, NOW.plusDays(1), NOW.minusDays(1)),
                binding("USER", USER_ID, 103L, TENANT, null, NOW.plusDays(1)),
                binding("USER", USER_ID, 500L, TENANT, null, NOW.minusDays(1))));
        stubExpandRoles();

        Set<String> codes = service.effectiveRoleCodes(TENANT, "USER", USER_ID);

        assertFalse(codes.contains("AUDITOR"), "已过期绑定必须被排除");
        assertFalse(codes.contains("PLATFORM_READER"), "未生效绑定必须被排除");
        assertEquals(Set.of("DEVELOPER", "PAYMENT_APPROVER"), codes);
    }

    @Test
    @DisplayName("全部绑定过期时有效角色为空集")
    void allGrantsExpiredYieldsEmptyRoles() {
        when(scopeResolver.resolve(TENANT, "USER", USER_ID)).thenReturn(emptyScope());
        when(subjectRoleMapper.selectList(any())).thenReturn(List.of(
                binding("USER", USER_ID, 100L, TENANT, NOW.minusSeconds(1), NOW.minusDays(1))));
        stubExpandRoles();

        assertTrue(service.effectiveRoleCodes(TENANT, "USER", USER_ID).isEmpty());
    }

    @Test
    @DisplayName("主体 ID 缺失时直接返回空集，不查库")
    void nullSubjectIdShortCircuits() {
        assertTrue(service.effectiveRoleCodes(TENANT, "USER", null).isEmpty());
        assertTrue(service.effectiveRoleIds(TENANT, null, USER_ID).isEmpty());
        verify(subjectRoleMapper, never()).selectList(any());
    }

    @Test
    @DisplayName("授予违反职责分离约束的角色被拒绝并审计")
    void grantRefusedOnSeparationOfDutyConflict() {
        stubSodConflict();

        BizException ex = assertThrows(BizException.class, () -> service.grant(TENANT, "USER", USER_ID, 500L,
                null, "MANUAL", null, null, null, "临时授权", "admin", false));

        assertEquals(ErrorCode.SEPARATION_OF_DUTY, ex.getErrorCode());
        assertTrue(ex.getMessage().contains("AUDITOR"));
        verify(subjectRoleMapper, never()).insert(any(SubjectRoleEntity.class));
        verify(auditService).record(any(AuditEvent.class));
        verify(eventPublisher, never()).publish(any(IdentityEvent.class));
    }

    @Test
    @DisplayName("请求体里的 skipSodCheck 对非平台管理员无效，职责分离仍拦")
    void skipSodCheckInRequestBodyIsIgnoredForTenantAdmin() {
        stubSodConflict();

        BizException ex = assertThrows(BizException.class,
                () -> service.grant(TENANT, grantRequest(true), "admin"));

        assertEquals(ErrorCode.SEPARATION_OF_DUTY, ex.getErrorCode());
        verify(subjectRoleMapper, never()).insert(any(SubjectRoleEntity.class));
    }

    @Test
    @DisplayName("平台管理员才真的能跳过职责分离校验")
    void skipSodCheckIsHonouredForPlatformAdmin() {
        stubSodConflict();
        when(subjectRoleMapper.selectOne(any())).thenReturn(null);
        when(subjectRoleMapper.insert(any(SubjectRoleEntity.class))).thenAnswer(invocation -> {
            invocation.getArgument(0, SubjectRoleEntity.class).setId(999L);
            return 1;
        });
        TenantContext.set(TenantContext.Ctx.builder().tenantId(TENANT).platformAdmin(true).build());
        try {
            assertEquals(Long.valueOf(999L), service.grant(TENANT, grantRequest(true), "platform"));
        } finally {
            TenantContext.clear();
        }
    }

    @Test
    @DisplayName("正常授予写入绑定、失效缓存、发布 role.granted 事件并审计")
    void grantPersistsBindingEvictsCacheAndPublishesEvent() {
        RoleEntity target = roleDict.get(500L);
        when(roleService.requireGrantableRole(TENANT, 500L)).thenReturn(target);
        when(roleService.conflictTokens(target)).thenReturn(Set.of());
        when(scopeResolver.resolve(TENANT, "USER", USER_ID)).thenReturn(emptyScope());
        when(subjectRoleMapper.selectList(any())).thenReturn(List.of());
        when(subjectRoleMapper.selectOne(any())).thenReturn(null);
        when(subjectRoleMapper.insert(any(SubjectRoleEntity.class))).thenAnswer(invocation -> {
            SubjectRoleEntity entity = invocation.getArgument(0);
            entity.setId(999L);
            return 1;
        });
        stubExpandRoles();

        Long id = service.grant(TENANT, "USER", USER_ID, 500L, null, "MANUAL",
                null, NOW.plusDays(7), null, "项目需要", "admin", false);

        assertEquals(Long.valueOf(999L), id);
        verify(authzCache).evictSubject(TENANT, "USER", USER_ID);
        verify(auditService).record(any(AuditEvent.class));
        ArgumentCaptor<IdentityEvent> captor = ArgumentCaptor.forClass(IdentityEvent.class);
        verify(eventPublisher).publish(captor.capture());
        assertEquals(IdentityEvents.ROLE_GRANTED, captor.getValue().getEventType());
        assertEquals(TENANT, captor.getValue().getTenantId());
        assertEquals("PAYMENT_APPROVER", captor.getValue().getPayload().get("roleCode"));
    }

    @Test
    @DisplayName("回收角色标记 REVOKED、失效缓存并发布 role.revoked 事件")
    void revokeMarksBindingRevokedAndPublishesEvent() {
        when(subjectRoleMapper.update(any(), any())).thenReturn(1);
        when(roleService.requireRole(TENANT, 100L)).thenReturn(roleDict.get(100L));

        int rows = service.revoke(TENANT, "USER", USER_ID, 100L, null, "离职清理", "admin");

        assertEquals(1, rows);
        verify(authzCache).evictSubject(TENANT, "USER", USER_ID);
        ArgumentCaptor<IdentityEvent> captor = ArgumentCaptor.forClass(IdentityEvent.class);
        verify(eventPublisher).publish(captor.capture());
        assertEquals(IdentityEvents.ROLE_REVOKED, captor.getValue().getEventType());
        verify(auditService).record(any(AuditEvent.class));
    }

    @Test
    @DisplayName("主体注销时回收全部绑定：全部置 REVOKED、失效缓存并发布 role.revoked")
    void revokeAllRevokesEveryBindingOfTheSubject() {
        when(subjectRoleMapper.update(any(), any())).thenReturn(3);

        int rows = service.revokeAll(TENANT, "GROUP", 42L, "用户组已删除", "system:identity");

        assertEquals(3, rows);
        verify(authzCache).evictSubject(TENANT, "GROUP", 42L);
        verify(auditService).record(any(AuditEvent.class));
        ArgumentCaptor<IdentityEvent> captor = ArgumentCaptor.forClass(IdentityEvent.class);
        verify(eventPublisher).publish(captor.capture());
        assertEquals(IdentityEvents.ROLE_REVOKED, captor.getValue().getEventType());
        assertEquals("GROUP", captor.getValue().getPayload().get("subjectType"));
        assertEquals(42L, captor.getValue().getPayload().get("subjectId"));
    }

    @Test
    @DisplayName("没有绑定可回收时不发事件也不失效缓存")
    void revokeAllWithoutBindingStaysQuiet() {
        when(subjectRoleMapper.update(any(), any())).thenReturn(0);

        int rows = service.revokeAll(TENANT, "ORG", 42L, "组织已删除", "system:identity");

        assertEquals(0, rows);
        verify(authzCache, never()).evictSubject(any(), any(), any());
        verify(eventPublisher, never()).publish(any(IdentityEvent.class));
    }

    @Test
    @DisplayName("非法主体类型被拒绝")
    void invalidSubjectTypeRejected() {
        BizException ex = assertThrows(BizException.class, () -> service.effectiveRoleCodes(TENANT, "TENANT", USER_ID));
        assertEquals(ErrorCode.BAD_REQUEST, ex.getErrorCode());
    }

    // ============================== 工具 ==============================

    /** PAYMENT_APPROVER 与用户已持有的 AUDITOR 互斥，任何一次授予都应触发职责分离校验。 */
    private void stubSodConflict() {
        RoleEntity target = roleDict.get(500L);
        target.setMutuallyExclusive("AUDITOR");
        when(roleService.requireGrantableRole(TENANT, 500L)).thenReturn(target);
        when(roleService.conflictTokens(target)).thenReturn(Set.of("AUDITOR"));
        when(roleService.conflictTokens(roleDict.get(100L))).thenReturn(Set.of());
        when(scopeResolver.resolve(TENANT, "USER", USER_ID)).thenReturn(emptyScope());
        when(subjectRoleMapper.selectList(any())).thenReturn(List.of(
                binding("USER", USER_ID, 100L, TENANT, null, NOW.minusDays(1))));
        stubExpandRoles();
    }

    private static SubjectRoleGrantRequest grantRequest(boolean skipSodCheck) {
        SubjectRoleGrantRequest request = new SubjectRoleGrantRequest();
        request.setSubjectType("USER");
        request.setSubjectId(USER_ID);
        request.setRoleId(500L);
        request.setSource("MANUAL");
        request.setReason("临时授权");
        request.setSkipSodCheck(skipSodCheck);
        return request;
    }

    private void stubExpandRoles() {
        when(roleService.expandRoles(eq(TENANT), any())).thenAnswer(invocation -> {
            Collection<Long> ids = invocation.getArgument(1);
            List<RoleEntity> expanded = new ArrayList<>();
            if (ids != null) {
                ids.stream().filter(roleDict::containsKey).forEach(id -> expanded.add(roleDict.get(id)));
            }
            return expanded;
        });
    }

    private static RoleEntity role(Long id, String code) {
        return RoleEntity.builder()
                .id(id)
                .tenantId(TENANT)
                .code(code)
                .name(code)
                .status("ACTIVE")
                .maxMembers(0)
                .systemBuiltin(0)
                .build();
    }

    private static SubjectRoleEntity binding(String subjectType, Long subjectId, Long roleId, Long tenantId,
                                             LocalDateTime expireAt, LocalDateTime effectiveAt) {
        return SubjectRoleEntity.builder()
                .id((long) (roleId * 1000 + subjectId))
                .tenantId(tenantId)
                .subjectType(subjectType)
                .subjectId(subjectId)
                .roleId(roleId)
                .status("ACTIVE")
                .source("MANUAL")
                .effectiveAt(effectiveAt)
                .expireAt(expireAt)
                .build();
    }

    private static SubjectScopeResolver.Scope scope(Set<String> groupCodes, Set<Long> groupIds, Set<Long> orgIds) {
        return SubjectScopeResolver.Scope.builder()
                .groupCodes(new LinkedHashSet<>(groupCodes))
                .groupIds(new LinkedHashSet<>(groupIds))
                .orgIds(new LinkedHashSet<>(orgIds))
                .build();
    }

    private static SubjectScopeResolver.Scope emptyScope() {
        return scope(Set.of(), Set.of(), Set.of());
    }
}
