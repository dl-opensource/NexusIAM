package com.nexusiam.authz;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.dto.PermissionQuery;
import com.nexusiam.authz.dto.PermissionSaveRequest;
import com.nexusiam.authz.entity.PermissionEntity;
import com.nexusiam.authz.mapper.PermissionMapper;
import com.nexusiam.authz.mapper.RolePermissionMapper;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.support.AppScopes;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.common.event.IdentityEventPublisher;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 权限点列表与权限树的平台行收敛，以及权限点的应用归属（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>与角色同源：出厂权限点会同时播种到平台（tenant_id = 0）与引导租户，
 * {@code uk_perm_code (tenant_id, app_id, code, …)} 又把 {@code tenant_id} 算进唯一键，
 * 所以同一个编码在列表里出现两行。权限树读的是同一份数据，也必须一起收敛，
 * 否则列表页去重了、树视图还重复。</p>
 *
 * <p>这里的收敛<b>只折叠租户这一维</b>。唯一键里的 {@code app_id} 由 {@code ownCodes} 单独限定在
 * 平台档（{@code app_id = 0}）：某个业务应用的租户权限点即使编码与出厂目录同名，
 * 也和平台目录行分属两档、不构成遮蔽，不应排除平台行。</p>
 */
class PermissionServiceTest {

    private static final Long TENANT = 1L;

    private PermissionMapper permissionMapper;
    private PermissionService service;

    /** LambdaQueryWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, PermissionEntity.class);
    }

    @BeforeEach
    void setUp() {
        permissionMapper = mock(PermissionMapper.class);
        service = new PermissionService(permissionMapper, mock(RolePermissionMapper.class), mock(AuthzCache.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class));
        doReturn(new Page<PermissionEntity>(1, 20)).when(permissionMapper).selectPage(any(), any());
    }

    @Test
    @DisplayName("租户已有同码副本时，列表把平台目录行排除在 SQL 之外")
    void pageExcludesPlatformRowWhenTenantOwnsTheCode() {
        when(permissionMapper.selectList(any()))
                .thenReturn(List.of(permission(21L, "role:grant", TENANT)));

        String sql = sqlOfPage(new PermissionQuery());

        assertTrue(sql.contains("tenant_id <> ?"), sql);
        assertTrue(sql.contains("code NOT IN (?)"), sql);
    }

    @Test
    @DisplayName("租户一行副本都没有时不追加收敛条件，平台目录行照常显示")
    void pageKeepsPlatformRowsWhenTenantHasNoCopies() {
        when(permissionMapper.selectList(any())).thenReturn(List.of());

        String sql = sqlOfPage(new PermissionQuery());

        assertFalse(sql.contains("NOT IN"), sql);
        assertTrue(sql.contains("tenant_id IN (?,?)"), sql);
    }

    @Test
    @DisplayName("includePlatform=false 时范围只有本租户，不再多发一次编码查询")
    void tenantOnlyScopeSkipsTheExtraLookup() {
        PermissionQuery query = new PermissionQuery();
        query.setIncludePlatform(false);

        String sql = sqlOfPage(query);

        assertTrue(sql.contains("tenant_id IN (?)"), sql);
        assertFalse(sql.contains("NOT IN"), sql);
        verify(permissionMapper, never()).selectList(any());
    }

    @Test
    @DisplayName("权限树同样收敛，否则列表去重了树视图还重复")
    void treeAppliesTheSameConvergence() {
        when(permissionMapper.selectList(any()))
                .thenReturn(List.of(permission(21L, "role:grant", TENANT)))
                .thenReturn(List.of());

        service.tree(TENANT);

        ArgumentCaptor<LambdaQueryWrapper<PermissionEntity>> captor = wrapperCaptor();
        verify(permissionMapper, times(2)).selectList(captor.capture());
        String treeSql = captor.getAllValues().get(1).getTargetSql();
        assertTrue(treeSql.contains("tenant_id <> ?"), treeSql);
        assertTrue(treeSql.contains("code NOT IN (?)"), treeSql);
    }

    @Test
    @DisplayName("权限树可按应用命名空间收窄：角色配权限点时不摆出注定被拒的选项")
    void treeCanBeScopedToOneApplicationNamespace() {
        when(permissionMapper.selectList(any()))
                .thenReturn(List.of(permission(21L, "role:grant", TENANT)))
                .thenReturn(List.of());

        service.tree(TENANT, 5L);

        ArgumentCaptor<LambdaQueryWrapper<PermissionEntity>> captor = wrapperCaptor();
        verify(permissionMapper, times(2)).selectList(captor.capture());
        String treeSql = captor.getAllValues().get(1).getTargetSql();
        // 不收窄的话，抽屉里会摆出全租户的权限点，而 RoleService.replaceBindings 对跨命名空间的
        // 绑定是指名拒绝的——管理员勾完一整棵树才在保存时吃到 400
        assertTrue(treeSql.contains("app_id = ?"), treeSql);
    }

    @Test
    @DisplayName("不给 appId 时权限树不收窄，模块筛选下拉要的就是全租户那一档")
    void treeWithoutAppIdStaysUnfiltered() {
        when(permissionMapper.selectList(any()))
                .thenReturn(List.of(permission(21L, "role:grant", TENANT)))
                .thenReturn(List.of());

        service.tree(TENANT);

        ArgumentCaptor<LambdaQueryWrapper<PermissionEntity>> captor = wrapperCaptor();
        verify(permissionMapper, times(2)).selectList(captor.capture());
        String treeSql = captor.getAllValues().get(1).getTargetSql();
        assertFalse(treeSql.contains("app_id"), treeSql);
    }

    // ============================== 应用命名空间 ==============================

    @Test
    @DisplayName("新建权限点落在请求指定的应用档，编码查重也只在这一档里查")
    void createPinsTheApplicationNamespace() {
        when(permissionMapper.selectCount(any())).thenReturn(0L);
        when(permissionMapper.insert(any(PermissionEntity.class))).thenAnswer(invocation -> {
            invocation.getArgument(0, PermissionEntity.class).setId(31L);
            return 1;
        });
        PermissionSaveRequest request = new PermissionSaveRequest();
        request.setCode("invoice:approve");
        request.setName("审批发票");
        request.setAppId(5L);

        assertEquals(31L, service.create(TENANT, request).longValue());

        ArgumentCaptor<PermissionEntity> inserted = ArgumentCaptor.forClass(PermissionEntity.class);
        verify(permissionMapper).insert(inserted.capture());
        assertEquals(Long.valueOf(5L), inserted.getValue().getAppId(),
                "权限点必须落在请求指定的应用档。落到平台档等于额外产生一条 IAM 自身的权限："
                        + "控制台鉴权只展开 app_id = 0");

        ArgumentCaptor<LambdaQueryWrapper<PermissionEntity>> count = wrapperCaptor();
        verify(permissionMapper).selectCount(count.capture());
        String sql = count.getValue().getTargetSql();
        assertTrue(sql.contains("app_id = ?"),
                "uk_perm_code 是 (tenant_id, app_id, code)，编码只在单个应用内唯一。查重少了应用维度，"
                        + "平台的同名权限点就会挡住业务应用新建，反过来也一样。实际 SQL：" + sql);
    }

    @Test
    @DisplayName("不指定归属就归一到平台档，绝不把 null 落库")
    void createWithoutAppIdLandsInThePlatformNamespace() {
        when(permissionMapper.selectCount(any())).thenReturn(0L);
        when(permissionMapper.insert(any(PermissionEntity.class))).thenAnswer(invocation -> {
            invocation.getArgument(0, PermissionEntity.class).setId(32L);
            return 1;
        });
        PermissionSaveRequest request = new PermissionSaveRequest();
        request.setCode("user:read");
        request.setName("查看用户");

        service.create(TENANT, request);

        ArgumentCaptor<PermissionEntity> inserted = ArgumentCaptor.forClass(PermissionEntity.class);
        verify(permissionMapper).insert(inserted.capture());
        assertEquals(Long.valueOf(AppScopes.PLATFORM_APP_ID), inserted.getValue().getAppId(),
                "null 必须归一成 0：MySQL 的唯一索引把多个 NULL 视为互不相同，"
                        + "一个可空的 app_id 会让 uk_perm_code 对平台权限码形同不存在");
    }

    @Test
    @DisplayName("按编码批量取权限点必须带应用档，否则同名权限码会跨应用混淆")
    void findByCodesIsScopedToTheApplicationNamespace() {
        when(permissionMapper.selectList(any())).thenReturn(List.of());

        service.findByCodes(TENANT, List.of("user:read"), 5L);

        ArgumentCaptor<LambdaQueryWrapper<PermissionEntity>> captor = wrapperCaptor();
        verify(permissionMapper).selectList(captor.capture());
        String sql = captor.getValue().getTargetSql();
        assertTrue(sql.contains("app_id = ?"),
                "findByCodes 的调用方是引导播种，它只认平台档。少了这一条，某个业务应用同步进来的"
                        + "同名权限码会被拿去绑内置角色，再被 RoleService 的跨应用绑定守卫当场拒绝，"
                        + "启动直接失败。实际 SQL：" + sql);
    }

    @Test
    @DisplayName("列表指定了所属应用时，过滤条件下推到 SQL")
    void pageFiltersByApplicationWhenAsked() {
        PermissionQuery query = new PermissionQuery();
        query.setAppId(5L);

        String sql = sqlOfPage(query);

        assertTrue(sql.contains("app_id = ?"),
                "指定了 appId 就必须下推到 SQL，只在内存里过滤会让分页 total 与页内容对不上。实际 SQL：" + sql);
    }

    @Test
    @DisplayName("列表不指定所属应用时不加过滤，平台与业务应用的权限点都列出")
    void pageKeepsEveryApplicationWhenNotAsked() {
        String sql = sqlOfPage(new PermissionQuery());

        assertFalse(sql.contains("app_id = ?"),
                "留空表示不过滤：默认只列平台档会让业务应用同步进来的权限点在控制台上彻底看不见。"
                        + "实际 SQL：" + sql);
    }

    @Test
    @DisplayName("遮蔽平台行用的「租户自有编码」集合，本身也限定在平台档")
    void shadowCodeSetIsComputedInThePlatformNamespace() {
        // 非空才会走进遮蔽分支：空集合时 page 连那段 and(...) 都不追加
        when(permissionMapper.selectList(any()))
                .thenReturn(List.of(permission(21L, "role:grant", TENANT)));

        service.page(TENANT, new PermissionQuery());

        ArgumentCaptor<LambdaQueryWrapper<PermissionEntity>> captor = wrapperCaptor();
        verify(permissionMapper).selectList(captor.capture());
        String sql = captor.getValue().getTargetSql();
        assertTrue(sql.contains("app_id = ?"),
                "遮蔽集合必须与它遮蔽的对象同档：ownCodes 是用来盖掉平台目录里的同码行的，"
                        + "而平台目录恒在 app_id = 0。少这一条，租户为某个业务应用同步进来的 user:read "
                        + "就会把平台档那条 user:read 从列表与权限树里排除，而控制台鉴权展开的正是平台档，"
                        + "于是权限点仍在生效却从界面上消失。请恢复 ownCodes 里的 "
                        + ".eq(PermissionEntity::getAppId, AppScopes.PLATFORM_APP_ID)。实际 SQL：" + sql);
    }

    @SuppressWarnings("unchecked")
    private ArgumentCaptor<LambdaQueryWrapper<PermissionEntity>> wrapperCaptor() {
        return ArgumentCaptor.forClass(LambdaQueryWrapper.class);
    }

    @SuppressWarnings("unchecked")
    private String sqlOfPage(PermissionQuery query) {
        service.page(TENANT, query);
        ArgumentCaptor<LambdaQueryWrapper<PermissionEntity>> captor = ArgumentCaptor.forClass(LambdaQueryWrapper.class);
        verify(permissionMapper).selectPage(any(), captor.capture());
        return captor.getValue().getTargetSql();
    }

    private static PermissionEntity permission(Long id, String code, Long tenantId) {
        return PermissionEntity.builder()
                .id(id)
                .tenantId(tenantId)
                .code(code)
                .name(code)
                .category("AUTHZ")
                .resourceType("ROLE")
                .action("grant")
                .systemBuiltin(1)
                .status(PermissionService.STATUS_ACTIVE)
                .build();
    }
}
