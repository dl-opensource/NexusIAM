package com.nexusiam.bootstrap;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.service.AppService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserGroupEntity;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.mapper.UserGroupMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.UserGroupService;
import com.nexusiam.identity.service.UserService;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 演示数据播种的三条边界：默认必须完全不动库、口令缺位时不动库、重复运行不产生副本。
 * 第三条是这份数据能不能长期留在部署里的前提——播种会随每次启动执行，
 * 只要有一次写出重复行，用户目录与应用列表就会成倍增长。
 */
class DemoDataBootstrapTest {

    private static final Long TENANT_ID = 7L;
    private static final Long ROOT_ORG_ID = 11L;

    private TenantMapper tenantMapper;
    private OrgMapper orgMapper;
    private UserMapper userMapper;
    private UserGroupMapper userGroupMapper;
    private AppMapper appMapper;
    private OrgService orgService;
    private UserService userService;
    private UserGroupService userGroupService;
    private AppService appService;
    private DemoDataBootstrap bootstrap;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, TenantEntity.class);
        TableInfoHelper.initTableInfo(assistant, OrgEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserGroupEntity.class);
        TableInfoHelper.initTableInfo(assistant, AppEntity.class);
    }

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        tenantMapper = mock(TenantMapper.class);
        orgMapper = mock(OrgMapper.class);
        userMapper = mock(UserMapper.class);
        userGroupMapper = mock(UserGroupMapper.class);
        appMapper = mock(AppMapper.class);
        orgService = mock(OrgService.class);
        userService = mock(UserService.class);
        userGroupService = mock(UserGroupService.class);
        appService = mock(AppService.class);
        bootstrap = new DemoDataBootstrap(
                tenantMapper, orgMapper, userMapper, userGroupMapper, appMapper,
                orgService, userService, userGroupService, appService,
                mock(RoleService.class), mock(ObjectProvider.class));
        ReflectionTestUtils.setField(bootstrap, "bootstrapEnabled", true);
        ReflectionTestUtils.setField(bootstrap, "enabled", true);
        ReflectionTestUtils.setField(bootstrap, "demoPassword", "Demo-Pass-9f3a");
        ReflectionTestUtils.setField(bootstrap, "tenantCode", "default");
    }

    /** 让所有「是否已存在」探测都返回空，即空库状态。 */
    private void emptyDatabase() {
        when(tenantMapper.selectOne(any())).thenReturn(tenant());
        when(orgMapper.selectOne(any())).thenReturn(rootOrg());
        when(orgMapper.selectList(any())).thenReturn(List.of(rootOrg()));
        when(userMapper.selectCount(any())).thenReturn(0L);
        when(userGroupMapper.selectCount(any())).thenReturn(0L);
        when(appMapper.selectCount(any())).thenReturn(0L);
        when(userMapper.selectOne(any())).thenReturn(null);
    }

    private TenantEntity tenant() {
        TenantEntity tenant = new TenantEntity();
        tenant.setId(TENANT_ID);
        tenant.setCode("default");
        return tenant;
    }

    private OrgEntity rootOrg() {
        OrgEntity org = new OrgEntity();
        org.setId(ROOT_ORG_ID);
        org.setCode("ROOT");
        org.setTenantId(TENANT_ID);
        org.setParentId(0L);
        return org;
    }

    @Test
    @DisplayName("开关关闭时一次写入都不发生")
    void disabledTouchesNothing() {
        ReflectionTestUtils.setField(bootstrap, "enabled", false);

        assertDoesNotThrow(() -> bootstrap.run(null));

        verify(orgService, never()).create(anyLong(), any());
        verify(userService, never()).create(anyLong(), any());
        verify(userGroupService, never()).create(anyLong(), any());
        verify(appService, never()).create(any());
    }

    @Test
    @DisplayName("引导流程整体关闭时同样不动库")
    void bootstrapDisabledTouchesNothing() {
        ReflectionTestUtils.setField(bootstrap, "bootstrapEnabled", false);

        bootstrap.run(null);

        verify(orgService, never()).create(anyLong(), any());
        verify(appService, never()).create(any());
    }

    @Test
    @DisplayName("没有演示口令时跳过播种，不回落到任何出厂口令")
    void blankPasswordSkipsSeeding() {
        ReflectionTestUtils.setField(bootstrap, "demoPassword", "   ");
        emptyDatabase();

        bootstrap.run(null);

        verify(userService, never()).create(anyLong(), any());
        verify(orgService, never()).create(anyLong(), any());
        // 口令校验在租户查询之前，因此连库都不必访问
        verify(tenantMapper, never()).selectOne(any());
    }

    @Test
    @DisplayName("引导租户不存在时跳过，不会凭空建租户")
    void missingTenantSkipsSeeding() {
        when(tenantMapper.selectOne(any())).thenReturn(null);

        bootstrap.run(null);

        verify(orgService, never()).create(anyLong(), any());
        verify(userService, never()).create(anyLong(), any());
    }

    @Test
    @DisplayName("空库上按预期数量播种")
    void seedsEmptyDatabase() {
        emptyDatabase();
        when(orgService.create(anyLong(), any())).thenReturn(100L);
        when(userService.create(anyLong(), any())).thenReturn(200L);
        when(userGroupService.create(anyLong(), any())).thenReturn(300L);
        when(appService.create(any())).thenReturn(null);

        bootstrap.run(null);

        verify(orgService, times(DemoDataCounts.ORG)).create(anyLong(), any());
        verify(userService, times(DemoDataCounts.USER)).create(anyLong(), any());
        verify(userGroupService, times(DemoDataCounts.GROUP)).create(anyLong(), any());
        verify(appService, times(DemoDataCounts.APP)).create(any());
    }

    @Test
    @DisplayName("重复运行不产生任何副本")
    void rerunIsIdempotent() {
        when(tenantMapper.selectOne(any())).thenReturn(tenant());
        when(orgMapper.selectOne(any())).thenReturn(rootOrg());
        // 每个组织、用户、用户组、应用都已存在
        when(orgMapper.selectList(any())).thenReturn(existingOrgs());
        when(userMapper.selectCount(any())).thenReturn(1L);
        when(userGroupMapper.selectCount(any())).thenReturn(1L);
        when(appMapper.selectCount(any())).thenReturn(1L);

        bootstrap.run(null);

        verify(orgService, never()).create(anyLong(), any());
        verify(userService, never()).create(anyLong(), any());
        verify(userGroupService, never()).create(anyLong(), any());
        verify(appService, never()).create(any());
    }

    @Test
    @DisplayName("播种中途异常不会让应用启动失败")
    void failureNeverPropagates() {
        emptyDatabase();
        when(orgService.create(anyLong(), any())).thenThrow(new IllegalStateException("数据库不可用"));

        assertDoesNotThrow(() -> bootstrap.run(null));
    }

    private List<OrgEntity> existingOrgs() {
        OrgEntity root = rootOrg();
        return List.of(root, org("DEMO_RD"), org("DEMO_RD_BE"), org("DEMO_RD_FE"),
                org("DEMO_QA"), org("DEMO_PRODUCT"), org("DEMO_OPS"));
    }

    private OrgEntity org(String code) {
        OrgEntity org = new OrgEntity();
        org.setId((long) Math.abs(code.hashCode()));
        org.setCode(code);
        org.setTenantId(TENANT_ID);
        org.setParentId(ROOT_ORG_ID);
        return org;
    }

    /** 断言用计数集中在这里，改动种子清单时同步调整，避免测试与数据两处各写一遍魔法数。 */
    private static final class DemoDataCounts {
        private static final int ORG = 6;
        private static final int USER = 6;
        private static final int GROUP = 2;
        private static final int APP = 2;

        private DemoDataCounts() {
        }
    }
}
