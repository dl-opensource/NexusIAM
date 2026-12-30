package com.nexusiam.meta;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.dto.RoleSaveRequest;
import com.nexusiam.authz.entity.PermissionEntity;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.mapper.PermissionMapper;
import com.nexusiam.authz.mapper.RoleMapper;
import com.nexusiam.authz.mapper.RolePermissionMapper;
import com.nexusiam.authz.mapper.SubjectRoleMapper;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.support.AppScopes;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.PermissionDefinition;
import com.nexusiam.bootstrap.BuiltInCatalog;
import com.nexusiam.common.event.IdentityEventPublisher;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 出厂目录（全部内置权限点与内置角色）恒定归属 IAM 平台自身（{@code app_id = 0}）。
 *
 * <p>{@code app_id} 进入 {@code uk_perm_code} / {@code uk_role_code} 后，同一编码在同一租户下
 * 可以按应用各有一行。控制台鉴权只展开平台命名空间，因此出厂目录归属错误的后果不是报错，
 * 而是<b>该权限点在鉴权结果中缺失</b>：播种时它被插入某个应用的命名空间，鉴权展开时只读
 * {@code app_id = 0}，两侧各自正确，合并结果是租户缺少一条权限，且不产生任何日志。</p>
 *
 * <p>三条判据分别固定该问题的三个环节：列定义（{@code NOT NULL DEFAULT 0}，可空时唯一索引
 * 对平台行不生效）、播种代码（实体中确实写入 0）、鉴权 SQL（确实带应用维度过滤）。</p>
 */
class BuiltinAppScopeDriftTest {

    private static final String AUTHZ_DDL = "src/main/resources/db/schema/04_authz_policy.sql";
    private static final String APP_COLUMN = "app_id BIGINT UNSIGNED NOT NULL DEFAULT 0";
    private static final Long TENANT = 1L;

    /** LambdaQueryWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, PermissionEntity.class);
        TableInfoHelper.initTableInfo(assistant, RoleEntity.class);
    }

    // ============================== DDL ==============================

    @Test
    @DisplayName("两张表的 app_id 都是 NOT NULL DEFAULT 0，且两个唯一键都把 app_id 算进去了")
    void ddlPinsThePlatformNamespace() throws IOException {
        String permission = normalize(tableBlock("nxi_permission"));
        String role = normalize(tableBlock("nxi_role"));

        assertTrue(permission.contains(APP_COLUMN),
                "nxi_permission.app_id 必须是 " + APP_COLUMN + "，实际是：" + appColumnOf(permission)
                        + "。可空的话 uk_perm_code 里的 app_id 是 NULL，而 MySQL 的唯一索引把多个 NULL"
                        + " 视为互不相同，平台权限码就能被无限重复插入；没有 DEFAULT 0 的话，"
                        + "启动迁移给存量行补列时会直接失败。");
        assertTrue(role.contains(APP_COLUMN),
                "nxi_role.app_id 必须是 " + APP_COLUMN + "，实际是：" + appColumnOf(role)
                        + "。理由与 nxi_permission 相同。");

        assertTrue(permission.contains("UNIQUE KEY uk_perm_code (tenant_id, app_id, code,"),
                "uk_perm_code 必须把 app_id 算进唯一键，否则同一个租户下两个应用的同名权限码"
                        + "会互相撞键，业务应用同步进来的权限点会插不进去。实际：" + uniqueKeyOf(permission, "uk_perm_code"));
        assertTrue(role.contains("UNIQUE KEY uk_role_code (tenant_id, app_id, code,"),
                "uk_role_code 必须把 app_id 算进唯一键，理由与 uk_perm_code 相同。实际："
                        + uniqueKeyOf(role, "uk_role_code"));
    }

    // ============================== 播种 ==============================

    @Test
    @DisplayName("内置权限点目录整份播种下来，每一行都落在平台档")
    void everyBuiltInPermissionIsSeededIntoThePlatformNamespace() {
        PermissionMapper permissionMapper = mock(PermissionMapper.class);
        when(permissionMapper.selectList(any())).thenReturn(List.of());
        PermissionService service = permissionService(permissionMapper);

        List<PermissionDefinition> catalog = BuiltInCatalog.permissions();
        Set<String> codes = distinctCodes(catalog);
        assertTrue(codes.contains("user:read"),
                "出厂目录里连 user:read 都没有，本断言已经空转。实际编码数：" + codes.size());

        int created = service.ensureBuiltInPermissions(TENANT, catalog);

        assertEquals(codes.size(), created, "播种条数与目录中的不同编码数不符，去重逻辑存在遗漏或重复计数");
        // 断言原始值而不是 namespaceOf(appId)：后者将 null 归一为 0，会放过播种时不写 app_id 的形态。
        // 该形态仍能落入平台命名空间，依赖两条隐含前提：MyBatis-Plus 的 insert
        // 跳过 null 字段，以及列上的 DEFAULT 0。字段策略改为显式写 null 后，MySQL 会以 1048
        // (Column 'app_id' cannot be null) 让整份播种在启动期失败。
        List<String> offenders = insertedPermissions(permissionMapper, created).stream()
                .filter(entity -> entity.getAppId() == null
                        || entity.getAppId().longValue() != AppScopes.PLATFORM_APP_ID)
                .map(entity -> entity.getCode() + " -> app_id=" + entity.getAppId())
                .toList();
        assertTrue(offenders.isEmpty(),
                "这些出厂权限点没有把 app_id 显式写成 0：" + offenders
                        + "。控制台鉴权只展开 app_id = 0，归属错误的权限点在鉴权结果中缺失，且不产生任何报错；"
                        + "留为 null 则使归属依赖列默认值，须恢复 .appId(AppScopes.PLATFORM_APP_ID)");
    }

    @Test
    @DisplayName("播种查重带上 app_id：业务应用的同名权限码不得覆盖平台内置项")
    void builtinSeedingIsNotFooledByAnApplicationScopedRowOfTheSameCode() {
        PermissionMapper permissionMapper = mock(PermissionMapper.class);
        when(permissionMapper.selectList(any())).thenReturn(List.of());
        PermissionService service = permissionService(permissionMapper);

        service.ensureBuiltInPermissions(TENANT,
                List.of(PermissionDefinition.of("user:read", "查看用户", "USER", "USER", "read")));

        @SuppressWarnings("unchecked")
        ArgumentCaptor<LambdaQueryWrapper<PermissionEntity>> captor =
                ArgumentCaptor.forClass(LambdaQueryWrapper.class);
        verify(permissionMapper).selectList(captor.capture());
        String sql = captor.getValue().getTargetSql();
        // 此处断言 SQL 而非行为：查重条件由数据库执行，Mockito 的桩无论返回什么
        // 都不会体现 wrapper 缺少哪个条件，只有 SQL 文本能证明该条件存在。
        assertTrue(sql.contains("app_id = ?"),
                "播种查重必须带上 app_id = 0。少这一条，租户为某个业务应用同步进来的同名权限码"
                        + "会被当成「已经播种过了」，平台内置权限点就此被静默跳过；"
                        + "而控制台鉴权只展开 app_id = 0，结果是这个租户彻底失去那个权限点且没有任何报错。"
                        + "实际 SQL：" + sql);
    }

    @Test
    @DisplayName("内置角色即使请求里不写 appId 也落在平台档")
    void everyBuiltInRoleIsCreatedInThePlatformNamespace() {
        RoleMapper roleMapper = mock(RoleMapper.class);
        AtomicLong ids = new AtomicLong(100L);
        when(roleMapper.insert(any(RoleEntity.class))).thenAnswer(invocation -> {
            invocation.getArgument(0, RoleEntity.class).setId(ids.getAndIncrement());
            return 1;
        });
        RoleService service = roleService(roleMapper);

        List<BuiltInCatalog.BuiltInRole> roles = BuiltInCatalog.roles();
        assertTrue(roles.stream().anyMatch(role -> "TENANT_ADMIN".equals(role.code())),
                "内置角色目录里连 TENANT_ADMIN 都没有，本断言已经空转");

        for (BuiltInCatalog.BuiltInRole role : roles) {
            RoleSaveRequest request = new RoleSaveRequest();
            request.setCode(role.code());
            request.setName(role.name());
            request.setDescription(role.description());
            request.setRiskLevel(role.riskLevel());
            // 刻意不 setAppId。DataBootstrap 显式写了 0，但真正兜住这一条的是 create 里的归一化：
            // 归一化一旦没了，出厂角色会以 NULL 落库，而唯一索引把多个 NULL 视为互不相同。
            service.create(TENANT, request, true);
        }

        ArgumentCaptor<RoleEntity> captor = ArgumentCaptor.forClass(RoleEntity.class);
        verify(roleMapper, times(roles.size())).insert(captor.capture());
        // 与权限点那条同理：断言原始值，不断言 namespaceOf 归一化后的值
        List<String> offenders = captor.getAllValues().stream()
                .filter(entity -> entity.getAppId() == null
                        || entity.getAppId().longValue() != AppScopes.PLATFORM_APP_ID)
                .map(entity -> entity.getCode() + " -> app_id=" + entity.getAppId())
                .toList();
        assertTrue(offenders.isEmpty(),
                "这些出厂角色没有把 app_id 显式写成 0：" + offenders
                        + "。租户引导找 TENANT_ADMIN、治理激活找承载角色、审批流节点找 SECURITY_ADMIN"
                        + " 走的都是平台档的 findByCode，落错档等于这些查找全部落空；"
                        + "留成 null 则是把归属寄托在列默认值上，请恢复 create 里的 .appId(appId)");
    }

    // ============================== 鉴权 SQL ==============================

    @Test
    @DisplayName("两条鉴权收敛点的 SQL 都带应用维度，且 selectByCode 有确定的 tiebreak")
    void authorizationSqlCarriesTheAppDimension() {
        String codes = selectOf(PermissionMapper.class, "selectCodesByRoleIds");
        assertTrue(codes.contains("p.app_id = #{appId}"),
                "PermissionMapper.selectCodesByRoleIds 是所有控制台鉴权的唯一收敛点，"
                        + "少了应用维度过滤，租户为业务应用同步进来的同名权限码就会串进控制台鉴权。实际 SQL：" + codes);

        String byCode = selectOf(RoleMapper.class, "selectByCode");
        assertTrue(byCode.contains("app_id = #{appId}"),
                "app_id 进了 uk_role_code 之后，(租户, 编码) 不再唯一，selectByCode 必须带应用维度。实际 SQL：" + byCode);
        assertTrue(byCode.contains("ORDER BY tenant_id DESC, id ASC"),
                "selectByCode 是 ORDER BY … LIMIT 1，只按 tenant_id 排序时同租户同编码的两行谁赢"
                        + "取决于存储顺序——那是插入顺序的意外，不是解析策略。实际 SQL：" + byCode);
    }

    // ============================== 辅助 ==============================

    private static PermissionService permissionService(PermissionMapper permissionMapper) {
        return new PermissionService(permissionMapper, mock(RolePermissionMapper.class), mock(AuthzCache.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class));
    }

    private static RoleService roleService(RoleMapper roleMapper) {
        return new RoleService(roleMapper, mock(RolePermissionMapper.class), mock(SubjectRoleMapper.class),
                mock(PermissionMapper.class), mock(PermissionService.class), mock(AuthzCache.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class));
    }

    private static List<PermissionEntity> insertedPermissions(PermissionMapper mapper, int expected) {
        ArgumentCaptor<PermissionEntity> captor = ArgumentCaptor.forClass(PermissionEntity.class);
        verify(mapper, times(expected)).insert(captor.capture());
        return captor.getAllValues();
    }

    private static Set<String> distinctCodes(List<PermissionDefinition> definitions) {
        Set<String> codes = new LinkedHashSet<>();
        definitions.forEach(definition -> codes.add(definition.code().trim()));
        return codes;
    }

    /** 从 {@code @Select} 上读真正会执行的 SQL：注解是数组，按 MyBatis 的拼接口径连成一行。 */
    private static String selectOf(Class<?> mapper, String method) {
        return Arrays.stream(mapper.getDeclaredMethods())
                .filter(candidate -> candidate.getName().equals(method))
                .map(candidate -> candidate.getAnnotation(Select.class))
                .filter(Objects::nonNull)
                .map(select -> String.join(" ", select.value()))
                .findFirst()
                .orElseThrow(() -> new AssertionError(
                        mapper.getSimpleName() + "." + method + " 上没有 @Select，本判据已经失效"));
    }

    private static String tableBlock(String table) throws IOException {
        String sql = Files.readString(ddlFile(), StandardCharsets.UTF_8);
        int start = sql.indexOf("CREATE TABLE IF NOT EXISTS " + table + " (");
        if (start < 0) {
            throw new AssertionError("04_authz_policy.sql 中未找到 " + table + " 的建表语句，扫描式断言无法进行");
        }
        int end = sql.indexOf(';', start);
        if (end < 0) {
            throw new AssertionError(table + " 的建表语句没有以分号结束");
        }
        return sql.substring(start, end);
    }

    private static String normalize(String text) {
        return text.replaceAll("\\s+", " ");
    }

    /** 失败信息中回显实际片段，避免依据推测判断列定义。 */
    private static String appColumnOf(String block) {
        int at = block.indexOf("app_id");
        if (at < 0) {
            return "（这一列根本不存在）";
        }
        int end = block.indexOf(',', at);
        return end < 0 ? block.substring(at) : block.substring(at, end);
    }

    private static String uniqueKeyOf(String block, String keyName) {
        int at = block.indexOf(keyName);
        if (at < 0) {
            return "（唯一键 " + keyName + " 根本不存在）";
        }
        int end = block.indexOf(')', at);
        return end < 0 ? block.substring(at) : block.substring(at, end + 1);
    }

    /** 从测试的工作目录往上找 {@code src/main/resources/…}，兼容 IDE 把工作目录设成仓库根。 */
    private static Path ddlFile() {
        Path dir = Path.of("").toAbsolutePath();
        for (int depth = 0; depth < 6 && dir != null; depth++, dir = dir.getParent()) {
            Path candidate = dir.resolve(AUTHZ_DDL);
            if (Files.exists(candidate)) {
                return candidate;
            }
        }
        throw new AssertionError("未找到 " + AUTHZ_DDL + "，扫描式断言无法进行");
    }
}
