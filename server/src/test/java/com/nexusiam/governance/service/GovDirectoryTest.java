package com.nexusiam.governance.service;

import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.governance.dto.GovNameRef;
import com.nexusiam.governance.mapper.GovDirectoryMapper;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import org.apache.ibatis.annotations.Select;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;

import java.lang.reflect.Method;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * {@link GovDirectory} 展示名解析的空集合契约（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>这些断言针对两条失败路径：临时权限工单按授权类型只填 {@code roleId} 或只填
 * {@code permissionId}，另一个 id 集合必然为空，空集合被直接交给 mapper 后
 * {@code <foreach open="(" close=")">} 渲染出 {@code IN ()}，MySQL 返回 1064，
 * 整个 {@code GET /api/v1/temp-permissions/my} 以 BadSqlGrammarException 失败。</p>
 *
 * <p>第二条是 NullPointerException：守卫返回的空表若写成
 * {@code Map.of()}，{@code ImmutableCollections$MapN.get} 在 {@code size == 0} 时先
 * {@code Objects.requireNonNull(o)} 再返回 null，即 <b>{@code Map.of().get(null)} 抛异常</b>，
 * 而调用方持有的 id 正是 null（ROLE 型工单的 {@code permissionId}）。因此本类的契约是两条：
 * 空集合不发 SQL，<b>且返回的空表必须容忍 null 键</b>。前两组测试各断言一条。</p>
 *
 * <p>最后一组「存在性校验」断言另一件事：<b>保存期的校验口径必须与展示期的渲染口径一致</b>。
 * 两处用的是同一批 id，若一处宽一处严，管理员会在界面上看到该用户、却无法保存引用他的那条配置。</p>
 */
class GovDirectoryTest {

    private GovDirectoryMapper directoryMapper;
    private OrgService orgService;
    private RoleService roleService;
    /**
     * 刻意留成字段而不是 setUp 里的局部变量：生产里 {@code UserDirectoryPortImpl} 是个普通
     * {@code @Service}，{@code getIfAvailable()} 永远不为 null，所以任何依赖它的分支都是真会走的。
     * 局部 mock 一旦不铺桩就返回 null，被测代码会掉进另一条分支，测试改前改后都是绿的。
     */
    private ObjectProvider<UserDirectoryPort> userDirectoryPort;
    private GovDirectory directory;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        directoryMapper = mock(GovDirectoryMapper.class);
        orgService = mock(OrgService.class);
        roleService = mock(RoleService.class);
        userDirectoryPort = mock(ObjectProvider.class);
        directory = new GovDirectory(directoryMapper, orgService, roleService, userDirectoryPort);
    }

    @Test
    @DisplayName("userNames：null / 空集合 / 全 null 元素都返回空表且不触碰 mapper")
    void userNamesRejectsEmptyIds() {
        assertTrue(directory.userNames(1L, null).isEmpty());
        assertTrue(directory.userNames(1L, List.of()).isEmpty());
        assertTrue(directory.userNames(1L, Arrays.<Long>asList(null, null)).isEmpty());
        verifyNoInteractions(directoryMapper);
    }

    @Test
    @DisplayName("roleNames：null / 空集合 / 全 null 元素都返回空表且不触碰 mapper")
    void roleNamesRejectsEmptyIds() {
        assertTrue(directory.roleNames(1L, null).isEmpty());
        assertTrue(directory.roleNames(1L, List.of()).isEmpty());
        assertTrue(directory.roleNames(1L, Arrays.<Long>asList(null, null)).isEmpty());
        verifyNoInteractions(directoryMapper);
    }

    @Test
    @DisplayName("permissionNames：null / 空集合 / 全 null 元素都返回空表且不触碰 mapper")
    void permissionNamesRejectsEmptyIds() {
        assertTrue(directory.permissionNames(1L, null).isEmpty());
        assertTrue(directory.permissionNames(1L, List.of()).isEmpty());
        assertTrue(directory.permissionNames(1L, Arrays.<Long>asList(null, null)).isEmpty());
        verifyNoInteractions(directoryMapper);
    }

    @Test
    @DisplayName("orgNames：null / 空集合 / 全 null 元素都返回空表且不触碰 mapper")
    void orgNamesRejectsEmptyIds() {
        assertTrue(directory.orgNames(null).isEmpty());
        assertTrue(directory.orgNames(List.of()).isEmpty());
        assertTrue(directory.orgNames(Arrays.<Long>asList(null, null)).isEmpty());
        verifyNoInteractions(directoryMapper);
    }

    @Test
    @DisplayName("appNames：null / 空集合 / 全 null 元素都返回空表且不触碰 mapper")
    void appNamesRejectsEmptyIds() {
        assertTrue(directory.appNames(null).isEmpty());
        assertTrue(directory.appNames(List.of()).isEmpty());
        assertTrue(directory.appNames(Arrays.<Long>asList(null, null)).isEmpty());
        verifyNoInteractions(directoryMapper);
    }

    @Test
    @DisplayName("userName：id 为 null 时返回 null，不触碰 mapper")
    void userNameRejectsNullId() {
        assertNull(directory.userName(1L, null));
        verifyNoInteractions(directoryMapper);
    }

    @Test
    @DisplayName("工单只填 roleId 时，permissionNames 拿到空集合不再打到 SQL")
    void ticketWithRoleOnlyLeavesPermissionIdsEmpty() {
        List<Long> roleIds = List.of(100L);
        List<Long> permissionIds = List.of();

        when(directoryMapper.selectRoleNames(eq(1L), eq(Set.of(100L))))
                .thenReturn(List.of(new GovNameRef(100L, "审计员")));

        assertEquals(Map.of(100L, "审计员"), directory.roleNames(1L, roleIds));
        assertEquals(Map.of(), directory.permissionNames(1L, permissionIds));
    }

    @Test
    @DisplayName("非空集合仍然照常查询：去重后单次 IN，租户为 null 时回落平台租户")
    void nonEmptyIdsStillQuery() {
        when(directoryMapper.selectUserNames(eq(TenantContext.PLATFORM_TENANT_ID), eq(Set.of(7L))))
                .thenReturn(List.of(new GovNameRef(7L, "张三")));
        when(directoryMapper.selectOrgNames(eq(Set.of(3L))))
                .thenReturn(List.of(new GovNameRef(3L, "研发部")));

        assertEquals(Map.of(7L, "张三"), directory.userNames(null, List.of(7L, 7L)));
        assertEquals(Map.of(3L, "研发部"), directory.orgNames(List.of(3L)));
    }

    @Test
    @DisplayName("查询结果为空时返回空表，调用方按 id 兜底展示")
    void missingRowsYieldEmptyMap() {
        when(directoryMapper.selectPermissionNames(eq(1L), eq(Set.of(9L)))).thenReturn(List.of());

        assertEquals(Map.of(), directory.permissionNames(1L, List.of(9L)));
    }

    @Test
    @DisplayName("复现线上 NPE：整页都是 ROLE 型工单时，用 null 的 permissionId 去查空表不能抛")
    void emptyNameMapToleratesNullKey() {
        // 线上堆栈是 TempPermissionService.enrich → ImmutableCollections$MapN.get → Objects.requireNonNull。
        // nxi_temp_permission 的 role_id / permission_id 都是 DEFAULT NULL：ROLE 型工单的 permissionId 为 null，
        // 于是这一页的 permissionIds 集合为空，守卫返回空表，紧接着就被拿去 get(null)。
        // Map.of() 在这里必抛——空表的 get 会先 requireNonNull(o)；Collections.emptyMap() 才返回 null。
        assertNull(directory.permissionNames(1L, List.of()).get(null));
        assertNull(directory.roleNames(1L, List.of()).get(null));
        assertNull(directory.userNames(1L, List.of()).get(null));
        assertNull(directory.orgNames(List.of()).get(null));
        assertNull(directory.appNames(List.of()).get(null));
        verifyNoInteractions(directoryMapper);
    }

    @Test
    @DisplayName("全 null 元素被 distinct 滤空之后，返回的空表同样容忍 null 键")
    void allNullIdsYieldNullTolerantEmptyMap() {
        assertNull(directory.permissionNames(1L, Arrays.<Long>asList(null, null)).get(null));
        assertNull(directory.roleNames(1L, Arrays.<Long>asList(null, null)).get(null));
        verifyNoInteractions(directoryMapper);
    }

    @Test
    @DisplayName("subjectNames：空类型分支与未知类型分支返回的空表都容忍 null 键")
    void emptySubjectNamesTolerateNullKey() {
        assertNull(directory.subjectNames(1L, null, List.of(5L)).get(null));
        assertNull(directory.subjectNames(1L, SubjectTypes.USER, List.of()).get(null));
        assertNull(directory.subjectNames(1L, "NOT_A_SUBJECT_TYPE", List.of(5L)).get(null));
        assertNull(directory.subjectName(1L, SubjectTypes.USER, null));
        verifyNoInteractions(directoryMapper);
    }

    @Test
    @DisplayName("activeDelegates：空集合分支返回的空表容忍 null 键")
    void emptyActiveDelegatesToleratesNullKey() {
        assertNull(directory.activeDelegates(1L, List.of(), LocalDateTime.now()).get(null));
        verifyNoInteractions(directoryMapper);
    }

    @Test
    @DisplayName("空表照常可被调用方当只读字典用：getOrDefault 与 forEach 都不抛")
    void emptyNameMapIsUsableAsReadOnlyDictionary() {
        Map<Long, String> names = directory.permissionNames(1L, List.of());

        assertDoesNotThrow(() -> names.forEach((id, name) -> {
        }));
        assertEquals("兜底", names.getOrDefault(null, "兜底"));
        assertEquals(Map.of(), names);
    }

    // ============================== 存在性校验 ==============================

    @Test
    @DisplayName("orgExists：requireOrg 用异常表达「不存在或不属于本租户」，这里要收敛成 false")
    void orgExistsTranslatesNotFoundIntoFalse() {
        when(orgService.requireOrg(1L, 3L)).thenThrow(new BizException(ErrorCode.ORG_NOT_FOUND, "组织不存在: 3"));
        when(orgService.requireOrg(TenantContext.PLATFORM_TENANT_ID, 3L)).thenReturn(new OrgEntity());

        assertFalse(directory.orgExists(1L, 3L));
        assertFalse(directory.orgExists(1L, null), "null 不该去问库");
        assertTrue(directory.orgExists(null, 3L), "租户为空时回落平台租户，与展示名解析同一口径");
    }

    @Test
    @DisplayName("roleExists：同一个角色 id 在别的租户下必须查不到")
    void roleExistsIsTenantScoped() {
        when(roleService.rolesByIds(1L, List.of(5L))).thenReturn(List.of(new RoleEntity()));
        when(roleService.rolesByIds(2L, List.of(5L))).thenReturn(List.of());

        assertTrue(directory.roleExists(1L, 5L));
        assertFalse(directory.roleExists(2L, 5L));
        assertFalse(directory.roleExists(1L, null));
    }

    @Test
    @DisplayName("roleCodeExists：编码要先去掉首尾空格再问，且同样按租户隔离")
    void roleCodeExistsIsTenantScoped() {
        when(roleService.findRoleId(1L, "SECURITY_ADMIN")).thenReturn(Optional.of(5L));
        when(roleService.findRoleId(2L, "SECURITY_ADMIN")).thenReturn(Optional.empty());

        assertTrue(directory.roleCodeExists(1L, " SECURITY_ADMIN "));
        assertFalse(directory.roleCodeExists(2L, "SECURITY_ADMIN"));
        assertFalse(directory.roleCodeExists(1L, "   "));
        assertFalse(directory.roleCodeExists(1L, null));
    }

    @Test
    @DisplayName("userExists：与展示名解析同口径，不走严格的 UserDirectoryPort#findById")
    void userExistsIsAsLenientAsUserNameRendering() {
        // 下面两条桩用于暴露回归：一旦生产代码改回调 findById，它返回 empty，userExists 就变 false，
        // 断言随即变红。不铺这个 port 的话，mock 的 ObjectProvider 默认返回 null，
        // 旧的严格分支根本走不到，测试改前改后都是绿的——那就等于什么都没测
        UserDirectoryPort port = mock(UserDirectoryPort.class);
        when(userDirectoryPort.getIfAvailable()).thenReturn(port);
        when(port.findById(1L, 9L)).thenReturn(Optional.empty());
        when(directoryMapper.selectUserNames(1L, List.of(9L)))
                .thenReturn(List.of(new GovNameRef(9L, "平台下发的账号")));

        assertTrue(directory.userExists(1L, 9L),
                "findById 是严格的 (id, tenant_id) 等值查询，会把平台级用户判成不存在，"
                        + "与本方法 javadoc 承诺的「含平台级用户」直接矛盾；而 userNames 渲染展示名"
                        + "用的是宽松口径。两处不一致的后果是：管理员在界面上看得见这个人，"
                        + "却存不下引用他的那条审批配置，报错只说「用户不存在或不属于本租户」");
        assertFalse(directory.userExists(1L, null), "null 不该去问库");
        verifyNoInteractions(port);
    }

    @Test
    @DisplayName("宽松口径的源头：selectUserNames 的 SQL 自带 tenant_id IN (0, 本租户)")
    void selectUserNamesCarriesThePlatformTierInItsOwnSql() throws Exception {
        Method method = GovDirectoryMapper.class.getMethod("selectUserNames", Long.class, Collection.class);
        Select select = method.getAnnotation(Select.class);
        assertNotNull(select, "selectUserNames 不再是注解式 SQL 了，本用例要换成能读到 SQL 文本的方式");
        String sql = String.join(" ", select.value());

        assertTrue(sql.contains("tenant_id IN (0, #{tenantId})"),
                "userExists 的宽松口径完全依赖这条 SQL 里的平台级档位：mapper 是 mock 的，"
                        + "上一个用例只能证明「调了 selectUserNames」，证明不了它查得宽。"
                        + "这里一旦收窄成 tenant_id = #{tenantId}，平台管理员又会看到"
                        + "「用户不存在或不属于本租户」。实际 SQL=" + sql);
    }
}
