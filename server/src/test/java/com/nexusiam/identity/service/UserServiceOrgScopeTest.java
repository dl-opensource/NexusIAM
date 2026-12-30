package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.dto.UserQuery;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;

/**
 * 用户列表「按组织筛选」的 WHERE 形状（纯 Mockito，无 Spring 上下文 / DB / Redis）。
 *
 * <p>控制台的用户目录左右分栏：左侧为组织树，右侧为选中组织下的用户。该筛选固定三项事实，
 * 任一项出错在界面上均无异常表现，只返回错误结果：</p>
 *
 * <ol>
 *   <li><b>子组织必须计入。</b>选择「研发部」须包含「后端组」的用户，否则管理员会认为
 *       子部门成员未归属任何组织，并逐一核查其人事归属。</li>
 *   <li><b>兼职归属必须计入。</b>{@code nxi_user.primary_org_id} 只记录一个主组织，
 *       多组织绑定全部位于 {@code nxi_user_org}。只按主组织筛选时，已在「组织绑定」抽屉中绑定的用户
 *       无法通过组织树查出，管理员会判断为绑定未生效。</li>
 *   <li><b>括号是租户隔离边界，不是排版。</b>组织条件是一个 {@code OR}，未加括号时
 *       SQL 变为 {@code tenant_id = 7 AND primary_org_id IN (…) OR id IN (…)}，
 *       按运算符优先级后一分支完全不带租户条件，其它租户的用户会被该 OR 纳入列表。
 *       分页正常返回、状态码 200，界面仅表现为名单人数偏多。</li>
 * </ol>
 *
 * <p>断言读的是真正发给 {@code selectPage} 的那个 wrapper 的 WHERE 片段，
 * 写法与 {@code UserServiceNullableColumnClearTest} 一致。</p>
 */
class UserServiceOrgScopeTest {

    private static final Long TENANT = 7L;
    private static final Long ORG = 900L;
    /** 研发部（900）与它下面的后端组（901）、前端组（902）。 */
    private static final List<Long> SUBTREE = List.of(900L, 901L, 902L);

    private UserMapper userMapper;
    private OrgService orgService;
    private UserService service;

    /** LambdaQueryWrapper 的 eq()/in() 会即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
    }

    @BeforeEach
    void setUp() {
        userMapper = mock(UserMapper.class);
        orgService = mock(OrgService.class);
        service = new UserService(userMapper, mock(UserOrgMapper.class), mock(OrgMapper.class),
                mock(GroupMemberMapper.class), orgService, mock(UserAttributeService.class),
                mock(PasswordService.class), mock(PasswordPolicyService.class), mock(TenantService.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class),
                new TransactionTemplate(mock(PlatformTransactionManager.class)),
                mock(SubjectRoleService.class), new AuthzCacheInvalidator(mock(AuthzCache.class)));
        when(orgService.subtreeOrgIds(TENANT, ORG)).thenReturn(SUBTREE);
        // 空页即可：这一组考的是发出去的那条 SQL，不是取回来的行
        when(userMapper.selectPage(any(), any())).thenReturn(new Page<>(1, 20));
    }

    // ============================== 子组织 ==============================

    @Test
    @DisplayName("默认连同子组织一起筛：一个 orgId 会被展开成整棵子树")
    void theSubtreeIsExpandedByDefault() {
        service.page(TENANT, query(ORG, null));

        verify(orgService).subtreeOrgIds(TENANT, ORG);
        String where = capturedWhere();
        for (Long orgId : SUBTREE) {
            assertTrue(where.contains(String.valueOf(orgId)),
                    "子树里的组织 " + orgId + " 没进筛选条件，点上级组织时就看不到它下面的人");
        }
    }

    @Test
    @DisplayName("includeSubOrgs=false 时只筛这一个组织，且不会去展开子树")
    void includeSubOrgsFalseNarrowsItDownToOneOrg() {
        service.page(TENANT, query(ORG, false));

        verify(orgService, never()).subtreeOrgIds(anyLong(), anyLong());
        String where = capturedWhere();
        assertTrue(where.contains("org_id IN (900)"), "应当只筛 900 这一个组织: " + where);
        assertFalse(where.contains("901"), "子组织被一起筛进来了，includeSubOrgs=false 没生效");
    }

    // ============================== 兼职归属 ==============================

    @Test
    @DisplayName("主组织与兼职归属都要命中：条件里同时有 primary_org_id 与 nxi_user_org 子查询")
    void bothThePrimaryOrgAndSecondaryBindingsAreMatched() {
        service.page(TENANT, query(ORG, null));

        String where = capturedWhere();
        assertTrue(where.contains("primary_org_id IN"), "少了主组织这一支: " + where);
        assertTrue(where.contains("nxi_user_org"),
                "少了 nxi_user_org 这一支：只按主组织筛，「组织绑定」里绑进来的人在树上点不出来");
        assertTrue(where.contains(" OR "), "两支必须是 OR：一个人挂在组织里就算这个组织的人");
    }

    @Test
    @DisplayName("那个 OR 必须被括起来——否则它会绕过同一层的租户条件")
    void theOrBranchIsParenthesisedSoItCannotEscapeTheTenantFilter() {
        service.page(TENANT, query(ORG, null));

        String where = capturedWhere();
        int open = where.indexOf("(primary_org_id IN");
        assertTrue(open >= 0, "组织条件没有以一个括号开头: " + where);
        int close = balancedClose(where, open);
        assertTrue(close > open, "组织条件这一组括号没有配平: " + where);

        String scope = where.substring(open, close + 1);
        assertTrue(scope.contains(" OR ") && scope.contains("nxi_user_org"),
                "OR 的两支没有落在同一对括号里。AND 的优先级高于 OR，一旦漏了这对括号，"
                        + "SQL 就是 tenant_id = 7 AND primary_org_id IN (…) OR id IN (…)，"
                        + "后半个分支不带租户条件 —— 别的租户的用户会被捞进列表，"
                        + "而响应依然是 200、列表依然长得像一份正常名单: " + where);
        assertFalse(where.substring(close + 1).trim().startsWith("OR"),
                "组织条件这一组之外还挂着裸的 OR: " + where);
    }

    @Test
    @DisplayName("子查询自带租户条件：关系表上没有别的隔离手段")
    void theSubqueryIsScopedToTheTenant() {
        service.page(TENANT, query(ORG, null));

        assertTrue(capturedWhere().contains("tenant_id = " + TENANT),
                "nxi_user_org 的子查询漏了 tenant_id。本工程没有租户拦截器，"
                        + "这一条必须手写，否则是拿别的租户的组织关系给自己筛人");
    }

    // ============================== 退化与不加条件 ==============================

    @Test
    @DisplayName("子树展开成空集时给一个恒假条件，绝不退化成「不加组织条件」")
    void anEmptySubtreeNeverDegradesIntoNoFilterAtAll() {
        when(orgService.subtreeOrgIds(TENANT, ORG)).thenReturn(List.of());

        service.page(TENANT, query(ORG, null));

        String where = capturedWhere();
        assertTrue(where.contains("1 = 0"),
                "界面上明明选中了一个组织，条件却被整个丢掉 —— 列表会把全租户的人都端出来，"
                        + "看起来像「这个组织下就是所有人」。空集合也不能交给 in()，"
                        + "MyBatis-Plus 会生成 IN ()，MySQL 直接报语法错误: " + where);
        assertFalse(where.contains("nxi_user_org"), "空集时不该再拼一段 IN () 的子查询");
    }

    @Test
    @DisplayName("没传 orgId 时不加任何组织条件：全部用户就是全部用户")
    void withoutAnOrgIdThereIsNoOrgConditionAtAll() {
        service.page(TENANT, query(null, null));

        verify(orgService, never()).subtreeOrgIds(anyLong(), anyLong());
        String where = capturedWhere();
        assertFalse(where.contains("primary_org_id"), where);
        assertFalse(where.contains("nxi_user_org"), where);
        assertFalse(where.contains("1 = 0"), "没有组织筛选时不该出现恒假条件，那会让列表永远是空的");
    }

    @Test
    @DisplayName("组织条件与其它筛选是 AND：加了状态之后两者都在，且状态没有被 OR 冲掉")
    void theOrgScopeIsCombinedWithTheOtherFilters() {
        UserQuery query = query(ORG, null);
        query.setStatus("ACTIVE");

        service.page(TENANT, query);

        String where = capturedWhere();
        assertTrue(where.contains("status ="), where);
        assertTrue(where.contains("nxi_user_org"), where);
        assertTrue(where.indexOf("status =") < where.indexOf("(primary_org_id IN"),
                "组织条件应当挂在状态条件之后（AND），而不是把它替换掉: " + where);
    }

    // ============================== 桩与断言辅助 ==============================

    private static UserQuery query(Long orgId, Boolean includeSubOrgs) {
        UserQuery query = new UserQuery();
        query.setOrgId(orgId);
        if (includeSubOrgs != null) {
            query.setIncludeSubOrgs(includeSubOrgs);
        }
        return query;
    }

    private String capturedWhere() {
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Wrapper<UserEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(userMapper).selectPage(any(), captor.capture());
        return captor.getValue().getSqlSegment();
    }

    /** 从 {@code from} 处的左括号起查找与之配平的右括号；未找到返回 -1。 */
    private static int balancedClose(String text, int from) {
        int depth = 0;
        for (int i = from; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '(') {
                depth++;
            } else if (c == ')' && --depth == 0) {
                return i;
            }
        }
        return -1;
    }
}
