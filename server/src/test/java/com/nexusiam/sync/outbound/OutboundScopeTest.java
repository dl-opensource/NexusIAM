package com.nexusiam.sync.outbound;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.service.OrgService;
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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 反向推送范围解析（纯 Mockito，无 Spring 上下文 / 无数据库）。
 *
 * <p>出站推送是往<b>客户方的权威库</b>里写行，范围一旦默认放大，即等于把整个租户的用户名、
 * 邮箱、手机号写进外部表。所以这里固定的不是「能否选出用户」，而是三件更窄的事：
 * 缺省必须落在最窄的一档 {@code LINKED}；范围无法识别时直接拒绝而不是推断一个；
 * {@code ORG} 缺落地组织时拒绝而不是静默退化成全租户。</p>
 *
 * <p>另一条约束：MyBatis-Plus 的 {@code in(column, 空集合)} 会拼出非法的 {@code IN ()}，
 * MySQL 报 1064。这里用「子树为空时不去查用户组织关系」排除该路径。</p>
 */
class OutboundScopeTest {

    private static final Long TENANT = 7L;
    private static final Long SOURCE_ID = 42L;
    private static final Long TARGET_ORG_ID = 900L;
    /** 与 {@code OutboundUserSelector.PAGE_SIZE} 同值，用来构造「刚好一页」的桩数据。 */
    private static final int PAGE_SIZE = 500;

    private UserLinkMapper userLinkMapper;
    private UserMapper userMapper;
    private UserOrgMapper userOrgMapper;
    private OrgService orgService;
    private OutboundUserSelector selector;

    /** LambdaQueryWrapper 会即时把方法引用解析成列名，脱离 Spring/MyBatis 时需手工初始化表元数据。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UserLinkEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserOrgEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
    }

    @BeforeEach
    void setUp() {
        userLinkMapper = mock(UserLinkMapper.class);
        userMapper = mock(UserMapper.class);
        userOrgMapper = mock(UserOrgMapper.class);
        orgService = mock(OrgService.class);
        selector = new OutboundUserSelector(userLinkMapper, userMapper, userOrgMapper, orgService);
    }

    // ============================== 缺省与取值校验 ==============================

    @Test
    @DisplayName("没配 scope 时落在 LINKED——最窄的一档，只推本源有绑定的用户")
    void defaultScopeIsTheNarrowestOne() {
        givenLinks(11L, 12L);

        OutboundUserSelector.Selection selection = selector.select(source(TARGET_ORG_ID), config(Map.of()));

        assertEquals(SyncConstants.PUSH_SCOPE_LINKED, selection.scope());
        assertEquals(List.of(11L, 12L), selection.userIds());
        assertFalse(selection.truncated());
        // 缺省档不该去碰全租户用户表：那正是「默认放大范围」的样子
        verifyNoInteractions(userMapper, userOrgMapper, orgService);
    }

    @Test
    @DisplayName("scope 大小写不敏感，回传的却是归一后的大写值")
    void scopeIsCaseInsensitiveButNormalised() {
        givenLinks(11L);

        OutboundUserSelector.Selection selection =
                selector.select(source(TARGET_ORG_ID), config(Map.of("scope", "linked")));

        assertEquals(SyncConstants.PUSH_SCOPE_LINKED, selection.scope(),
                "写进任务明细的范围必须是归一后的值，否则同一个配置在界面上会显示出两种写法");
    }

    @Test
    @DisplayName("scope 不认时拒绝，不猜一个范围出来")
    void unknownScopeIsRejected() {
        BizException error = assertThrows(BizException.class,
                () -> selector.select(source(TARGET_ORG_ID), config(Map.of("scope", "EVERYONE"))));

        assertEquals(ErrorCode.BAD_REQUEST, error.getErrorCode());
        assertTrue(error.getMessage().contains("EVERYONE"), "报错要回显管理员填的那个值");
        assertTrue(error.getMessage().contains("LINKED"), "报错要列出允许的三档");
        verifyNoInteractions(userLinkMapper, userMapper, userOrgMapper);
    }

    @Test
    @DisplayName("scope 是空白串时按缺省处理，不算非法值")
    void blankScopeFallsBackToTheDefault() {
        givenLinks(11L);
        Map<String, Object> push = new LinkedHashMap<>();
        push.put("scope", "   ");

        assertEquals(SyncConstants.PUSH_SCOPE_LINKED, selector.select(source(TARGET_ORG_ID), config(push)).scope());
    }

    // ============================== LINKED ==============================

    @Test
    @DisplayName("LINKED 只认本源的绑定：按租户 + 类型 + 身份源 ID 过滤，跨源的用户不会被推")
    void linkedScopeFiltersByThisSourceOnly() {
        givenLinks(11L, 12L);

        selector.select(source(TARGET_ORG_ID), config(Map.of("scope", "LINKED")));

        String sql = capturedSql(userLinkWrapper());
        assertTrue(sql.contains("tenant_id = ?"), "缺租户过滤会把别的租户的用户推给客户方: " + sql);
        assertTrue(sql.contains("provider_type = ?"), "缺类型过滤会把同一个 ID 的别的源也算进来: " + sql);
        assertTrue(sql.contains("provider_id = ?"), "缺身份源过滤等于推全部绑定: " + sql);
        Map<String, Object> params = capturedParams(userLinkWrapper());
        assertTrue(params.containsValue(TENANT), "租户 ID 没进参数: " + params);
        assertTrue(params.containsValue("DATABASE"), "provider_type 必须与 SyncEngine 写入时同口径（类型大写）: " + params);
        assertTrue(params.containsValue(SOURCE_ID), "身份源 ID 没进参数: " + params);
    }

    @Test
    @DisplayName("LINKED 去重：同一个用户在 nxi_user_link 里有多行时只推一次")
    void linkedScopeDeduplicates() {
        givenLinks(11L, 12L, 11L, 13L);

        assertEquals(List.of(11L, 12L, 13L),
                selector.select(source(TARGET_ORG_ID), config(Map.of("scope", "LINKED"))).userIds(),
                "重复推送同一个人会在客户方库里产生两次 UPSERT，审计上也看不出是一次同步");
    }

    @Test
    @DisplayName("绑定行里 user_id 为空的不进范围")
    void linkedScopeSkipsRowsWithoutAUserId() {
        UserLinkEntity orphan = new UserLinkEntity();
        orphan.setUserId(null);
        doReturn(page(List.of(link(11L), orphan))).when(userLinkMapper).selectPage(any(), any());

        assertEquals(List.of(11L),
                selector.select(source(TARGET_ORG_ID), config(Map.of("scope", "LINKED"))).userIds());
    }

    @Test
    @DisplayName("一条绑定都没有时返回空范围，而不是回落到别的档")
    void emptyLinkedScopeStaysEmpty() {
        doReturn(page(List.of())).when(userLinkMapper).selectPage(any(), any());

        OutboundUserSelector.Selection selection =
                selector.select(source(TARGET_ORG_ID), config(Map.of("scope", "LINKED")));

        assertTrue(selection.isEmpty());
        assertEquals(0, selection.size());
        verifyNoInteractions(userMapper, userOrgMapper);
    }

    @Test
    @DisplayName("LINKED 分页取 ID：满一页时继续取下一页，跨页去重")
    void linkedScopePagesThroughTheBindings() {
        List<UserLinkEntity> firstPage = new ArrayList<>(PAGE_SIZE);
        for (long id = 1; id <= PAGE_SIZE; id++) {
            firstPage.add(link(id));
        }
        // 第二页故意重复最后一条：跨页去重是这一档唯一容易写漏的地方
        doReturn(page(firstPage, PAGE_SIZE + 1), page(List.of(link((long) PAGE_SIZE), link(PAGE_SIZE + 1L))))
                .when(userLinkMapper).selectPage(any(), any());

        OutboundUserSelector.Selection selection =
                selector.select(source(TARGET_ORG_ID), config(Map.of("scope", "LINKED")));

        assertEquals(PAGE_SIZE + 1, selection.size());
        assertEquals(List.of(1L, 2L), requestedPageNumbers(), "应恰好翻两页，多翻即无效循环，少翻即漏用户");
    }

    // ============================== ORG ==============================

    @Test
    @DisplayName("ORG 按落地组织子树选人，会包含从未从本源同步进来的用户")
    void orgScopeUsesTheLandingOrgSubtree() {
        when(orgService.subtreeOrgIds(TENANT, TARGET_ORG_ID)).thenReturn(List.of(900L, 901L, 902L));
        doReturn(page(List.of(relation(21L), relation(22L), relation(21L))))
                .when(userOrgMapper).selectPage(any(), any());

        OutboundUserSelector.Selection selection =
                selector.select(source(TARGET_ORG_ID), config(Map.of("scope", "ORG")));

        assertEquals(SyncConstants.PUSH_SCOPE_ORG, selection.scope());
        assertEquals(List.of(21L, 22L), selection.userIds());
        verifyNoInteractions(userLinkMapper, userMapper);

        String sql = capturedSql(userOrgWrapper());
        assertTrue(sql.contains("tenant_id = ?"), "缺租户过滤会跨租户选人: " + sql);
        assertTrue(sql.contains("org_id IN ("), "缺组织过滤等于全租户: " + sql);
        Map<String, Object> params = capturedParams(userOrgWrapper());
        assertTrue(params.containsValue(900L) && params.containsValue(901L) && params.containsValue(902L),
                "子树的三个组织都要进 IN 条件，少一个就漏掉那个部门的人: " + params);
    }

    @Test
    @DisplayName("ORG 但没配落地组织时拒绝——静默退化成全租户就是把整个租户写进别人的表")
    void orgScopeWithoutALandingOrgIsRejected() {
        BizException error = assertThrows(BizException.class,
                () -> selector.select(source(null), config(Map.of("scope", "ORG"))));

        assertEquals(ErrorCode.BAD_REQUEST, error.getErrorCode());
        assertTrue(error.getMessage().contains("落地组织"), "报错要说清缺的是哪一项配置");
        assertTrue(error.getMessage().contains("LINKED") && error.getMessage().contains("TENANT"),
                "报错要给出另外两条可行的路，否则管理员只能去翻文档");
        verifyNoInteractions(userLinkMapper, userMapper, userOrgMapper, orgService);
    }

    @Test
    @DisplayName("落地组织子树为空时不去查用户组织关系——in(空集合) 会拼出非法的 IN ()")
    void orgScopeWithAnEmptySubtreeNeverQueries() {
        when(orgService.subtreeOrgIds(anyLong(), anyLong())).thenReturn(List.of());

        OutboundUserSelector.Selection selection =
                selector.select(source(TARGET_ORG_ID), config(Map.of("scope", "ORG")));

        assertTrue(selection.isEmpty());
        // 关键断言：不发这条 SQL。MyBatis-Plus 的 in(column, 空集合) 会渲染成 IN ()，MySQL 报 1064
        verifyNoInteractions(userOrgMapper);
    }

    // ============================== TENANT ==============================

    @Test
    @DisplayName("TENANT 选全租户用户，但租户过滤必须在")
    void tenantScopeStillFiltersByTenant() {
        doReturn(page(List.of(user(31L), user(32L)))).when(userMapper).selectPage(any(), any());

        OutboundUserSelector.Selection selection =
                selector.select(source(TARGET_ORG_ID), config(Map.of("scope", "TENANT")));

        assertEquals(SyncConstants.PUSH_SCOPE_TENANT, selection.scope());
        assertEquals(List.of(31L, 32L), selection.userIds());
        verifyNoInteractions(userLinkMapper, userOrgMapper, orgService);

        String sql = capturedSql(userWrapper());
        assertTrue(sql.contains("tenant_id = ?"),
                "TENANT 档最危险的就是漏掉租户过滤——那会把所有租户的用户推给一个客户方: " + sql);
        assertTrue(capturedParams(userWrapper()).containsValue(TENANT));
    }

    // ============================== maxUsers 上限 ==============================

    @Test
    @DisplayName("命中 maxUsers 上限时截断并置 truncated，让调用方在任务里留一条警告")
    void maxUsersTruncatesTheSelection() {
        givenLinks(11L, 12L, 13L, 14L, 15L);

        OutboundUserSelector.Selection selection =
                selector.select(source(TARGET_ORG_ID), config(Map.of("maxUsers", 3)));

        assertTrue(selection.truncated(), "截断必须能被调用方看见，否则管理员以为推全了");
        assertEquals(List.of(11L, 12L, 13L), selection.userIds());
        assertEquals(3, selection.size());
    }

    @Test
    @DisplayName("maxUsers 是字符串时也认，非法值回落默认上限")
    void maxUsersAcceptsNumericStrings() {
        givenLinks(11L, 12L, 13L);

        assertTrue(selector.select(source(TARGET_ORG_ID), config(Map.of("maxUsers", "2"))).truncated());
        assertFalse(selector.select(source(TARGET_ORG_ID), config(Map.of("maxUsers", "很多"))).truncated(),
                "解析失败要回落默认值，不能让一次作业因为一个错字就推不动");
    }

    @Test
    @DisplayName("maxUsers 配成 0 或负数时按 1 处理，不会退化成「不推」或「无上限」")
    void maxUsersIsClampedToAtLeastOne() {
        givenLinks(11L, 12L);

        OutboundUserSelector.Selection selection =
                selector.select(source(TARGET_ORG_ID), config(Map.of("maxUsers", 0)));

        assertEquals(List.of(11L), selection.userIds());
        assertTrue(selection.truncated());
    }

    @Test
    @DisplayName("刚好等于上限时不算截断")
    void selectionExactlyAtTheCapIsNotTruncated() {
        givenLinks(11L, 12L);

        OutboundUserSelector.Selection selection =
                selector.select(source(TARGET_ORG_ID), config(Map.of("maxUsers", 2)));

        assertFalse(selection.truncated(), "「命中上限」与「被上限砍掉」是两件事，警告不该误报");
        assertEquals(List.of(11L, 12L), selection.userIds());
    }

    @Test
    @DisplayName("默认上限是 50000：防止一次作业把客户方的库写穿")
    void defaultCapIsPublished() {
        assertEquals(50_000, OutboundUserSelector.DEFAULT_MAX_PUSH_USERS);
    }

    // ============================== 桩与断言辅助 ==============================

    private static IdSourceEntity source(Long targetOrgId) {
        return IdSourceEntity.builder()
                .id(SOURCE_ID)
                .tenantId(TENANT)
                .code("corp-hr")
                .name("集团 HR 库")
                .type("DATABASE")
                .direction(SyncConstants.DIRECTION_BIDIRECTIONAL)
                .targetOrgId(targetOrgId)
                .reversePushEnabled(1)
                .status("ACTIVE")
                .build();
    }

    private static SourceConfig config(Map<String, Object> reversePushConfig) {
        return SourceConfig.builder()
                .sourceId(SOURCE_ID)
                .tenantId(TENANT)
                .type("DATABASE")
                .reversePushEnabled(true)
                .reversePushConfig(reversePushConfig)
                .build();
    }

    private void givenLinks(Long... userIds) {
        List<UserLinkEntity> records = new ArrayList<>(userIds.length);
        for (Long userId : userIds) {
            records.add(link(userId));
        }
        doReturn(page(records)).when(userLinkMapper).selectPage(any(), any());
    }

    private static UserLinkEntity link(Long userId) {
        UserLinkEntity entity = new UserLinkEntity();
        entity.setTenantId(TENANT);
        entity.setUserId(userId);
        entity.setProviderType("DATABASE");
        entity.setProviderId(SOURCE_ID);
        return entity;
    }

    private static UserOrgEntity relation(Long userId) {
        UserOrgEntity entity = new UserOrgEntity();
        entity.setTenantId(TENANT);
        entity.setUserId(userId);
        entity.setOrgId(TARGET_ORG_ID);
        return entity;
    }

    private static UserEntity user(Long id) {
        UserEntity entity = new UserEntity();
        entity.setId(id);
        entity.setTenantId(TENANT);
        return entity;
    }

    /** 一页数据；total 取记录数，于是 {@code getPages()} 为 1，循环在第一页之后就停。 */
    private static <T> Page<T> page(List<T> records) {
        return page(records, records.size());
    }

    /** 显式指定 total，用来构造「还有下一页」的满页。 */
    private static <T> Page<T> page(List<T> records, long total) {
        Page<T> page = new Page<>(1, PAGE_SIZE);
        page.setRecords(records);
        page.setTotal(total);
        return page;
    }

    /** 条件片段，占位符还原成 {@code ?}，空白归一——断言读它而不是读 SQL 排版。 */
    private static String capturedSql(LambdaQueryWrapper<?> wrapper) {
        return wrapper.getTargetSql().replaceAll("\\s+", " ");
    }

    private static Map<String, Object> capturedParams(LambdaQueryWrapper<?> wrapper) {
        return wrapper.getParamNameValuePairs();
    }

    @SuppressWarnings("unchecked")
    private LambdaQueryWrapper<UserLinkEntity> userLinkWrapper() {
        ArgumentCaptor<Wrapper<UserLinkEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(userLinkMapper).selectPage(any(), captor.capture());
        return (LambdaQueryWrapper<UserLinkEntity>) captor.getValue();
    }

    @SuppressWarnings("unchecked")
    private LambdaQueryWrapper<UserOrgEntity> userOrgWrapper() {
        ArgumentCaptor<Wrapper<UserOrgEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(userOrgMapper).selectPage(any(), captor.capture());
        return (LambdaQueryWrapper<UserOrgEntity>) captor.getValue();
    }

    @SuppressWarnings("unchecked")
    private LambdaQueryWrapper<UserEntity> userWrapper() {
        ArgumentCaptor<Wrapper<UserEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(userMapper).selectPage(any(), captor.capture());
        return (LambdaQueryWrapper<UserEntity>) captor.getValue();
    }

    /** 分页测试用：把每次请求的页号按顺序取回来。 */
    @SuppressWarnings("rawtypes")
    private List<Long> requestedPageNumbers() {
        ArgumentCaptor<Page> captor = ArgumentCaptor.forClass(Page.class);
        verify(userLinkMapper, times(2)).selectPage(captor.capture(), any());
        List<Long> numbers = new ArrayList<>();
        for (Page<?> requested : captor.getAllValues()) {
            numbers.add(requested.getCurrent());
        }
        return numbers;
    }
}
