package com.nexusiam.sso.federation.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.AbstractWrapper;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.identity.mapper.CredentialMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.sso.federation.dto.UserLinkQuery;
import com.nexusiam.sso.federation.entity.UpstreamIdpEntity;
import com.nexusiam.sso.federation.mapper.UpstreamIdpMapper;
import com.nexusiam.sso.federation.vo.UserLinkVO;
import com.nexusiam.sync.entity.UserLinkEntity;
import com.nexusiam.sync.mapper.UserLinkMapper;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.invocation.InvocationOnMock;
import org.springframework.dao.DuplicateKeyException;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * {@code nxi_user_link.provider_kind} 在联邦这一侧的读写口径（纯 Mockito，无 Spring / 无 DB）。
 *
 * <p>{@code provider_id} 是一个多态列：同步链路写的行指向 {@code nxi_id_source}，联邦链路与管理端
 * 手工建的绑定指向 {@code nxi_upstream_idp}，而两张表各自自增、数值一定会重复。少带一个 kind 的实际后果
 * 不是数据展示问题，而是：</p>
 * <ol>
 *   <li>一次登录命中同数值上同步器建的那一行，用户登入了同步出来的账号（跨链路串号）；</li>
 *   <li>管理员解绑时删除的是同步器的权威绑定，下一轮同步又按匹配规则把它建回来，中间该用户失去绑定；</li>
 *   <li>「还有没有别的登录方式」把同步行当成一条可用途径，于是解绑了唯一上游关联的账号被放行，
 *       此后无法再登录。</li>
 * </ol>
 *
 * <p>因此这里既断言写出去的实体带 kind，也断言每一个谓词生成的 SQL 片段里有 {@code provider_kind}
 * 且参数值是 {@code UPSTREAM_IDP}：条件是否真的进了 WHERE 只有 SQL 片段能确认。</p>
 */
class UserLinkServiceKindTest {

    private static final Long TENANT = 7L;
    private static final Long OTHER_TENANT = 8L;
    private static final Long IDP_ID = 5L;
    private static final Long LINK_ID = 99L;

    private UserLinkMapper userLinkMapper;
    private UserMapper userMapper;
    private CredentialMapper credentialMapper;
    private UpstreamIdpMapper idpMapper;
    private UserLinkService service;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UserLinkEntity.class);
        TableInfoHelper.initTableInfo(assistant, UpstreamIdpEntity.class);
    }

    @BeforeEach
    void setUp() {
        userLinkMapper = mock(UserLinkMapper.class);
        userMapper = mock(UserMapper.class);
        credentialMapper = mock(CredentialMapper.class);
        idpMapper = mock(UpstreamIdpMapper.class);
        service = new UserLinkService(userLinkMapper, userMapper, credentialMapper, idpMapper,
                mock(AuditService.class));
    }

    // ============================== 写入侧 ==============================

    @Test
    @DisplayName("登录链路建立的关联，kind 一定是 UPSTREAM_IDP")
    void bindStampsTheUpstreamKind() {
        UserLinkEntity saved = bindAndCapture();

        assertEquals(UserLinkEntity.KIND_UPSTREAM_IDP, saved.getProviderKind(),
                "写了 provider_id 却没写 kind，等于留下一行没人知道它指向哪张表的绑定");
        assertEquals("wxid-001", saved.getOpenId());
    }

    @Test
    @DisplayName("并发回调撞唯一键后回读到的那一样，也必须按上游那一侧去查")
    void bindFallsBackToAnUpstreamScopedRowOnDuplicateKey() {
        when(userLinkMapper.insert(any(UserLinkEntity.class)))
                .thenThrow(new DuplicateKeyException("uk_user_link"));
        UserLinkEntity winner = federationLink();
        winner.setUserId(123L);
        // 第一次 selectOne 是 findAny（查不到才走 insert），第二次是冲突后的回读
        when(userLinkMapper.selectOne(any())).thenReturn(null, winner);

        UserLinkEntity result = bindAndCaptureReturns(winner);

        assertEquals(123L, result.getUserId());
        assertTrue(lastSelectOneSql().contains("provider_kind"),
                "冲突回读如果不带 kind，就可能把同步器那一条当成「已经有人关联过了」");
    }

    // ============================== 查询谓词 ==============================

    @Test
    @DisplayName("登录查关联：谓词里同时有 tenant_id 与 provider_kind")
    void loginLookupIsScopedToTenantAndKind() {
        service.findActive(TENANT, IDP_ID, "wxid-001");

        String sql = capturedSelectOne();
        assertTrue(sql.contains("tenant_id"), sql);
        assertTrue(sql.contains("provider_kind"), "少一个 kind，登录就可能命中同步器建的同号行: " + sql);
        assertParamIs(UserLinkEntity.KIND_UPSTREAM_IDP);
    }

    @Test
    @DisplayName("「关联过但被停用」的判定走同一个谓词：两侧口径必须一致")
    void anyStatusLookupCarriesTheSameKind() {
        service.findAnyStatus(TENANT, IDP_ID, "wxid-001");

        assertTrue(capturedSelectOne().contains("provider_kind"));
        assertParamIs(UserLinkEntity.KIND_UPSTREAM_IDP);
    }

    @Test
    @DisplayName("「我的登录方式」列表不含同步行：它不是一个可登录入口")
    void listMineExcludesSyncRows() {
        when(userLinkMapper.selectList(any())).thenReturn(List.of());

        service.listMine(TENANT, 123L);

        assertTrue(capturedSelectList().contains("provider_kind"));
        assertParamIs(UserLinkEntity.KIND_UPSTREAM_IDP);
    }

    @Test
    @DisplayName("按上游筛选账号关联时必须补 kind：同步行里同一个数值是另一张表的主键")
    void filteringByIdpNarrowsToUpstreamRows() {
        UserLinkQuery query = new UserLinkQuery();
        query.setIdpId(IDP_ID);

        service.page(TENANT, query);

        String sql = capturedPage();
        assertTrue(sql.contains("provider_kind"), sql);
        assertTrue(sql.contains("provider_id"), sql);
    }

    @Test
    @DisplayName("不带上游筛选的列表仍然能看见同步行：排障时要知道同步器建了什么")
    void unfilteredPageStillShowsSyncRows() {
        service.page(TENANT, new UserLinkQuery());

        assertFalse(capturedPage().contains("provider_kind"),
                "整表列表刻意不加 kind 过滤，同步行隐身会让排障更难");
    }

    @Test
    @DisplayName("数「还有没有别的登录方式」只数上游行：同步行不能替一个人保住门路")
    void unbindSafetyCheckCountsOnlyUpstreamLinks() {
        when(credentialMapper.selectCount(any())).thenReturn(0L);
        when(userLinkMapper.selectCount(any())).thenReturn(1L);
        // 必须带 userId：这条判定在 userId 为空时直接放行，不会去数关联
        UserLinkEntity link = federationLink();
        link.setUserId(123L);

        assertNull(service.unbindBlockReason(TENANT, link),
                "另有一条上游关联时不该拦解绑");
        assertParamIs(UserLinkEntity.KIND_UPSTREAM_IDP);
        assertTrue(capturedSelectCount().contains("provider_kind"),
                "把同步行当成可用门路，解绑后人就再也登不进来了");
    }

    // ============================== 写操作拒绝跨链路 ==============================

    @Test
    @DisplayName("解除同步行：当场拒绝，一条 SQL 都不发")
    void unlinkRefusesASyncRow() {
        givenRow(syncRow());

        BizException ex = assertThrows(BizException.class, () -> service.unlink(TENANT, LINK_ID, true));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains(UserLinkEntity.KIND_ID_SOURCE),
                "错误里要带上那一行的 kind，管理员才分得清这条是被谁写的: " + ex.getMessage());
        verify(userLinkMapper, never()).delete(any());
    }

    @Test
    @DisplayName("停用同步行：同样拒绝，静默成功会让管理员以为清掉了一条关联")
    void changeStatusRefusesASyncRow() {
        givenRow(syncRow());

        assertThrows(BizException.class, () -> service.changeStatus(TENANT, LINK_ID, "DISABLED"));

        verify(userLinkMapper, never()).updateById(any(UserLinkEntity.class));
    }

    @Test
    @DisplayName("自助解绑也拒绝同步行：这一条是用户入口，不是管理员入口")
    void unlinkMineRefusesASyncRow() {
        givenRow(syncRow());

        assertThrows(BizException.class, () -> service.unlinkMine(TENANT, 123L, LINK_ID));

        verify(userLinkMapper, never()).delete(any());
    }

    @Test
    @DisplayName("解绑上游行的 DELETE 里再带一次 tenant_id 与 kind：不依赖前置检查的 TOCTOU 窗口")
    void unlinkDeletesWithTenantAndKindInWhere() {
        UserLinkEntity link = federationLink();
        link.setUserId(123L);
        givenRow(link);
        // 有可用口令才会一直走到 DELETE；否则在“只剩这一条门路”的安全检查那里就被拦下
        when(credentialMapper.selectCount(any())).thenReturn(1L);
        when(userLinkMapper.delete(any())).thenReturn(1);

        service.unlink(TENANT, LINK_ID, true);

        String sql = capturedDelete();
        assertTrue(sql.contains("tenant_id"), sql);
        assertTrue(sql.contains("provider_kind"), sql);
        assertParamIs(UserLinkEntity.KIND_UPSTREAM_IDP);
    }

    // ============================== 列表上的呈现 ==============================

    @Test
    @DisplayName("同步行在列表里标为不可解绑，并且不去上游表按同号查它的名字")
    void syncRowIsListedButNotAttributedToAnUpstream() {
        givenRow(syncRow());

        UserLinkVO vo = service.get(TENANT, LINK_ID);

        assertEquals(UserLinkEntity.KIND_ID_SOURCE, vo.getProviderKind());
        assertEquals(Boolean.FALSE, vo.getUnbindable(),
                "能看见但不能动：动了下一轮同步又会把它建回来");
        assertTrue(vo.getUnbindBlockReason().contains("同步器"), vo.getUnbindBlockReason());
        assertNull(vo.getProviderCode(), "provider_id=5 在这条路上指向 nxi_id_source，拿它去查上游表会命中别家");
        verify(idpMapper, never()).selectList(any());
    }

    @Test
    @DisplayName("上游行照常给出来源编码，可解绑时不挂原因")
    void upstreamRowKeepsItsProviderName() {
        UserLinkEntity link = federationLink();
        link.setUserId(123L);
        givenRow(link);
        when(idpMapper.selectList(any())).thenReturn(List.of(UpstreamIdpEntity.builder()
                .id(IDP_ID).tenantId(TENANT).code("corp-oidc").name("公司 OIDC").build()));
        when(credentialMapper.selectCount(any())).thenReturn(1L);

        UserLinkVO vo = service.get(TENANT, LINK_ID);

        assertEquals(UserLinkEntity.KIND_UPSTREAM_IDP, vo.getProviderKind());
        assertEquals("corp-oidc", vo.getProviderCode());
        assertEquals(Boolean.TRUE, vo.getUnbindable(), String.valueOf(vo.getUnbindBlockReason()));
    }

    @Test
    @DisplayName("跨租户的行一律 NOT_FOUND，不暴露「这一行在别家存在」")
    void anotherTenantsRowIsNotFound() {
        when(userLinkMapper.selectOne(any())).thenReturn(null);

        BizException ex = assertThrows(BizException.class, () -> service.unlink(OTHER_TENANT, LINK_ID, true));

        assertEquals(ErrorCode.NOT_FOUND.getCode(), ex.getCode());
        assertTrue(capturedSelectOne().contains("tenant_id"));
    }

    // ============================== 桩与断言辅助 ==============================

    private void givenRow(UserLinkEntity entity) {
        when(userLinkMapper.selectOne(any())).thenReturn(entity);
    }

    /** 走一遍 bind，取真正交给 insert 的那一行（新行分支）。 */
    private UserLinkEntity bindAndCapture() {
        when(userLinkMapper.selectOne(any())).thenReturn(null);
        return bindAndCaptureReturns(null);
    }

    private UserLinkEntity bindAndCaptureReturns(UserLinkEntity returned) {
        service.bind(TENANT, 123L, IDP_ID, "OIDC", "wxid-001", null,
                "张三", "zhang@example.com", null, null, UserLinkService.BIND_AUTO);
        ArgumentCaptor<UserLinkEntity> captor = ArgumentCaptor.forClass(UserLinkEntity.class);
        verify(userLinkMapper).insert(captor.capture());
        return returned != null ? returned : captor.getValue();
    }

    private static UserLinkEntity federationLink() {
        return row(UserLinkEntity.KIND_UPSTREAM_IDP);
    }

    private static UserLinkEntity syncRow() {
        return row(UserLinkEntity.KIND_ID_SOURCE);
    }

    private static UserLinkEntity row(String kind) {
        return UserLinkEntity.builder()
                .id(LINK_ID)
                .tenantId(TENANT)
                .providerKind(kind)
                .providerType("OIDC")
                .providerId(IDP_ID)
                .openId("wxid-001")
                .status(UserLinkService.STATUS_ACTIVE)
                .build();
    }

    private String capturedSelectOne() {
        ArgumentCaptor<Wrapper<UserLinkEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(userLinkMapper).selectOne(captor.capture());
        return sql(captor.getValue());
    }

    /** 最后一次 selectOne 的 SQL 片段：bind 路径上它会先查后写，要的是后面那一次。 */
    private String lastSelectOneSql() {
        return sql(lastWrapperOf("selectOne"));
    }

    private String capturedSelectList() {
        ArgumentCaptor<Wrapper<UserLinkEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(userLinkMapper).selectList(captor.capture());
        return sql(captor.getValue());
    }

    private String capturedSelectCount() {
        ArgumentCaptor<Wrapper<UserLinkEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(userLinkMapper).selectCount(captor.capture());
        return sql(captor.getValue());
    }

    private String capturedDelete() {
        ArgumentCaptor<Wrapper<UserLinkEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(userLinkMapper).delete(captor.capture());
        return sql(captor.getValue());
    }

    private String capturedPage() {
        ArgumentCaptor<Wrapper<UserLinkEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(userLinkMapper).selectPage(any(), captor.capture());
        return sql(captor.getValue());
    }

    private static String sql(Wrapper<UserLinkEntity> wrapper) {
        return wrapper == null ? "" : wrapper.getSqlSegment();
    }

    /**
     * 任何一次 {@code nxi_user_link} 查询的条件参数里必须出现这个值。
     *
     * <p>光断言 SQL 片段里有 {@code provider_kind} 不够——写错 kind 也能拼出同一个列名，
     * 真正决定读到哪一侧行的是绑上去的那个值。</p>
     *
     * <p>先调一次 {@code getSqlSegment()} 是必须的：MyBatis-Plus 把 {@code formatParam} 装在
     * {@code SqlSegment} 的 lambda 里，<b>渲染时才会</b>把值放进 {@code paramNameValuePairs}。不先渲染就去看参数，
     * 拿到的是空 map，而它给出的失败原因（「kind 没进 WHERE」）与真正的 bug 完全无关。</p>
     */
    private void assertParamIs(String expected) {
        StringBuilder seen = new StringBuilder();
        for (InvocationOnMock call : mockingDetails(userLinkMapper).getInvocations()) {
            for (Object argument : call.getArguments()) {
                if (argument instanceof AbstractWrapper<?, ?, ?> wrapper) {
                    wrapper.getSqlSegment();
                    if (wrapper.getParamNameValuePairs().containsValue(expected)) {
                        return;
                    }
                    seen.append(call.getMethod().getName()).append(wrapper.getParamNameValuePairs());
                }
            }
        }
        throw new AssertionError("条件参数里没有找到 " + expected + "：kind 没有真的进到 WHERE 里。实际看到的: " + seen);
    }

    private Wrapper<UserLinkEntity> lastWrapperOf(String methodName) {
        Wrapper<UserLinkEntity> last = null;
        for (InvocationOnMock call : mockingDetails(userLinkMapper).getInvocations()) {
            if (!methodName.equals(call.getMethod().getName()) || call.getArguments().length == 0) {
                continue;
            }
            if (call.getArgument(0) instanceof Wrapper) {
                last = (Wrapper<UserLinkEntity>) call.getArgument(0);
            } else if (call.getArguments().length > 1 && call.getArgument(1) instanceof Wrapper) {
                // selectPage(page, wrapper)：条件在第二个参数上
                last = (Wrapper<UserLinkEntity>) call.getArgument(1);
            }
        }
        return last;
    }
}
