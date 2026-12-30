package com.nexusiam.sso.federation.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.AbstractWrapper;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.meta.IamFieldCatalog;
import com.nexusiam.sso.federation.entity.UpstreamIdpEntity;
import com.nexusiam.sso.federation.mapper.UpstreamIdpMapper;
import com.nexusiam.sso.federation.provider.FederationCache;
import com.nexusiam.sso.federation.provider.ProviderRegistry;
import com.nexusiam.sync.entity.UserLinkEntity;
import com.nexusiam.sync.mapper.UserLinkMapper;
import com.nexusiam.sync.service.SourceConfigSecrets;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 改类型与删除的护栏：计数必须只数上游那一侧的关联（纯 Mockito，无 Spring / 无 DB）。
 *
 * <p>{@code provider_id} 是多态列——同步链路写的行里同一个数值指向 {@code nxi_id_source}，
 * 而两张表各自自增，数值一定会撞。少带 {@code provider_kind} 的计数于是把两张表的行混在一起数，
 * 两个方向都会错：</p>
 * <ul>
 *   <li><b>误拦</b>：未被使用的上游因身份源表存在同号绑定而无法变更类型；</li>
 *   <li><b>误放</b>（要紧的那个）：该上游真有人登进来过，但计到的那条同号同步行被逻辑删除/状态条件挡掉，
 *       护栏数出 0 就放行改类型——历史 {@code open_id} 按新类型语义重新解读，
 *       同一个人第二次登录 JIT 再建一个号，两套身份两套角色，旧的那套还挂在列表里看着正常。</li>
 * </ul>
 *
 * <p>因此这里既断言放行/拦截的结论，也断言那条计数 SQL 里真的带了 {@code provider_kind} 与
 * {@code tenant_id}：只断言 Java 层结论无法确认条件真的进了 SQL。</p>
 */
class UpstreamIdpTypeChangeGuardTest {

    private static final Long TENANT = 7L;
    private static final Long IDP_ID = 5L;

    private UserLinkMapper userLinkMapper;
    private UpstreamIdpService service;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UserLinkEntity.class);
        TableInfoHelper.initTableInfo(assistant, UpstreamIdpEntity.class);
    }

    @BeforeEach
    void setUp() {
        userLinkMapper = mock(UserLinkMapper.class);
        service = new UpstreamIdpService(mock(UpstreamIdpMapper.class), userLinkMapper,
                mock(com.nexusiam.sync.mapper.IdSourceMapper.class), mock(ProviderRegistry.class),
                mock(SourceConfigSecrets.class), mock(FederationCache.class), mock(AuditService.class),
                mock(TenantResolver.class), mock(OrgService.class), mock(RoleService.class),
                mock(IamFieldCatalog.class));
    }

    // ================================================================== 拦截与放行

    @Test
    @DisplayName("类型没变：一条 SQL 都不发，日常编辑不该被护栏打扰")
    void sameTypeSkipsTheCountQueryEntirely() {
        guard(existing("OIDC"), "OIDC");

        verify(userLinkMapper, never()).selectCount(any());
    }

    @Test
    @DisplayName("类型大小写不同视为没变：库里的列值与适配器声明的写法不必一字不差")
    void caseInsensitiveTypeComparisonDoesNotCount() {
        guard(existing("OIDC"), "oidc");

        verify(userLinkMapper, never()).selectCount(any());
    }

    @Test
    @DisplayName("已有账号关联时改类型：拒，且报错里带上条数、旧类型、新类型与替代做法")
    void typeChangeWithExistingLinksIsRejected() {
        when(userLinkMapper.selectCount(any())).thenReturn(3L);

        BizException ex = assertThrows(BizException.class, () -> guard(existing("OIDC"), "DINGTALK"));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED.getCode(), ex.getCode());
        for (String must : List.of("3", "OIDC", "DINGTALK", "新建")) {
            assertTrue(ex.getMessage().contains(must), "缺少「" + must + "」: " + ex.getMessage());
        }
    }

    @Test
    @DisplayName("还没有人登进来过：允许改类型，护栏不该把配置锁死")
    void typeChangeWithoutLinksIsAllowed() {
        when(userLinkMapper.selectCount(any())).thenReturn(0L);

        assertDoesNotThrow(() -> guard(existing("OIDC"), "DINGTALK"));
    }

    @Test
    @DisplayName("历史行 kind 为空也仍数不到：那种行既不属于上游也不该拦住编辑")
    void countOfZeroFromAForeignRowDoesNotBlock() {
        // 这里模拟「同租户里有个同号的身份源绑定」：谓词带上 kind 之后，本上游的计数就是 0
        when(userLinkMapper.selectCount(any())).thenReturn(0L);

        assertDoesNotThrow(() -> guard(existing("WECHAT"), "DINGTALK"));
        assertCountIsScopedToUpstreamSide();
    }

    // ================================================================== 计数谓词

    @Test
    @DisplayName("计数谓词同时限定 tenant_id 与 provider_kind：缺一个都会计入其他租户的行")
    void countQueryIsScopedToTenantAndKind() {
        when(userLinkMapper.selectCount(any())).thenReturn(1L);

        assertThrows(BizException.class, () -> guard(existing("OIDC"), "SAML"));

        assertCountIsScopedToUpstreamSide();
    }

    @Test
    @DisplayName("删除用的也是同一个计数：两道护栏不应各写一份谓词")
    void deleteGuardSharesTheSameCounter() {
        when(userLinkMapper.selectCount(any())).thenReturn(2L);

        // 不去跑完整的 delete()：它在 requireOwned 那一步就需要更多桩，
        // 而本用例要证的只是「两条护栏用的是同一个 linkCounts，因而谓词只有一份」
        Map<Long, Long> counts = ReflectionTestUtils.invokeMethod(service, "linkCounts", TENANT, List.of(IDP_ID));

        assertEquals(Long.valueOf(2L), counts.get(IDP_ID));
        assertCountIsScopedToUpstreamSide();
    }

    // ================================================================== 辅助

    private void guard(UpstreamIdpEntity existing, String newType) {
        ReflectionTestUtils.invokeMethod(service, "guardTypeChange", TENANT, existing, newType);
    }

    private static UpstreamIdpEntity existing(String type) {
        return UpstreamIdpEntity.builder()
                .id(IDP_ID)
                .tenantId(TENANT)
                .code("corp")
                .type(type)
                .build();
    }

    /**
     * 那条计数 SQL 必须固定本租户与上游那一侧的 kind。
     *
     * <p>{@code getSqlSegment()} 要先调一次：MyBatis-Plus 把 {@code formatParam} 装在
     * {@code SqlSegment} 的 lambda 里，渲染时才会把值放进 {@code paramNameValuePairs}。</p>
     */
    private void assertCountIsScopedToUpstreamSide() {
        ArgumentCaptor<Wrapper<UserLinkEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(userLinkMapper).selectCount(captor.capture());
        AbstractWrapper<?, ?, ?> wrapper = (AbstractWrapper<?, ?, ?>) captor.getValue();
        String sql = wrapper.getSqlSegment();

        assertTrue(sql.contains("tenant_id"), sql);
        assertTrue(sql.contains("provider_kind"), sql);
        assertTrue(sql.contains("provider_id"), sql);
        assertTrue(wrapper.getParamNameValuePairs().containsValue(UserLinkEntity.KIND_UPSTREAM_IDP),
                "kind 的列名在 SQL 里，但绑定的值才决定计入哪一侧的行: "
                        + wrapper.getParamNameValuePairs());
        assertTrue(!wrapper.getParamNameValuePairs().containsValue(UserLinkEntity.KIND_ID_SOURCE),
                "数成同步行等于没有护栏: " + wrapper.getParamNameValuePairs());
    }
}
