package com.nexusiam.sso.federation.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableFieldInfo;
import com.baomidou.mybatisplus.core.metadata.TableInfo;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.device.DeviceService;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.PasswordService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.meta.IamFieldCatalog;
import com.nexusiam.sso.federation.dto.UpstreamIdpSaveRequest;
import com.nexusiam.sso.federation.entity.UpstreamIdpEntity;
import com.nexusiam.sso.federation.mapper.UpstreamIdpMapper;
import com.nexusiam.sso.federation.provider.FederationCache;
import com.nexusiam.sso.federation.provider.ProviderAdapter;
import com.nexusiam.sso.federation.provider.ProviderRegistry;
import com.nexusiam.sso.federation.provider.ProviderUserInfo;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.UserLinkMapper;
import com.nexusiam.sync.service.SourceConfigSecrets;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 管理员收窄「可信邮箱域」之后，{@code AUTO_BY_EMAIL} 是否仍信任该域（纯 Mockito，无 Spring/DB/Redis）。
 *
 * <p>缺陷形态：{@code UpstreamIdpService.update} 算出了新的 {@code trustedEmailDomains}、
 * 写进了 {@code next}、也写进了审计明细，唯独逐列 SET 的 wrapper 里缺少这一列。
 * 于是保存返回 200、审计里记的是收窄后的白名单，库里却仍是旧的那一串——
 * {@code FederationLoginService.matchByVerifiedEmail} 继续把那个域下<b>未验证</b>的邮箱
 * 关联到同名本地账号上，任何能在上游那个域注册邮箱的人都能接管它，而管理员从界面上看不出收窄未生效。</p>
 *
 * <p>因此这里不只断言「SET 里有这一列」：把捕获到的 SET 子句真正应用到一份存量行上
 * （模拟数据库执行这条 UPDATE），再把<b>落库后的那一行</b>交给运行期的邮箱匹配去判。
 * 缺少任何一半，测试都可能在缺陷仍存在时通过——只查 SET 会漏掉运行期口径分叉，
 * 只查运行期会漏掉「值根本没写进去」。</p>
 *
 * <p>{@code matchByVerifiedEmail} 是 private，只能反射调用（本仓 src/test 里 {@code setAccessible}
 * 是既有做法，见 {@code SecurityConfigUserInfoTest}）。它是 {@code AUTO_BY_EMAIL} 分支唯一的入口，
 * 构造成本远低于复刻一整条上游回调报文。</p>
 */
class UpstreamIdpTrustedDomainNarrowingTest {

    private static final Long TENANT = 7L;
    private static final Long IDP_ID = 31L;
    private static final Long LOCAL_USER_ID = 500L;
    private static final String TYPE = "OIDC";
    /** 被管理员从白名单里删掉的那个域（带 {@code .} 前缀＝连子域一起信任）。 */
    private static final String REMOVED_DOMAIN = ".partner.com";
    private static final String KEPT_DOMAIN = "corp.example";
    private static final String EMAIL_OF_REMOVED_DOMAIN = "alice@partner.com";
    private static final String EMAIL_OF_KEPT_DOMAIN = "alice@corp.example";

    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private UpstreamIdpMapper idpMapper;
    private UserDirectoryPort userDirectory;
    private UpstreamIdpService idpService;
    private FederationLoginService loginService;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UpstreamIdpEntity.class);
    }

    @BeforeEach
    void setUp() {
        idpMapper = mock(UpstreamIdpMapper.class);
        SourceConfigSecrets secrets = mock(SourceConfigSecrets.class);
        ProviderAdapter adapter = mock(ProviderAdapter.class);
        when(adapter.type()).thenReturn(TYPE);
        when(adapter.catalog()).thenReturn(ProviderCatalogVO.builder().type(TYPE).fields(List.of()).build());
        ProviderRegistry providerRegistry = mock(ProviderRegistry.class);
        when(providerRegistry.require(TYPE)).thenReturn(adapter);

        idpService = new UpstreamIdpService(idpMapper, mock(UserLinkMapper.class), mock(IdSourceMapper.class),
                providerRegistry, secrets, mock(FederationCache.class), mock(AuditService.class),
                mock(TenantResolver.class), mock(OrgService.class), mock(RoleService.class),
                mock(IamFieldCatalog.class));
        when(secrets.mergeSecrets(any(), any())).thenAnswer(call -> call.getArgument(0));
        when(secrets.encryptTree(eq(TENANT), any())).thenAnswer(call -> call.getArgument(1));
        when(idpMapper.selectCount(any())).thenReturn(0L);

        userDirectory = mock(UserDirectoryPort.class);
        loginService = new FederationLoginService(idpService, mock(UserLinkService.class),
                mock(FederationStateService.class), mock(FederationRedirectGuard.class), providerRegistry,
                mock(TenantResolver.class), userDirectory, mock(UserService.class), mock(OrgService.class),
                mock(PasswordService.class), mock(DeviceService.class), mock(LoginOrchestrator.class),
                mock(AuthorizationQueryPort.class), mock(AuditService.class),
                mock(IdentityEventPublisher.class), mock(FederationAnonymousRateLimiter.class));
        // 两个邮箱都对应同一个本地账号：能不能关联上，差别只在「可信域」这一项
        when(userDirectory.findByEmail(TENANT, EMAIL_OF_REMOVED_DOMAIN)).thenReturn(Optional.of(localUser()));
        when(userDirectory.findByEmail(TENANT, EMAIL_OF_KEPT_DOMAIN)).thenReturn(Optional.of(localUser()));
    }

    @Test
    @DisplayName("删掉 .partner.com 后保存：落库的行不再信任该域下未验证的邮箱，连本地账号都不去查")
    void narrowingTheWhitelistStopsTrustingTheRemovedDomain() throws Exception {
        givenStored(storedRow());

        Map<String, Object> sets = updateAndCaptureSets(request(List.of(KEPT_DOMAIN)));

        assertEquals(KEPT_DOMAIN, sets.get("trusted_email_domains"),
                "收窄后的白名单必须真的进入 SET 子句；审计记了新值而库里没变，正是这个缺陷的形状");
        assertNull(matchByVerifiedEmail(persistedRow(sets), unverified(EMAIL_OF_REMOVED_DOMAIN)),
                "落库后 .partner.com 已不在白名单里，未验证邮箱不得再自动关联到本地账号");
        verify(userDirectory, never()).findByEmail(any(), any());
    }

    @Test
    @DisplayName("判据反证：白名单还没收窄时，同一个未验证邮箱确实会被关联到本地账号")
    void theUnnarrowedRowStillLinksTheUnverifiedEmail() throws Exception {
        assertEquals(LOCAL_USER_ID, matchByVerifiedEmail(storedRow(), unverified(EMAIL_OF_REMOVED_DOMAIN)),
                "没有这一条，上面那个 null 可能只是「运行期根本不信任任何域」，测试什么也没证明");
        verify(userDirectory).findByEmail(TENANT, EMAIL_OF_REMOVED_DOMAIN);
    }

    @Test
    @DisplayName("整份白名单删空：SET NULL 落库，剩下的那个域也不再被信任")
    void clearingTheWhitelistStopsTrustingEveryDomain() throws Exception {
        givenStored(storedRow());

        Map<String, Object> sets = updateAndCaptureSets(request(null));

        assertTrue(sets.containsKey("trusted_email_domains"), "清空也必须发出一条 SET，否则旧白名单永远留在库里");
        assertNull(sets.get("trusted_email_domains"));
        assertNull(matchByVerifiedEmail(persistedRow(sets), unverified(EMAIL_OF_KEPT_DOMAIN)));
        verify(userDirectory, never()).findByEmail(any(), any());
    }

    @Test
    @DisplayName("收窄是精确的：保留的域仍信任未验证邮箱，不是整体关闭自动关联")
    void theKeptDomainStillTrustsUnverifiedEmails() throws Exception {
        givenStored(storedRow());

        Map<String, Object> sets = updateAndCaptureSets(request(List.of(KEPT_DOMAIN)));

        assertEquals(LOCAL_USER_ID, matchByVerifiedEmail(persistedRow(sets), unverified(EMAIL_OF_KEPT_DOMAIN)));
    }

    @Test
    @DisplayName("上游已断言邮箱验证过：与可信域无关，收窄之后仍关联")
    void aVerifiedEmailIsStillLinkedAfterNarrowing() throws Exception {
        givenStored(storedRow());

        Map<String, Object> sets = updateAndCaptureSets(request(List.of(KEPT_DOMAIN)));
        ProviderUserInfo verified = ProviderUserInfo.builder()
                .externalId("up-1")
                .email(EMAIL_OF_REMOVED_DOMAIN)
                .emailVerified(true)
                .build();

        assertEquals(LOCAL_USER_ID, matchByVerifiedEmail(persistedRow(sets), verified));
    }

    // ============================== 桩与断言辅助 ==============================

    private void givenStored(UpstreamIdpEntity stored) {
        when(idpMapper.selectOne(any())).thenReturn(stored);
    }

    /** 库里现存的上游：AUTO_BY_EMAIL + 两个可信域，其中一个即将被管理员删掉。 */
    private static UpstreamIdpEntity storedRow() {
        return UpstreamIdpEntity.builder()
                .id(IDP_ID)
                .tenantId(TENANT)
                .code("corp-oidc")
                .name("公司 OIDC")
                .type(TYPE)
                .config("{}")
                .accountLinkPolicy(UpstreamIdpService.POLICY_AUTO_BY_EMAIL)
                .autoProvision(0)
                .trustedEmailDomains(REMOVED_DOMAIN + "," + KEPT_DOMAIN)
                .jitEnabled(0)
                .showOnLoginPage(1)
                .sortNo(0)
                .status("ACTIVE")
                .build();
    }

    private static UpstreamIdpSaveRequest request(List<String> trustedEmailDomains) {
        UpstreamIdpSaveRequest request = new UpstreamIdpSaveRequest();
        request.setCode("corp-oidc");
        request.setName("公司 OIDC");
        request.setType(TYPE);
        request.setConfig(Map.of());
        request.setAccountLinkPolicy(UpstreamIdpService.POLICY_AUTO_BY_EMAIL);
        request.setTrustedEmailDomains(trustedEmailDomains);
        return request;
    }

    private static ProviderUserInfo unverified(String email) {
        return ProviderUserInfo.builder().externalId("up-1").email(email).emailVerified(false).build();
    }

    private static UserPrincipal localUser() {
        return UserPrincipal.builder()
                .id(LOCAL_USER_ID)
                .tenantId(TENANT)
                .username("alice")
                .principalType(UserPrincipal.TYPE_USER)
                .status("ACTIVE")
                .build();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> updateAndCaptureSets(UpstreamIdpSaveRequest request) {
        idpService.update(TENANT, IDP_ID, request);
        ArgumentCaptor<Wrapper<UpstreamIdpEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(idpMapper).update(any(), captor.capture());
        LambdaUpdateWrapper<UpstreamIdpEntity> wrapper =
                (LambdaUpdateWrapper<UpstreamIdpEntity>) captor.getValue();
        Map<String, Object> sets = new LinkedHashMap<>();
        for (Matcher matcher = ASSIGNMENT.matcher(wrapper.getSqlSet()); matcher.find(); ) {
            sets.put(matcher.group(1), wrapper.getParamNameValuePairs().get(matcher.group(2)));
        }
        return sets;
    }

    /**
     * 把 SET 子句应用到一份存量行上，得到「这条 UPDATE 执行之后库里的那一行」。
     *
     * <p>刻意只应用真的出现在 SET 里的列：漏掉的那一列会保持旧值，与数据库的行为一致。
     * 直接构造一个「理想中的新行」会让缺陷在测试里看不见。</p>
     */
    private static UpstreamIdpEntity persistedRow(Map<String, Object> sets) throws Exception {
        UpstreamIdpEntity row = storedRow();
        TableInfo tableInfo = TableInfoHelper.getTableInfo(UpstreamIdpEntity.class);
        for (TableFieldInfo field : tableInfo.getFieldList()) {
            if (!sets.containsKey(field.getColumn())) {
                continue;
            }
            Field declared = UpstreamIdpEntity.class.getDeclaredField(field.getProperty());
            declared.setAccessible(true);
            declared.set(row, sets.get(field.getColumn()));
        }
        return row;
    }

    private Long matchByVerifiedEmail(UpstreamIdpEntity idp, ProviderUserInfo info) throws Exception {
        Method method = FederationLoginService.class.getDeclaredMethod("matchByVerifiedEmail",
                long.class, UpstreamIdpEntity.class, ProviderUserInfo.class);
        method.setAccessible(true);
        return (Long) method.invoke(loginService, TENANT, idp, info);
    }
}