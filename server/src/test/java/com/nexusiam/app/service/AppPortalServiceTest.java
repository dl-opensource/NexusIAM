package com.nexusiam.app.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.vo.AppPortalItemVO;
import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.sso.saml.SamlIdpEndpoints;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 「我的应用」门户的取数口径与入口地址推导。
 *
 * <p>门户上出现的每个入口都必须可访问：过滤条件（归属租户 / 启用 / 门户可见）与
 * {@link AppAccessGuard} 的判定缺少任何一项，用户就会看到一个访问必然被拒的应用。</p>
 */
class AppPortalServiceTest {

    private static final long HOME = 7L;
    private static final long ACTING = 42L;
    private static final long USER_ID = 9L;

    private final AppMapper appMapper = mock(AppMapper.class);
    private final AppAccessGuard accessGuard = mock(AppAccessGuard.class);
    private final SamlIdpEndpoints samlIdpEndpoints = mock(SamlIdpEndpoints.class);
    private final AppPortalService service = new AppPortalService(appMapper, accessGuard, samlIdpEndpoints);

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, AppEntity.class);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("切换租户期间仍按归属租户取数：门户是自助视图，不是管理清单")
    @SuppressWarnings("unchecked")
    void queriesHomeTenantNotActingTenant() {
        login();
        when(appMapper.selectList(any())).thenReturn(List.of());

        service.mine("10.0.0.1");

        ArgumentCaptor<LambdaQueryWrapper<AppEntity>> captor = ArgumentCaptor.forClass(LambdaQueryWrapper.class);
        verify(appMapper).selectList(captor.capture());
        LambdaQueryWrapper<AppEntity> wrapper = captor.getValue();
        // paramNameValuePairs 是懒填充的，先取一次 SQL 才有参数可读
        String sql = wrapper.getTargetSql();
        assertTrue(sql.contains("tenant_id"), "必须带租户条件，否则门户会跨租户列应用");
        assertTrue(sql.contains("status"), "必须只列启用的应用");
        assertTrue(sql.contains("visible_in_portal"), "必须尊重管理员的门户可见开关");
        assertTrue(wrapper.getParamNameValuePairs().containsValue(HOME), "租户条件必须是归属租户 " + HOME);
        assertFalse(wrapper.getParamNameValuePairs().containsValue(ACTING), "不能按生效租户 " + ACTING + " 取数");
    }

    @Test
    @DisplayName("判定不通过的应用不出现在面板上：可见但不可访问比不显示更差")
    void deniedAppsAreFilteredOut() {
        login();
        AppEntity allowed = app(1L, "wiki", "OIDC", null);
        AppEntity denied = app(2L, "finance", "OIDC", null);
        when(appMapper.selectList(any())).thenReturn(List.of(allowed, denied));
        allow(1L);
        when(accessGuard.check(eq(HOME), eq(2L), eq("finance"), any(), any(), any(), eq(AppAccessGuard.PEP_PORTAL)))
                .thenReturn(new AppAccessGuard.Verdict(false, ErrorCode.FORBIDDEN, "未被授权访问该应用"));

        List<AppPortalItemVO> items = service.mine(null);

        assertEquals(1, items.size());
        assertEquals("wiki", items.get(0).getCode());
    }

    @Test
    @DisplayName("判定用的是 PORTAL 入口标识：审计与排障要能分清是门户还是协议端点发起的")
    void verdictUsesPortalPepSource() {
        login();
        when(appMapper.selectList(any())).thenReturn(List.of(app(1L, "wiki", "OIDC", null)));
        allow(1L);

        service.mine("10.0.0.1");

        verify(accessGuard).check(eq(HOME), eq(1L), eq("wiki"), any(), any(),
                eq("10.0.0.1"), eq(AppAccessGuard.PEP_PORTAL));
    }

    @Test
    @DisplayName("SAML + IdP 发起：入口地址由 IAM 的 initiate 端点给出")
    void samlIdpInitiatedUsesSsoInitiateUrl() {
        login();
        AppEntity saml = app(1L, "legacy", "SAML2", "IDP");
        when(appMapper.selectList(any())).thenReturn(List.of(saml));
        allow(1L);
        when(samlIdpEndpoints.ssoInitiateUrl("default", "legacy")).thenReturn("https://iam.example.com/t/default/sso/initiate/legacy");

        AppPortalItemVO item = service.mine(null).get(0);

        assertEquals(AppPortalService.LAUNCH_IDP_INITIATED, item.getLaunchKind());
        assertEquals("https://iam.example.com/t/default/sso/initiate/legacy", item.getLaunchUrl());
    }

    @Test
    @DisplayName("sso_initiation=BOTH 也算支持 IdP 发起，大小写与空白不影响判定")
    void bothInitiationWithPaddingStillIdpInitiated() {
        login();
        AppEntity saml = app(1L, "legacy", "SAML2", " both ");
        when(appMapper.selectList(any())).thenReturn(List.of(saml));
        allow(1L);
        when(samlIdpEndpoints.ssoInitiateUrl(anyString(), anyString())).thenReturn("https://iam.example.com/initiate");

        assertEquals(AppPortalService.LAUNCH_IDP_INITIATED, service.mine(null).get(0).getLaunchKind());
    }

    @Test
    @DisplayName("SAML 但只允许 SP 发起：不得代为签发断言，回落为打开主页")
    void samlSpOnlyFallsBackToHomeUrl() {
        login();
        AppEntity saml = app(1L, "legacy", "SAML2", "SP");
        saml.setHomeUrl("https://legacy.example.com");
        when(appMapper.selectList(any())).thenReturn(List.of(saml));
        allow(1L);

        AppPortalItemVO item = service.mine(null).get(0);

        assertEquals(AppPortalService.LAUNCH_HOME_URL, item.getLaunchKind());
        assertEquals("https://legacy.example.com", item.getLaunchUrl());
    }

    @Test
    @DisplayName("OIDC 一律打开主页：授权码流程按规范必须由 RP 带 redirect_uri 起跳")
    void oidcNeverUsesIdpInitiated() {
        login();
        AppEntity oidc = app(1L, "wiki", "OIDC", "IDP");
        oidc.setHomeUrl("  https://wiki.example.com  ");
        when(appMapper.selectList(any())).thenReturn(List.of(oidc));
        allow(1L);

        AppPortalItemVO item = service.mine(null).get(0);

        assertEquals(AppPortalService.LAUNCH_HOME_URL, item.getLaunchKind());
        assertEquals("https://wiki.example.com", item.getLaunchUrl());
    }

    @Test
    @DisplayName("主页留空时 launchUrl 为 null：门户只能展示不能跳转，前端据此禁用按钮")
    void blankHomeUrlYieldsNullLaunchUrl() {
        login();
        AppEntity oidc = app(1L, "wiki", "OIDC", null);
        oidc.setHomeUrl("   ");
        when(appMapper.selectList(any())).thenReturn(List.of(oidc));
        allow(1L);

        AppPortalItemVO item = service.mine(null).get(0);

        assertEquals(AppPortalService.LAUNCH_HOME_URL, item.getLaunchKind());
        assertNull(item.getLaunchUrl());
    }

    @Test
    @DisplayName("门户 VO 不带 clientId：自助视图不是应用配置清单")
    void portalItemCarriesNoClientCredentials() {
        login();
        AppEntity oidc = app(1L, "wiki", "OIDC", null);
        oidc.setClientId("wiki-client-id");
        when(appMapper.selectList(any())).thenReturn(List.of(oidc));
        allow(1L);

        AppPortalItemVO item = service.mine(null).get(0);

        assertEquals("wiki", item.getCode());
        assertEquals("OIDC", item.getProtocol());
        for (java.lang.reflect.Field field : AppPortalItemVO.class.getDeclaredFields()) {
            assertFalse(field.getName().toLowerCase().contains("client"),
                    "门户 VO 不能出现客户端凭据字段：" + field.getName());
            assertFalse(field.getName().toLowerCase().contains("secret"),
                    "门户 VO 不能出现密钥字段：" + field.getName());
        }
    }

    // Verdict.allow() / deny() 是 authz.support 包内可见的工厂，跨包只能用公开的规范构造器
    private void allow(long appId) {
        when(accessGuard.check(anyLong(), eq(appId), anyString(), any(), any(), any(), anyString()))
                .thenReturn(new AppAccessGuard.Verdict(true, null, null));
    }

    private AppEntity app(long id, String code, String protocol, String ssoInitiation) {
        return AppEntity.builder()
                .id(id)
                .tenantId(HOME)
                .code(code)
                .name(code + " 应用")
                .protocol(protocol)
                .ssoInitiation(ssoInitiation)
                .authorizationMode("EXPLICIT")
                .status(AppService.STATUS_ACTIVE)
                .visibleInPortal(1)
                .sortNo(0)
                .build();
    }

    private void login() {
        UserPrincipal principal = UserPrincipal.builder()
                .id(USER_ID)
                .tenantId(HOME)
                .tenantCode("default")
                .username("alice")
                .status("ACTIVE")
                .principalType(UserPrincipal.TYPE_USER)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(HOME)
                .actingTenantId(ACTING)
                .actingTenantCode("acme")
                .userId(USER_ID)
                .build());
    }
}