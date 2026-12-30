package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import com.nexusiam.sso.federation.controller.FederationLoginController;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;

import java.lang.reflect.Method;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 上游 SAML（本平台作为 SP）的端点推导。
 *
 * <p>这三个地址是<b>字符串精确匹配</b>的标识：SP 元数据里发布的、AuthnRequest 里发的、
 * 断言 Audience 与 Recipient 里比对的必须是同一个值，一旦有两处各自推导，
 * 表现是「上游登录成功但断言被拒」，错误信息只有 {@code Invalid audience}。</p>
 *
 * <p>最后一个用例锁住：推导出来的路径与控制器上注册的路径必须逐字相同。
 * 这两处分属不同包，改坏时不会有编译错误，只会在对接时变成一个 404。</p>
 */
class SamlUpstreamEndpointsTest {

    // 带租户段的形状：code 只在租户内唯一，ACS 与 entityID 必须把租户包进去才能对断言归属判别
    private static final String ACS = "https://auth.example.com/sso/upstream/acme/corp-saml/callback";

    @Test
    @DisplayName("SP entityID 就是把 /callback 换成 /saml，同一父路径下编码只出现一次")
    void spEntityIdReplacesCallbackSegment() {
        assertEquals("https://auth.example.com/sso/upstream/acme/corp-saml/saml",
                SamlUpstreamEndpoints.spEntityId(ACS));
    }

    @Test
    @DisplayName("entityID 与 ACS 互为逆运算：管理员取用任一个都不会与另一个不一致")
    void entityIdAndAcsAreInverse() {
        String entityId = SamlUpstreamEndpoints.spEntityId(ACS);

        assertEquals(ACS, SamlUpstreamEndpoints.acsFromEntityId(entityId));
        assertEquals(entityId, SamlUpstreamEndpoints.spEntityId(SamlUpstreamEndpoints.acsFromEntityId(entityId)));
    }

    @Test
    @DisplayName("元数据地址挂在 entityID 之下，而不是另起一段")
    void metadataUrlHangsUnderEntityId() {
        String entityId = SamlUpstreamEndpoints.spEntityId(ACS);

        assertEquals(entityId + "/metadata", SamlUpstreamEndpoints.metadataUrl(ACS));
        assertEquals(SamlUpstreamEndpoints.METADATA_SUFFIX,
                SamlUpstreamEndpoints.metadataUrl(ACS).substring(entityId.length()));
    }

    @Test
    @DisplayName("末尾斜杠与首尾空白不影响结果：entityID 是精确匹配的，不能让一个斜杠毁掉对接")
    void trailingSlashAndWhitespaceAreTolerated() {
        String expected = SamlUpstreamEndpoints.spEntityId(ACS);

        assertEquals(expected, SamlUpstreamEndpoints.spEntityId(ACS + "/"));
        assertEquals(expected, SamlUpstreamEndpoints.spEntityId(ACS + "//"));
        assertEquals(expected, SamlUpstreamEndpoints.spEntityId("  " + ACS + "  "));
        assertEquals(expected, SamlUpstreamEndpoints.spEntityId(ACS + "/ "));
    }

    @Test
    @DisplayName("不以 /callback 结尾的地址不能推导：立即报错优于发布一个不匹配的 entityID")
    void acsWithoutCallbackSuffixIsRejected() {
        BizException error = assertThrows(BizException.class,
                () -> SamlUpstreamEndpoints.spEntityId("https://auth.example.com/sso/upstream/acme/corp-saml"));

        assertTrue(error.getMessage().contains(SamlUpstreamEndpoints.ACS_SUFFIX), error.getMessage());
        assertTrue(error.getMessage().contains("corp-saml"),
                "要把当前值带出来，管理员才知道自己填的是哪一条：" + error.getMessage());
    }

    @Test
    @DisplayName("只有后缀没有路径时同样拒：否则推出一个空 entityID，上游会导入一条没有任何信息的 SP")
    void bareSuffixIsRejected() {
        assertThrows(BizException.class, () -> SamlUpstreamEndpoints.spEntityId(SamlUpstreamEndpoints.ACS_SUFFIX));
    }

    @Test
    @DisplayName("空值与 null 报的是「缺少断言消费地址」，不是空指针")
    void blankAcsIsRejectedWithReadableMessage() {
        for (String value : new String[]{null, "", "   "}) {
            BizException error = assertThrows(BizException.class, () -> SamlUpstreamEndpoints.spEntityId(value));
            assertTrue(error.getMessage().contains("缺少断言消费地址"), String.valueOf(value) + " -> " + error.getMessage());
        }
    }

    @Test
    @DisplayName("拿 ACS 当 entityID 反解（两处填同一个值是最常见的录入错误）：当场指出该填哪个")
    void entityIdMustEndWithSamlSegment() {
        BizException error = assertThrows(BizException.class, () -> SamlUpstreamEndpoints.acsFromEntityId(ACS));

        assertTrue(error.getMessage().contains("不是本平台发布的 SP entityID"), error.getMessage());
        assertTrue(error.getMessage().contains(SamlUpstreamEndpoints.SP_SEGMENT), error.getMessage());
    }

    // ================================================================== 与控制器路径对齐

    @Test
    @DisplayName("推导出的路径与控制器注册的路径逐字相同：这两处一旦漂掉，只会表现为对接当天 404")
    void derivedPathsMatchControllerMappings() {
        String base = controllerBasePath();
        List<String> posts = new ArrayList<>();
        List<String> gets = new ArrayList<>();
        for (Method method : FederationLoginController.class.getDeclaredMethods()) {
            PostMapping post = method.getAnnotation(PostMapping.class);
            if (post != null) {
                for (String path : aliases(post.path(), post.value())) {
                    posts.add(base + path);
                }
            }
            GetMapping get = method.getAnnotation(GetMapping.class);
            if (get != null) {
                for (String path : aliases(get.path(), get.value())) {
                    gets.add(base + path);
                }
            }
        }

        String acsPath = base + "/{tenantCode}/{code}" + SamlUpstreamEndpoints.ACS_SUFFIX;
        String metadataPath = base + "/{tenantCode}/{code}" + SamlUpstreamEndpoints.SP_SEGMENT
                + SamlUpstreamEndpoints.METADATA_SUFFIX;

        assertTrue(posts.contains(acsPath),
                "SAML 的 HTTP-POST 绑定就是浏览器自动提交表单，ACS 必须是 POST 端点，"
                        + "而且必须带租户段（code 只在租户内唯一）。这一族地址形如 "
                        + metadataPath + "：" + posts);
        assertTrue(gets.contains(metadataPath),
                "SP 元数据地址要出现在 AuthnRequest 之外、由上游自动拉取，路径漂一点就是 404：" + gets);
    }

    @Test
    @DisplayName("acs() 推导出的实例地址与控制器模板逐字对应：租户段不能只在模板里存在")
    void acsInstancePathMatchesTheTemplate() {
        String template = controllerBasePath() + "/{tenantCode}/{code}" + SamlUpstreamEndpoints.ACS_SUFFIX;

        String derived = URI.create(SamlUpstreamEndpoints.acs("https://auth.example.com", "acme", "corp-saml"))
                .getPath();

        assertEquals(template.replace("{tenantCode}", "acme").replace("{code}", "corp-saml"), derived,
                "这里的不一致会直接变成对接当天的 404：上游提交的断言落在模板上，"
                        + "而本平台校验的 Destination 是从 acs() 推导的");
    }

    @Test
    @DisplayName("基路径与 IdP 侧端点互不占用：同一部署里两个角色各自有独立的命名空间")
    void basePathDoesNotCollideWithIdpSide() {
        String base = controllerBasePath();
        // 本平台当 IdP 时发布的端点全部落在 /saml2 前缀下
        String idpPrefix = SamlConstants.PATH_SSO.substring(0, SamlConstants.PATH_SSO.lastIndexOf('/'));

        assertEquals("/sso/upstream", base);
        assertFalse(base.startsWith(idpPrefix), "上游（SP 角色）的回调不能落在 IdP 前缀下：" + base);
        assertFalse(idpPrefix.startsWith(base), "两个角色的命名空间一旦包含，路由就会凭顺序决定谁能收到断言");
    }

    /**
     * 控制器上的基路径，形如 {@code /sso/upstream}。
     *
     * <p>Spring 的 {@code path} 与 {@code value} 是 {@code @AliasFor} 别名，只在合并注解里
     * 互相解析；直接拿原始注解读时，写了一个另一个就是空数组，因此两个都要试。</p>
     */
    private static String controllerBasePath() {
        RequestMapping mapping = FederationLoginController.class.getAnnotation(RequestMapping.class);
        String[] paths = aliases(mapping.path(), mapping.value());
        assertEquals(1, paths.length, "联邦登录控制器应当只挂一个基路径：" + List.of(paths));
        return paths[0];
    }

    private static String[] aliases(String[] path, String[] value) {
        return path.length > 0 ? path : value;
    }
}
