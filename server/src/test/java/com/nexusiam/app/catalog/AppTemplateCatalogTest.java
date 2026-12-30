package com.nexusiam.app.catalog;

import com.nexusiam.app.catalog.AppTemplateCatalog.AppTemplate;
import com.nexusiam.app.catalog.AppTemplateCatalog.Archetype;
import com.nexusiam.app.support.AppProtocol;
import com.nexusiam.app.vo.AppTemplateCatalogVO;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 模板目录的取值必须全部在后端受理范围内。
 *
 * <p>目录对管理员的承诺是「选择即可用」，该承诺唯一的兑现方式是目录里的每个字面量
 * 都落在 {@code OidcClientRegistrar} / {@code AppProtocol} 的受理范围内。取值错误表现为
 * 管理员按模板填写后保存收到 400，或保存成功但登录无法完成。
 * 因此这里逐条断言那些可能静默漂移的约定。</p>
 */
class AppTemplateCatalogTest {

    /** RFC 6749 §3.3 的 scope 字符集，与 SAS 的 RegisteredClient.Builder.validateScopes 一致。 */
    private static final Pattern SCOPE_PATTERN = Pattern.compile("[\\x21\\x23-\\x5B\\x5D-\\x7E]+");

    @Test
    @DisplayName("每条模板都指向一个存在的接入形态：悬空引用会使预填静默变成空白表单")
    void everyTemplateResolvesItsArchetype() {
        for (AppTemplate template : AppTemplateCatalog.templates()) {
            assertNotNull(AppTemplateCatalog.archetypeOf(template.archetype()),
                    "模板 " + template.code() + " 指向了不存在的形态 " + template.archetype());
        }
    }

    @Test
    @DisplayName("形态码与模板码各自唯一：重复编码会使控制台的 key 与选中态互相混淆")
    void codesAreUnique() {
        Set<String> archetypes = new HashSet<>();
        AppTemplateCatalog.archetypes().forEach(item ->
                assertTrue(archetypes.add(item.code()), "重复的形态码: " + item.code()));
        Set<String> templates = new HashSet<>();
        AppTemplateCatalog.templates().forEach(item ->
                assertTrue(templates.add(item.code()), "重复的模板码: " + item.code()));
    }

    @Test
    @DisplayName("协议字面量能被 AppProtocol.parse 识别")
    void protocolsAreParsable() {
        for (Archetype archetype : AppTemplateCatalog.archetypes()) {
            assertNotNull(AppProtocol.parse(archetype.protocol()),
                    "形态 " + archetype.code() + " 的协议不被后端支持: " + archetype.protocol());
        }
    }

    /**
     * 本条防止出现无效配置项：SAML / CAS 没有注册客户端，为它们配置授权类型或 PKCE
     * 等于在表单上提供一个填写后不生效的字段。目录必须把这些键留空，由控制台按协议隐藏。
     */
    @Test
    @DisplayName("只有会签发客户端凭据的协议才带 OIDC 协议参数")
    void oidcConfigOnlyOnCredentialProtocols() {
        for (Archetype archetype : AppTemplateCatalog.archetypes()) {
            boolean credential = AppProtocol.parse(archetype.protocol()).requiresClientCredential();
            if (!credential) {
                assertNull(archetype.grantTypes(), archetype.code() + " 不该带授权类型");
                assertNull(archetype.clientAuthenticationMethods(), archetype.code() + " 不该带客户端认证方式");
                assertNull(archetype.requireProofKey(), archetype.code() + " 不该带 PKCE 开关");
                assertNull(archetype.requireAuthorizationConsent(), archetype.code() + " 不该带同意页开关");
            }
        }
    }

    @Test
    @DisplayName("none 不与密钥认证方式混用：混用会被 OidcClientRegistrar 直接拒绝")
    void publicClientNeverMixesAuthMethods() {
        for (Archetype archetype : AppTemplateCatalog.archetypes()) {
            List<String> methods = archetype.clientAuthenticationMethods();
            if (methods != null && methods.contains("none")) {
                assertEquals(1, methods.size(), archetype.code() + " 将 none 与其他方式混用");
            }
        }
    }

    /** 公共客户端 + 授权码而没有 PKCE，等于把授权码截获直接变成令牌截获。目录不允许出现这个组合。 */
    @Test
    @DisplayName("公共客户端走授权码时一律强制 PKCE")
    void publicAuthorizationCodeClientsRequirePkce() {
        for (Archetype archetype : AppTemplateCatalog.archetypes()) {
            List<String> methods = archetype.clientAuthenticationMethods();
            List<String> grants = archetype.grantTypes();
            if (methods != null && methods.contains("none") && grants != null
                    && grants.contains("authorization_code")) {
                assertEquals(Boolean.TRUE, archetype.requireProofKey(),
                        archetype.code() + " 是公共客户端走授权码，必须强制 PKCE");
            }
        }
    }

    @Test
    @DisplayName("scope 字面量落在 RFC 6749 允许的字符集内")
    void scopesAreLegal() {
        for (Archetype archetype : AppTemplateCatalog.archetypes()) {
            if (archetype.scopes() == null) {
                continue;
            }
            archetype.scopes().forEach(scope -> assertTrue(SCOPE_PATTERN.matcher(scope).matches(),
                    archetype.code() + " 含非法 scope: " + scope));
        }
    }

    /**
     * 回调线索必须保持占位符形态。若把某个真实域名硬编码进目录，控制台展示的就不再是
     * 「需核对的参考」而是一个看似可直接使用的值，本目录刻意不提供这种值。
     */
    @Test
    @DisplayName("http(s) 回调线索一律带 {host} 占位符，不写死真实域名")
    void redirectHintsStayPlaceholders() {
        for (AppTemplate template : AppTemplateCatalog.templates()) {
            for (String hint : template.redirectUriHints()) {
                if (hint.startsWith("http://") || hint.startsWith("https://")) {
                    assertTrue(hint.contains("{host}"),
                            template.code() + " 的回调线索写死了域名: " + hint);
                }
            }
        }
    }

    @Test
    @DisplayName("M2M 走 API 协议与客户端凭据：这是本项目给无人参与调用预留的那一档")
    void machineToMachineUsesApiProtocol() {
        Archetype m2m = AppTemplateCatalog.archetypeOf("M2M");
        assertNotNull(m2m);
        assertEquals("API", m2m.protocol());
        assertEquals(List.of("client_credentials"), m2m.grantTypes());
        assertFalse(m2m.grantTypes().contains("authorization_code"));
    }

    @Test
    @DisplayName("VO 把形态配置展开进每条模板：漏复制会使预填只覆盖一部分字段")
    void voFlattensArchetypeIntoTemplates() {
        AppTemplateCatalogVO vo = AppTemplateCatalogVO.of(
                AppTemplateCatalog.archetypes(), AppTemplateCatalog.templates());
        int count = 0;
        for (AppTemplateCatalogVO.TemplateGroup group : vo.getTemplates()) {
            for (AppTemplateCatalogVO.Template template : group.getItems()) {
                Archetype source = AppTemplateCatalog.archetypeOf(template.getArchetype());
                assertNotNull(source);
                assertEquals(source.protocol(), template.getProtocol(), template.getCode());
                assertEquals(source.grantTypes(), template.getGrantTypes(), template.getCode());
                assertEquals(source.scopes(), template.getScopes(), template.getCode());
                assertEquals(source.clientAuthenticationMethods(),
                        template.getClientAuthenticationMethods(), template.getCode());
                assertEquals(source.requireProofKey(), template.getRequireProofKey(), template.getCode());
                assertEquals(source.requireAuthorizationConsent(),
                        template.getRequireAuthorizationConsent(), template.getCode());
                assertEquals(source.name(), template.getArchetypeName(), template.getCode());
                count++;
            }
        }
        assertEquals(AppTemplateCatalog.templates().size(), count, "分组时漏掉了模板");
    }

    @Test
    @DisplayName("VO 的分组顺序沿用目录顺序：重排会让界面上的分节随目录增删而变")
    void voGroupsPreserveCatalogOrder() {
        AppTemplateCatalogVO vo = AppTemplateCatalogVO.of(
                AppTemplateCatalog.archetypes(), AppTemplateCatalog.templates());
        List<String> expected = AppTemplateCatalog.templates().stream()
                .map(AppTemplate::category).distinct().toList();
        assertEquals(expected, vo.getTemplates().stream()
                .map(AppTemplateCatalogVO.TemplateGroup::getCategory).toList());
        assertEquals(AppTemplateCatalog.archetypes().size(), vo.getArchetypes().size());
    }

    @Test
    @DisplayName("每条模板都带有注意事项：回调需核对这一条不得缺失")
    void everyTemplateCarriesNotes() {
        AppTemplateCatalog.templates().forEach(template ->
                assertFalse(template.notes().isEmpty(), template.code() + " 没有任何注意事项"));
        AppTemplateCatalog.archetypes().forEach(archetype ->
                assertFalse(archetype.notes().isEmpty(), archetype.code() + " 没有任何注意事项"));
    }
}