package com.nexusiam.common.web;

import com.nexusiam.common.tenant.TenantResolver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 邮件链接的租户归属（{@link TenantPortalUrls}，纯 Mockito）。
 *
 * <p>本类的断言对象是<b>拼接出的链接是否会把用户导向错误的租户</b>。</p>
 *
 * <p>两个方向的后果不对等，断言强度随之不同：</p>
 * <ul>
 *   <li><b>应带前缀而未带</b>（租户 B 的魔法链接为不带前缀的 {@code /login/magic}）：链接可访问，
 *       但 {@code TenantResolveFilter} 回落到默认租户，在默认租户中查询租户 B 的用户名，
 *       返回「用户不存在」。同一用户手动输入用户名却可登录，该不一致难以定位。</li>
 *   <li><b>不应带前缀而带了</b>（平台租户 0、解析不到的 id、异常编码）：{@code /t/xxx/...} 被过滤器
 *       判定为「指定的租户不存在」并返回 404，链接不可访问。</li>
 * </ul>
 *
 * <p>因此回落规则固定为：缺少租户信号优于发出不可访问的链接；同时固定「已挂起的租户
 * 仍然带前缀」，该情形应返回过滤器的「租户当前不可用」，而不是静默回落默认租户。</p>
 */
class TenantPortalUrlsTest {

    private static final String BASE = "https://idp.example.com";
    private static final long TENANT = 7L;
    private static final String CODE = "acme";

    @Test
    @DisplayName("基址归一化：配置里多写的尾斜杠不能被拼成 //t/acme")
    void baseStripsTrailingSlashes() {
        assertEquals(BASE, new TenantPortalUrls(Optional.empty(), BASE + "//").base());
        assertEquals(BASE, new TenantPortalUrls(Optional.empty(), BASE).base());
    }

    @Test
    @DisplayName("已知租户：拼上路径前缀，与前端 BrowserRouter 的 basename 是同一个口径")
    void knownTenantGetsThePathPrefix() {
        assertEquals(BASE + "/t/acme", urlsOf(info("ACTIVE")).portalBase(TENANT));
    }

    @Test
    @DisplayName("平台租户（0）与 null：不拼前缀——平台上没有门户页面，拼了必然 404")
    void platformTenantFallsBackToTheGlobalBase() {
        TenantPortalUrls urls = new TenantPortalUrls(Optional.empty(), BASE);

        assertEquals(BASE, urls.portalBase(0L));
        assertEquals(BASE, urls.portalBase((Long) null));
        assertEquals(BASE, urls.portalBase(-1L));
    }

    @Test
    @DisplayName("解析不到的租户：回落全局基址，不拼一个必然 404 的前缀")
    void unknownTenantFallsBackToTheGlobalBase() {
        assertEquals(BASE, urlsOf(null).portalBase(TENANT));
    }

    @Test
    @DisplayName("没有租户解析器（裁剪部署）：回落全局基址，不抛异常")
    void missingResolverFallsBackToTheGlobalBase() {
        TenantPortalUrls urls = new TenantPortalUrls(Optional.empty(), BASE);

        assertEquals(BASE, urls.portalBase(TENANT));
    }

    @Test
    @DisplayName("不是 URL 安全的编码：回落全局基址——编码是历史数据，不能假设它一定合规")
    void unsafeCodeFallsBackToTheGlobalBase() {
        TenantPortalUrls urls = new TenantPortalUrls(Optional.empty(), BASE);

        // 大写、下划线、路径穿越、百分号编码：任何一种拼进路径都会改变 URL 的含义
        assertEquals(BASE, urls.portalBase("Acme"));
        assertEquals(BASE, urls.portalBase("ac_me"));
        assertEquals(BASE, urls.portalBase("../admin"));
        assertEquals(BASE, urls.portalBase("%2e%2e"));
        assertEquals(BASE, urls.portalBase("acme/../x"));
        assertEquals(BASE, urls.portalBase("   "));
        assertEquals(BASE, urls.portalBase((String) null));
        assertEquals(BASE, urls.portalBase("a".repeat(65)));
    }

    @Test
    @DisplayName("挂起 / 到期的租户仍然带前缀：过滤器的「当前不可用」才是能照着做的提示")
    void inactiveTenantStillGetsThePrefix() {
        assertEquals(BASE + "/t/acme", urlsOf(info("SUSPENDED")).portalBase(TENANT),
                "回落默认租户会让链接打得开、登录也成功，人却在另一个租户的数据里");
    }

    @Test
    @DisplayName("路径拼装：缺前导斜杠要补，查询串原样保留，平台租户直接接在基址后面")
    void linkJoinsThePathOntoThePortalBase() {
        TenantPortalUrls urls = urlsOf(info("ACTIVE"));

        assertEquals(BASE + "/t/acme/login/magic?token=abc", urls.link(TENANT, "/login/magic?token=abc"));
        assertEquals(BASE + "/t/acme/login", urls.link(TENANT, "login"));
        // 没有路径时就是门户根地址本身，不是基址——调用方拿它展示「租户入口」
        assertEquals(BASE + "/t/acme", urls.link(TENANT, null));

        TenantPortalUrls platform = new TenantPortalUrls(Optional.empty(), BASE);
        assertEquals(BASE + "/login?reset=abc", platform.link(0L, "/login?reset=abc"));
        // 门户路径为空时只可能剩下一个查询串，直接接在基址后面，不能拼出 //?token=... 这种路径
        assertEquals(BASE + "?token=abc", platform.link(0L, "?token=abc"));
    }

    @Test
    @DisplayName("路径前缀单独取出来：同一段前缀在两条基址上必须一致，空串就是「没有租户归属」")
    void tenantPathCarriesTheSameFallback() {
        TenantPortalUrls urls = urlsOf(info("ACTIVE"));

        assertEquals("/t/acme", urls.tenantPath(TENANT));
        assertEquals("/t/acme", urls.tenantPath(CODE));

        TenantPortalUrls platform = new TenantPortalUrls(Optional.empty(), BASE);
        assertEquals("", platform.tenantPath(0L), "平台租户没有门户页面，拼了必然 404");
        assertEquals("", platform.tenantPath((Long) null));
        assertEquals("", platform.tenantPath("Acme"), "大写编码进路径就变了另一个租户");
        assertEquals("", platform.tenantPath("../admin"));
    }

    @Test
    @DisplayName("指定基址那条路：注册邮件页址配在 console-url 上，前缀判定必须与 base-url 同源")
    void linkOnAnExplicitBaseUsesTheSamePrefixRules() {
        String console = "https://portal.example.com";
        TenantPortalUrls urls = urlsOf(info("ACTIVE"));

        assertEquals(console + "/t/acme/register", urls.link(console, TENANT, "/register"));
        // 基址里运维手写的尾斜杠不能拼成 //t/acme
        assertEquals(console + "/t/acme/", urls.link(console + "/", TENANT, "/"));

        // 无租户归属时回退为基址 + 路径，不带任何租户信号
        TenantPortalUrls platform = new TenantPortalUrls(Optional.empty(), BASE);
        assertEquals(console + "/register", platform.link(console, 0L, "/register"));
        assertEquals(console, platform.link(console, 0L, null));
        // 解析不到该 id（已删除租户）时不拼前缀：注册邮件发出不带前缀的链接优于返回 404 的链接
        assertEquals(console + "/register", urlsOf(null).link(console, TENANT, "/register"));
    }

    private static TenantPortalUrls urlsOf(TenantResolver.TenantInfo info) {
        TenantResolver resolver = mock(TenantResolver.class);
        when(resolver.resolveById(TENANT)).thenReturn(Optional.ofNullable(info));
        return new TenantPortalUrls(Optional.of(resolver), BASE + "/");
    }

    private static TenantResolver.TenantInfo info(String status) {
        return new TenantResolver.TenantInfo(TENANT, CODE, "Acme 客户", status, false);
    }
}
