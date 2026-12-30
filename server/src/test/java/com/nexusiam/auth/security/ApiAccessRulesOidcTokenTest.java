package com.nexusiam.auth.security;

import com.nexusiam.bootstrap.BuiltInCatalog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;

import java.util.LinkedHashSet;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * OIDC 令牌治理这一组端点的鉴权映射，与 {@code BuiltInCatalog} 的权限点词表对齐（防漂移）。
 *
 * <p>{@code ApiAccessRules} 的类注释里写着一条硬约定：<b>本表出现的每一个权限编码都必须是
 * {@code BuiltInCatalog} 已播种的权限点，否则除平台超管外没有任何角色能通过。</b>
 * 而这条约定没有任何机制保证：写错一个前缀（{@code oidc_token} 而不是 {@code oidc-token}）、
 * 或者往 {@code EXTRA_ACTIONS} 里漏了 {@code revoke}，编译与启动都不会报错，
 * 表现只是除平台超管外任何主体执行吊销都返回 403。因此把两边固定在一起。</p>
 *
 * <p>另一半断言的是<b>刻意的权限扩面</b>：{@code TENANT_ADMIN} 是
 * {@code allExcept("tenant","system","storage")}、{@code PLATFORM_ADMIN} 是 {@code Set.of("*")}、
 * {@code AUDITOR} 由 {@code auditorCodes()} 拿到每个模块的 {@code :read}，而
 * {@code DataBootstrap} 在权限 id 集合有差异时会重新绑定，即新增一个模块后
 * 下次启动<b>每个租户管理员都会自动获得 {@code oidc-token:revoke}</b>。这是期望行为，
 * 但必须是显式确认的，因此这里把它写成断言：修改 {@code allExcept} 的排除清单时
 * 这条用例会立刻失败并指出影响面。</p>
 *
 * <p>第三件断言的是<b>前缀派发的例外</b>：{@code permissionCodesOf} 按「角色持有哪些模块前缀」
 * 派生权限，但 {@code oidc-token:reveal} 交出的是可以冒充用户的有效凭据，敏感度不允许跟随前缀派发。
 * 它只发给平台超管与安全管理员，{@code TENANT_ADMIN} 与 {@code APP_ADMIN} 虽然都持有
 * {@code oidc-token} 前缀却取不到，否则一次「给应用管理员增加一个模块」的日常操作
 * 即静默扩大凭据外泄面。</p>
 */
class ApiAccessRulesOidcTokenTest {

    private static final String BASE = "/api/v1/oidc-tokens";

    // ============================== 端点 → 权限点 ==============================

    @Test
    @DisplayName("台账读取走 oidc-token:read，由 module 前缀按 HTTP 方法自动推导")
    void readsAreMappedToTheReadAction() {
        assertRequire(BASE, HttpMethod.GET, "oidc-token:read");
        assertRequire(BASE + "/11", HttpMethod.GET, "oidc-token:read");
        assertRequire(BASE + "/stats", HttpMethod.GET, "oidc-token:read");
        assertRequire(BASE + "/filters", HttpMethod.GET, "oidc-token:read");
    }

    @Test
    @DisplayName("四个处置端点一律 oidc-token:revoke，不是 write 也不是 delete")
    void disposalsAreMappedToRevoke() {
        assertRequire(BASE + "/11/revoke", HttpMethod.POST, "oidc-token:revoke");
        assertRequire(BASE + "/11/withdraw-consent", HttpMethod.POST, "oidc-token:revoke");
        assertRequire(BASE + "/revoke-by-user", HttpMethod.POST, "oidc-token:revoke");
        assertRequire(BASE + "/revoke-by-app", HttpMethod.POST, "oidc-token:revoke");
    }

    @Test
    @DisplayName("按令牌定位虽然用 POST，语义是只读，因此走 read")
    void locateIsAReadEvenThoughItPosts() {
        // 令牌值放进查询串会进 Nginx 与容器的访问日志，那等于把一个仍然有效的 Bearer 令牌写进日志文件，
        // 所以它必须是 POST；但鉴权不能因此升到 write，否则只读的审计员就用不了这个排障入口
        assertRequire(BASE + "/locate", HttpMethod.POST, "oidc-token:read");
    }

    @Test
    @DisplayName("明文回显走独立权限点：不是 read，也不是 module 前缀按 POST 推导出的 write")
    void revealHasItsOwnPermission() {
        // 挂 read 上的话，审计员（全局只读）也能取走活凭据，等于可以冒充任意用户访问下游应用；
        // 不显式登记的话，module 前缀会按 POST 推导成 write，同样不是设计意图
        assertRequire(BASE + "/11/reveal", HttpMethod.POST, "oidc-token:reveal");
    }

    @Test
    @DisplayName("两条自助端点登录即可，由服务层强制「只能操作自己」")
    void selfServiceEndpointsAreOpenToAnyAuthenticatedUser() {
        assertEquals(ApiAccessRules.Kind.ANY_AUTHENTICATED,
                ApiAccessRules.decide(BASE + "/mine", HttpMethod.GET).kind());
        assertEquals(ApiAccessRules.Kind.ANY_AUTHENTICATED,
                ApiAccessRules.decide(BASE + "/mine/900/withdraw", HttpMethod.POST).kind());
    }

    @Test
    @DisplayName("自助路径不会被处置规则抢走：PATTERNS 先扫且首个命中生效")
    void selfServicePatternsWinOverTheDisposalRules() {
        // /mine/900/withdraw 与 /*/revoke 都是 POST，靠插入顺序分开；顺序错了自助撤回就会要求
        // oidc-token:revoke，普通用户将永远撤回不了自己的授权
        ApiAccessRules.Decision decision = ApiAccessRules.decide(BASE + "/mine/900/withdraw", HttpMethod.POST);

        assertEquals(ApiAccessRules.Kind.ANY_AUTHENTICATED, decision.kind());
        assertNull(decision.permission(), "自助端点不挂权限点，由服务层判「是不是本人」");
    }

    // ============================== 权限点词表 ==============================

    @Test
    @DisplayName("oidc-token 模块派生出且仅派生出 read/revoke/reveal 三个权限点")
    void moduleDerivesExactlyThreePermissions() {
        Set<String> derived = new LinkedHashSet<>();
        BuiltInCatalog.permissions().stream()
                .map(definition -> definition.code())
                .filter(code -> code.startsWith("oidc-token:"))
                .forEach(derived::add);

        // write / delete 被 NO_AUTO_WRITE / NO_AUTO_DELETE 移除：令牌台账只增不改，
        // 处置一律走 revoke，删一行等于销毁审计证据。派发出来就是勾了也不授予能力的空框
        assertEquals(Set.of("oidc-token:read", "oidc-token:revoke", "oidc-token:reveal"),
                derived, "多一个少一个都说明 MODULES / EXTRA_ACTIONS / NO_AUTO_* 被改过了");
    }

    @Test
    @DisplayName("本表引用的每一个 oidc-token 权限点都已播种，否则除平台超管外没人能通过")
    void everyReferencedPermissionIsSeeded() {
        Set<String> seeded = new LinkedHashSet<>();
        BuiltInCatalog.permissions().forEach(definition -> seeded.add(definition.code()));

        // 只列真实存在的端点，不做「路径 × 方法」的笛卡尔积：POST /api/v1/oidc-tokens（不带 id）
        // 没有对应的处理器，而 write 从词表移除之后它会推导出一个未播种的码，
        // 拿它断言等于在测一个谁也调不到的路由。与 ApiAccessRulesAuthzModulesTest 同一条口径
        for (String endpoint : new String[]{
                BASE + " GET", BASE + "/11 GET", BASE + "/stats GET", BASE + "/filters GET",
                BASE + "/11/revoke POST", BASE + "/11/withdraw-consent POST",
                BASE + "/revoke-by-user POST", BASE + "/revoke-by-app POST",
                BASE + "/locate POST", BASE + "/11/reveal POST",
                BASE + "/mine GET", BASE + "/mine/900/withdraw POST"}) {
            int split = endpoint.lastIndexOf(' ');
            String path = endpoint.substring(0, split);
            HttpMethod method = HttpMethod.valueOf(endpoint.substring(split + 1));
            String permission = ApiAccessRules.decide(path, method).permission();
            if (permission != null) {
                assertTrue(seeded.contains(permission),
                        path + " " + method + " 要求 " + permission + "，但 BuiltInCatalog 里没有这个权限点");
            }
        }
    }

    // ============================== 刻意的权限扩面 ==============================

    @Test
    @DisplayName("审计员拿到只读，拿不到吊销、更拿不到明文回显")
    void auditorGetsReadOnly() {
        Set<String> codes = BuiltInCatalog.permissionCodesOf(BuiltInCatalog.AUDITOR);

        assertTrue(codes.contains("oidc-token:read"));
        assertFalse(codes.contains("oidc-token:revoke"), "审计员是全局只读，给他吊销权就等于破坏了角色分离");
        assertEquals(Set.of("oidc-token:read"), codes.stream()
                        .filter(code -> code.startsWith("oidc-token:"))
                        .collect(Collectors.toSet()),
                "审计员在这个模块下只该持有 read 一个码");
        assertFalse(codes.contains("oidc-token:reveal"),
                "「只读」这个承诺正是审计员角色存在的理由，而明文回显交出去的是可以冒充用户的活凭据");
    }

    @Test
    @DisplayName("明文回显只给平台超管与安全管理员：持有 oidc-token 前缀并不自动带来它")
    void revealIsNotHandedOutWithTheModulePrefix() {
        // TENANT_ADMIN 的前缀集合是 allExcept(...)、APP_ADMIN 也显式含 oidc-token，
        // 两者按前缀派生都会拿到 reveal——可这两个角色的职责都不需要读令牌明文。
        // 不排除的话，一次「给应用管理员加个模块」的日常操作就会静默扩出一个凭据外泄面
        assertTrue(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.PLATFORM_ADMIN).contains("oidc-token:reveal"));
        assertTrue(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.SECURITY_ADMIN).contains("oidc-token:reveal"));
        assertFalse(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.TENANT_ADMIN).contains("oidc-token:reveal"));
        assertFalse(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.APP_ADMIN).contains("oidc-token:reveal"));
        // 前缀本身照常派发，被移除的只有 reveal 这一个码
        assertTrue(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.APP_ADMIN).contains("oidc-token:revoke"));
        assertTrue(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.TENANT_ADMIN).contains("oidc-token:read"));
    }

    @Test
    @DisplayName("租户管理员会自动获得吊销权——这是刻意的扩面，改排除清单时必须知道")
    void tenantAdminGainsRevokeAutomatically() {
        Set<String> codes = BuiltInCatalog.permissionCodesOf(BuiltInCatalog.TENANT_ADMIN);

        assertTrue(codes.contains("oidc-token:revoke"),
                "TENANT_ADMIN 是 allExcept(tenant, system, storage)，新模块一律自动纳入；"
                        + "如果不希望租户管理员能吊销令牌，必须把 oidc-token 加进排除清单");
        assertTrue(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.PLATFORM_ADMIN).contains("oidc-token:revoke"));
    }

    @Test
    @DisplayName("安全管理员与应用管理员显式拿到了这个模块")
    void securityAndAppAdminsAreGrantedExplicitly() {
        assertTrue(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.SECURITY_ADMIN).contains("oidc-token:revoke"));
        assertTrue(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.APP_ADMIN).contains("oidc-token:revoke"));
    }

    @Test
    @DisplayName("与令牌无关的角色取不到：最小权限不得因新增一个模块而被同时放大")
    void unrelatedRolesAreNotAffected() {
        assertFalse(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.USER_ADMIN).contains("oidc-token:read"));
        assertFalse(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.BRANDING_OPERATOR).contains("oidc-token:read"));
        assertFalse(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.AGENT_OPERATOR).contains("oidc-token:read"));
        // 服务台能终止会话，但按当前设计不给他令牌吊销权：那是安全管理员的处置动作
        assertFalse(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.HELPDESK).contains("oidc-token:revoke"));
    }

    private static void assertRequire(String path, HttpMethod method, String permission) {
        ApiAccessRules.Decision decision = ApiAccessRules.decide(path, method);
        assertEquals(ApiAccessRules.Kind.REQUIRE, decision.kind(), path + " " + method + " 应该是权限点门禁");
        assertEquals(permission, decision.permission(), path + " " + method);
    }
}
