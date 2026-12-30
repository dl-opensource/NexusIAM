package com.nexusiam.auth.security;

import com.nexusiam.bootstrap.BuiltInCatalog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;

import java.util.LinkedHashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 角色与权限点这两个模块的鉴权映射，必须与控制器里的 in-method 校验<b>逐条同码</b>。
 *
 * <p>鉴权有两层：{@code ApiPermissionAuthorizationManager} 按 {@link ApiAccessRules}
 * 在进控制器之前判一次，控制器里再 {@code SecurityUtils.requirePermission(...)} 判一次。
 * 两层要求不同的码即构成「与」门禁。若规则层按 module 前缀把 POST/PUT/PATCH 一律推导成
 * {@code role:write} / {@code permission:write}，而控制器要 {@code role:create} / {@code role:update} /
 * {@code permission:create} / {@code permission:update}，则：</p>
 *
 * <ul>
 *   <li>只勾 {@code role:create} 的自定义角色在规则层就 403，到不了控制器；</li>
 *   <li>只勾 {@code role:write} 的过了规则层，被 {@code requirePermission("role:create")} 打回；</li>
 *   <li>两个码单独勾选时授予的能力都是零，必须同时勾上才建得出角色。</li>
 * </ul>
 *
 * <p>权限点树里没有任何一处说明这两个要一起勾，对外承诺的是单码语义
 * （建：{@code permission:create}；停用/启用：{@code role:update}）。
 * 因此两层必须收敛成同一个码，并把无人消费的 {@code *:write} 从目录里移除。</p>
 *
 * <p>{@link ApiAccessRules} 的硬约定（<b>本表出现的每一个权限编码都必须是 {@code BuiltInCatalog}
 * 已播种的权限点</b>）靠断言而非机制保证，因此两个模块的派生词表也一并覆盖。</p>
 */
class ApiAccessRulesAuthzModulesTest {

    private static final String ROLES = "/api/v1/roles";
    private static final String PERMISSIONS = "/api/v1/permissions";

    // ============================== 两层必须同码 ==============================

    @Test
    @DisplayName("角色的写端点与 RoleController 里的 requirePermission 逐条同码")
    void roleWritesMatchTheControllerChecks() {
        // RoleController:69 create / :76 update / :84 changeStatus / :93 delete / :102 bindPermissions
        assertRequire(ROLES, HttpMethod.POST, "role:create");
        assertRequire(ROLES + "/7", HttpMethod.PUT, "role:update");
        assertRequire(ROLES + "/7/status", HttpMethod.PATCH, "role:update");
        assertRequire(ROLES + "/7", HttpMethod.DELETE, "role:delete");
        assertRequire(ROLES + "/7/permissions", HttpMethod.PUT, "role:bind");
    }

    @Test
    @DisplayName("权限点的写端点与 PermissionController 里的 requirePermission 逐条同码")
    void permissionWritesMatchTheControllerChecks() {
        // PermissionController:55 create / :62 update / :70 delete
        assertRequire(PERMISSIONS, HttpMethod.POST, "permission:create");
        assertRequire(PERMISSIONS + "/7", HttpMethod.PUT, "permission:update");
        assertRequire(PERMISSIONS + "/7", HttpMethod.DELETE, "permission:delete");
    }

    @Test
    @DisplayName("读端点仍走前缀推导出的 read，不受这次收敛影响")
    void readsAreUnaffected() {
        assertRequire(ROLES, HttpMethod.GET, "role:read");
        assertRequire(ROLES + "/7", HttpMethod.GET, "role:read");
        assertRequire(ROLES + "/7/permissions", HttpMethod.GET, "role:read");
        assertRequire(ROLES + "/7/subjects", HttpMethod.GET, "role:read");
        assertRequire(PERMISSIONS, HttpMethod.GET, "permission:read");
        assertRequire(PERMISSIONS + "/tree", HttpMethod.GET, "permission:read");
        assertRequire("/api/v1/subject-roles/by-subject", HttpMethod.GET, "role:read");
    }

    @Test
    @DisplayName("主体绑定的授予/回收仍按处置动作登记，没有被 /roles/* 那条抢走")
    void subjectRoleDisposalsAreUnaffected() {
        // SubjectRoleController:34 grant / :46 revoke
        assertRequire("/api/v1/subject-roles", HttpMethod.POST, "role:grant");
        assertRequire("/api/v1/subject-roles", HttpMethod.DELETE, "role:revoke");
    }

    @Test
    @DisplayName("PUT /roles/{id}/permissions 不会被新登记的 PUT /roles/* 覆盖")
    void bindRuleStillWinsOverTheGenericUpdateRule() {
        // AntPathMatcher 的 * 不跨 /，因此 /api/v1/roles/* 本来就匹配不到 /api/v1/roles/7/permissions；
        // 但 bind 规则在插入顺序上也更靠前。两条理由任一条被改坏，这里就会红
        assertEquals("role:bind", ApiAccessRules.decide(ROLES + "/7/permissions", HttpMethod.PUT).permission());
    }

    // ============================== 目录词表 ==============================

    @Test
    @DisplayName("role 模块派生出且仅派生出七个码：write 已摘除")
    void roleModuleDerivesExactlySevenPermissions() {
        assertEquals(Set.of("role:read", "role:delete", "role:create", "role:update",
                        "role:bind", "role:grant", "role:revoke"),
                derivedCodesOf("role:"),
                "多一个少一个都说明 MODULES、EXTRA_ACTIONS 或 NO_AUTO_WRITE 被改过了");
    }

    @Test
    @DisplayName("permission 模块派生出且仅派生出四个码：write 已摘除")
    void permissionModuleDerivesExactlyFourPermissions() {
        assertEquals(Set.of("permission:read", "permission:delete",
                "permission:create", "permission:update"), derivedCodesOf("permission:"));
    }

    @Test
    @DisplayName("*:write 不再播种：留着它就是权限点树上一个勾了也不授予任何能力的框")
    void writeIsNoLongerSeededForTheseTwoModules() {
        Set<String> seeded = seededCodes();

        assertFalse(seeded.contains("role:write"),
                "role:write 没有任何端点消费，派发出来只会让管理员以为勾了就能编辑角色");
        assertFalse(seeded.contains("permission:write"));
        // 有真实 *:write 端点的模块仍派发，摘除只针对没有消费者的那些
        assertTrue(seeded.contains("user:write"));
        assertTrue(seeded.contains("app:write"));
        assertTrue(seeded.contains("policy:write"));
    }

    @Test
    @DisplayName("这两个模块的每个真实端点，规则层要求的码都已播种")
    void everyCodeTheRulesTableCanProduceIsSeeded() {
        Set<String> seeded = seededCodes();

        // 只列真实存在的端点，不做「路径 × 方法」的笛卡尔积：PUT /api/v1/roles（不带 id）
        // 这种组合没有对应的处理器，而移除 role:write 之后它会推导出一个未播种的码，
        // 拿它断言等于在测一个谁也调不到的路由
        for (String endpoint : new String[]{
                ROLES + " GET", ROLES + " POST",
                ROLES + "/7 GET", ROLES + "/7 PUT", ROLES + "/7/status PATCH", ROLES + "/7 DELETE",
                ROLES + "/7/permissions GET", ROLES + "/7/permissions PUT",
                ROLES + "/7/subjects GET",
                PERMISSIONS + " GET", PERMISSIONS + " POST",
                PERMISSIONS + "/7 GET", PERMISSIONS + "/7 PUT", PERMISSIONS + "/7 DELETE",
                PERMISSIONS + "/tree GET",
                "/api/v1/subject-roles GET", "/api/v1/subject-roles POST", "/api/v1/subject-roles DELETE",
                "/api/v1/subject-roles/by-subject GET",
                "/api/v1/subject-roles/expired-soon GET"}) {
            int split = endpoint.lastIndexOf(' ');
            String path = endpoint.substring(0, split);
            HttpMethod method = HttpMethod.valueOf(endpoint.substring(split + 1));
            String permission = ApiAccessRules.decide(path, method).permission();
            if (permission != null) {
                assertTrue(seeded.contains(permission),
                        path + " " + method + " 要求 " + permission
                                + "，但 BuiltInCatalog 里没有这个权限点——除平台超管外没人能通过");
            }
        }
    }

    @Test
    @DisplayName("这两个前缀下新增写端点必须显式登记，否则会被推导成未播种的 *:write")
    void newWriteEndpointsUnderThesePrefixesMustBeRegisteredExplicitly() {
        // 移除 write 之后前缀推导对这两个模块已不可用：未登记的 POST 子路径会要求 role:write，
        // 而它不在目录里 ⇒ 除平台超管外恒 403。这是默认安全的失败形态
        // （ApiPermissionAuthorizationManager 会打一条 WARN），不是静默放行，
        // 但新增端点时必须去 PATTERNS 里补一行
        assertEquals("role:write", ApiAccessRules.decide(ROLES + "/some-future-endpoint", HttpMethod.POST).permission());
        assertFalse(seededCodes().contains("role:write"));
    }

    // ============================== 出厂角色的能力不因摘除 write 而缩水 ==============================

    @Test
    @DisplayName("持有 role / permission 前缀的出厂角色照常拿到 create 与 update")
    void builtInRolesKeepTheCapabilityAfterWriteIsRemoved() {
        // APP_ADMIN 的 modulePrefixes 显式含 role 与 permission；TENANT_ADMIN 是 allExcept(...)
        for (BuiltInCatalog.BuiltInRole role : new BuiltInCatalog.BuiltInRole[]{
                BuiltInCatalog.APP_ADMIN, BuiltInCatalog.TENANT_ADMIN, BuiltInCatalog.PLATFORM_ADMIN}) {
            Set<String> codes = BuiltInCatalog.permissionCodesOf(role);
            assertTrue(codes.contains("role:create"), role.code() + " 应当能新建角色");
            assertTrue(codes.contains("role:update"), role.code() + " 应当能编辑与启停角色");
            assertTrue(codes.contains("role:bind"), role.code() + " 应当能配角色权限");
            assertTrue(codes.contains("permission:create"), role.code() + " 应当能新建权限点");
            assertTrue(codes.contains("permission:update"), role.code() + " 应当能编辑权限点");
        }
    }

    @Test
    @DisplayName("不持有这两个前缀的角色一个码都取不到：摘除 write 不得同时放大最小权限")
    void unrelatedRolesAreNotAffected() {
        assertFalse(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.USER_ADMIN).contains("role:read"));
        assertFalse(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.USER_ADMIN).contains("role:create"));
        assertFalse(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.AGENT_OPERATOR).contains("permission:create"));
        assertFalse(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.BRANDING_OPERATOR).contains("role:update"));
        // 审计员是全局只读：拿到 read，拿不到任何写动作
        Set<String> auditor = BuiltInCatalog.permissionCodesOf(BuiltInCatalog.AUDITOR);
        assertTrue(auditor.contains("role:read"));
        assertTrue(auditor.contains("permission:read"));
        assertFalse(auditor.contains("role:create"));
        assertFalse(auditor.contains("role:update"));
        assertFalse(auditor.contains("permission:create"));
    }

    // ============================== 辅助 ==============================

    private static void assertRequire(String path, HttpMethod method, String permission) {
        ApiAccessRules.Decision decision = ApiAccessRules.decide(path, method);
        assertEquals(ApiAccessRules.Kind.REQUIRE, decision.kind(), path + " " + method + " 应该是权限点门禁");
        assertEquals(permission, decision.permission(), path + " " + method);
    }

    private static Set<String> derivedCodesOf(String prefix) {
        Set<String> codes = new LinkedHashSet<>();
        seededCodes().stream().filter(code -> code.startsWith(prefix)).forEach(codes::add);
        return codes;
    }

    private static Set<String> seededCodes() {
        Set<String> codes = new LinkedHashSet<>();
        BuiltInCatalog.permissions().forEach(definition -> codes.add(definition.code()));
        return codes;
    }
}
