package com.nexusiam.auth.security;

import com.nexusiam.bootstrap.BuiltInCatalog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 自建主题端点的鉴权映射。
 *
 * <p>主题刻意挂在 {@code /api/v1/brand} 前缀下复用 {@code brand:*} 三个已播种权限点，
 * 因此本用例断言两件事：<b>发布类动作不能被前缀规则降级成 brand:write</b>，
 * 以及<b>用到的每个码都确实在 BuiltInCatalog 里</b>，后者是 {@link ApiAccessRules}
 * 类注释里那条硬约定，靠断言而非机制保证。</p>
 */
class ApiAccessRulesBrandThemeTest {

    private static final String THEMES = "/api/v1/brand/themes";

    @Test
    @DisplayName("发布 / 回滚 / 下架要 brand:publish，不是按 POST 推出来的 brand:write")
    void publishClassActionsRequireThePublishCode() {
        assertRequire(THEMES + "/publish", HttpMethod.POST, "brand:publish");
        assertRequire(THEMES + "/rollback", HttpMethod.POST, "brand:publish");
        assertRequire(THEMES + "/unpublish", HttpMethod.POST, "brand:publish");
    }

    @Test
    @DisplayName("读目录与读主题库要 brand:read，存草稿要 brand:write")
    void readsAndDraftsFollowTheModulePrefix() {
        assertRequire(THEMES, HttpMethod.GET, "brand:read");
        assertRequire(THEMES + "/library", HttpMethod.GET, "brand:read");
        assertRequire(THEMES + "/versions", HttpMethod.GET, "brand:read");
        assertRequire(THEMES + "/draft", HttpMethod.POST, "brand:write");
    }

    @Test
    @DisplayName("主题端点用到的权限码全部已播种")
    void everyUsedCodeIsSeeded() {
        Set<String> seeded = new LinkedHashSet<>();
        BuiltInCatalog.permissions().forEach(definition -> seeded.add(definition.code()));

        for (String code : List.of("brand:read", "brand:write", "brand:publish")) {
            assertTrue(seeded.contains(code), "权限点未播种: " + code);
        }
    }

    private static void assertRequire(String path, HttpMethod method, String permission) {
        ApiAccessRules.Decision decision = ApiAccessRules.decide(path, method);
        assertEquals(ApiAccessRules.Kind.REQUIRE, decision.kind(), path + " " + method + " 应该是权限点门禁");
        assertEquals(permission, decision.permission(), path + " " + method);
    }
}