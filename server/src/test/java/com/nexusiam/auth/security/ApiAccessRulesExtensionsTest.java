package com.nexusiam.auth.security;

import com.nexusiam.bootstrap.BuiltInCatalog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 扩展点目录端点的鉴权映射与角色绑定。
 *
 * <p>目录刻意挂在 {@code /api/v1/system-configs} 前缀下，目的是不新播种权限点。
 * 本用例断言该决定的两个后果：端点确实落到已播种的 {@code system:read}，
 * 以及这个码的角色归属仍然是「平台超管持有、租户管理员不持有」。
 * 目录描述整个部署的插件边界，不是某个租户的配置，租户管理员不应读取它。</p>
 */
class ApiAccessRulesExtensionsTest {

    @Test
    @DisplayName("GET 扩展点目录沿用 system:read")
    void catalogEndpointInheritsTheSystemPrefix() {
        ApiAccessRules.Decision decision =
                ApiAccessRules.decide("/api/v1/system-configs/extensions", HttpMethod.GET);
        assertEquals(ApiAccessRules.Kind.REQUIRE, decision.kind());
        assertEquals("system:read", decision.permission());
    }

    @Test
    @DisplayName("system:read 已播种，归平台超管与审计员，不归租户管理员")
    void theCodeIsSeededAndBoundToPlatformRoles() {
        assertTrue(BuiltInCatalog.permissions().stream()
                .anyMatch(definition -> "system:read".equals(definition.code())), "system:read 未播种");

        assertTrue(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.PLATFORM_ADMIN).contains("system:read"));
        assertTrue(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.AUDITOR).contains("system:read"));
        assertFalse(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.TENANT_ADMIN).contains("system:read"),
                "租户管理员不该读到整个部署的扩展点目录");
    }
}