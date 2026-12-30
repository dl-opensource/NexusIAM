package com.nexusiam.authz;

import com.nexusiam.authz.support.PermissionCodeMatcher;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 权限编码的通配语义在鉴权口上真正生效（纯单元，无 Spring 上下文/DB）。
 *
 * <p>权限点编码的词表允许 {@code *}（{@code PermissionSaveRequest#CODE_PATTERN}），
 * 文档也声明「权限编码支持通配」；{@code AuthzQueryService} 里确实有一份通配匹配。
 * 但控制台与开放 API 的鉴权走的是会话里那份权限码快照，那条路径上只有精确相等，
 * 因此租户管理员创建一个 {@code user:*} 权限点并授给角色后，持有者的权限集合里是
 * 字面量 {@code user:*}，而每一个需要 {@code user:read} 的接口都返回 403。</p>
 *
 * <p>本类断言的是「授权了通配即实际生效」，而不是「某个类里存在一份匹配实现」。</p>
 */
class PermissionCodeWildcardTest {

    @Test
    @DisplayName("精确匹配仍成立")
    void exactMatchStillWorks() {
        assertTrue(principal(List.of("user:read")).hasPermission("user:read"));
        assertFalse(principal(List.of("user:read")).hasPermission("user:write"));
    }

    @Test
    @DisplayName("前缀通配覆盖同前缀下的权限点")
    void prefixWildcardCoversItsNamespace() {
        UserPrincipal holder = principal(List.of("user:*"));
        assertTrue(holder.hasPermission("user:read"));
        assertTrue(holder.hasPermission("user:export"));
        assertFalse(holder.hasPermission("app:read"), "user:* 不得覆盖别的命名空间");
    }

    @Test
    @DisplayName("全通配覆盖一切")
    void globalWildcardCoversEverything() {
        UserPrincipal holder = principal(List.of("*"));
        assertTrue(holder.hasPermission("user:read"));
        assertTrue(holder.hasPermission("anything:at:all"));
    }

    @Test
    @DisplayName("没有任何授权时一律拒绝")
    void emptyGrantDenies() {
        assertFalse(principal(List.of()).hasPermission("user:read"));
        assertFalse(principal(null).hasPermission("user:read"));
    }

    @Test
    @DisplayName("被校验方为空时不放行")
    void blankRequirementDenies() {
        assertFalse(principal(List.of("*")).hasPermission(null));
        assertFalse(principal(List.of("*")).hasPermission("  "));
    }

    @Test
    @DisplayName("平台超管短路：权限码没填全也仍放行")
    void platformAdminShortCircuits() {
        UserPrincipal admin = UserPrincipal.builder()
                .id(1L)
                .tenantId(1L)
                .username("root")
                .principalType(UserPrincipal.TYPE_USER)
                .platformAdmin(Boolean.TRUE)
                .build();
        assertTrue(admin.hasPermission("user:read"));
    }

    @Test
    @DisplayName("匹配器本身：前缀边界不得被相近前缀误匹配")
    void matcherKeepsPrefixBoundary() {
        assertTrue(PermissionCodeMatcher.matches(Set.of("app:*"), "app:read"));
        assertFalse(PermissionCodeMatcher.matches(Set.of("app:*"), "application:read"));
        assertFalse(PermissionCodeMatcher.matches(Set.of("app:*"), "read"));
        assertTrue(PermissionCodeMatcher.matches(Set.of("app:*", "user:*"), "user:read"));
    }

    private static UserPrincipal principal(List<String> codes) {
        return UserPrincipal.builder()
                .id(42L)
                .tenantId(1L)
                .username("holder")
                .principalType(UserPrincipal.TYPE_USER)
                .permissionCodes(codes)
                .build();
    }
}
