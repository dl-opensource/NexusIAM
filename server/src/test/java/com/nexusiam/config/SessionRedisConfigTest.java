package com.nexusiam.config;

import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.serializer.RedisSerializer;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextImpl;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 会话序列化回归测试。
 *
 * <p>该链路有三类故障：主体不在 Spring Security 的 Jackson 白名单中、集合使用
 * {@code List.of()}（序列化为 ImmutableCollections$ListN 后无法读回）、只读 getter
 * {@code authorities} 触发 setterless 反序列化。三者均表现为登录成功但下一个请求返回 500，
 * 只有将 SecurityContext 完整执行一遍序列化才能暴露，因此在此固化为回归用例。</p>
 */
class SessionRedisConfigTest {

    private final RedisSerializer<Object> serializer =
            new SessionRedisConfig().springSessionDefaultRedisSerializer();

    @Test
    @DisplayName("SecurityContext 能完整往返 Redis 会话序列化")
    void securityContextSurvivesRoundTrip() {
        SecurityContext original = new SecurityContextImpl(new UsernamePasswordAuthenticationToken(
                productionShapedPrincipal(), null, List.of(new org.springframework.security.core.authority
                        .SimpleGrantedAuthority("ROLE_PLATFORM_ADMIN"))));

        byte[] raw = serializer.serialize(original);
        assertNotNull(raw);

        SecurityContext restored = (SecurityContext) serializer.deserialize(raw);
        assertNotNull(restored);
        assertNotNull(restored.getAuthentication(), "认证信息必须在会话中保留");

        Object principal = restored.getAuthentication().getPrincipal();
        assertTrue(principal instanceof UserPrincipal, "主体应还原为 UserPrincipal，实际: " + principal.getClass());

        UserPrincipal user = (UserPrincipal) principal;
        assertEquals(1L, user.getId());
        assertEquals(1L, user.getTenantId());
        assertEquals("default", user.getTenantCode());
        assertEquals("admin", user.getUsername());
        assertEquals("USER", user.getPrincipalType());
        assertEquals("ACTIVE", user.getStatus());
        assertEquals(List.of(1L, 2L), user.getOrgIds());
        assertEquals(List.of("PLATFORM_ADMIN", "TENANT_ADMIN"), user.getRoleCodes());
        assertEquals(List.of("user:read"), user.getPermissionCodes());
        assertEquals(List.of(), user.getGroupCodes());
        assertEquals(List.of(), user.getScopes(), "scopes 不被后续流程覆盖，最易残留不可变集合");
        assertEquals(Boolean.TRUE, user.getPlatformAdmin());
        assertEquals(LocalDateTime.of(2026, 1, 1, 0, 0), user.getLastLoginAt());

        Collection<? extends GrantedAuthority> authorities = restored.getAuthentication().getAuthorities();
        assertTrue(authorities.stream().anyMatch(a -> "ROLE_PLATFORM_ADMIN".equals(a.getAuthority())),
                "令牌自身的权限不应因排除主体的派生属性而丢失");
    }

    @Test
    @DisplayName("主体的派生属性由字段还原，不依赖会话中的 authorities")
    void derivedAuthoritiesAreRecomputedFromFields() {
        byte[] raw = serializer.serialize(new SecurityContextImpl(new UsernamePasswordAuthenticationToken(
                productionShapedPrincipal(), null, List.of())));

        UserPrincipal user = (UserPrincipal) ((SecurityContext) serializer.deserialize(raw))
                .getAuthentication().getPrincipal();

        assertTrue(user.getAuthorities().stream()
                        .anyMatch(a -> "ROLE_PLATFORM_ADMIN".equals(a.getAuthority())),
                "platformAdmin 应重新推导出 ROLE_PLATFORM_ADMIN");
        assertTrue(user.getAuthorities().stream()
                        .anyMatch(a -> "user:read".equals(a.getAuthority())),
                "permissionCodes 应重新推导为权限项");
        assertTrue(user.isEnabled() && user.isAccountNonLocked());
    }

    /**
     * 与 {@code UserDirectoryPortImpl#toBasePrincipal} 及 {@code loadFullPrincipal} 产出一致的形态：
     * 所有集合均为 ArrayList / LinkedHashMap。改用 {@code List.of()} 会立即在本测试中失败，
     * 该失败即预期约束。
     */
    private static UserPrincipal productionShapedPrincipal() {
        return UserPrincipal.builder()
                .id(1L)
                .tenantId(1L)
                .tenantCode("default")
                .username("admin")
                .displayName("平台管理员")
                .email("admin@nexusiam.local")
                .locale("zh-CN")
                .principalType(UserPrincipal.TYPE_USER)
                .status("ACTIVE")
                .primaryOrgId(1L)
                .primaryOrgName("NexusIAM 默认租户")
                .orgIds(new ArrayList<>(List.of(1L, 2L)))
                .groupCodes(new ArrayList<>())
                .roleCodes(new ArrayList<>(List.of("PLATFORM_ADMIN", "TENANT_ADMIN")))
                .permissionCodes(new ArrayList<>(List.of("user:read")))
                .scopes(new ArrayList<>())
                .attributes(new LinkedHashMap<>())
                .platformAdmin(true)
                .tenantAdmin(true)
                .mfaEnabled(false)
                .mfaCompleted(false)
                .riskScore(0)
                .lastLoginAt(LocalDateTime.of(2026, 1, 1, 0, 0))
                .build();
    }
}
