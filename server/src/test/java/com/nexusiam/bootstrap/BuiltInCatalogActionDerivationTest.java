package com.nexusiam.bootstrap;

import com.nexusiam.authz.support.PermissionDefinition;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 权限点词表只派发真有端点消费的动作。
 *
 * <p>没有端点消费的权限码会使管理员勾选后认为已授予能力，实际请求仍返回 403。这类码来自
 * {@code permissions()} 对每个模块一律派生的 {@code write} / {@code delete}：部分模块的写能力由更细
 * 的动词取代（{@code role:create} / {@code role:update}），部分模块是只增不改的流水台账或每租户一行的
 * 单例配置。
 *
 * <p>本用例固定「哪些模块不派发 write / delete」与派生出的动作集合。新增模块或修改
 * {@code EXTRA_ACTIONS} 自动放行；将 write / delete 加回没有消费者的模块，或从有消费者的模块
 * 移除，均会失败。</p>
 */
class BuiltInCatalogActionDerivationTest {

    /** 有真实 {@code *:write} 端点的模块之外，一律不派发 write。 */
    private static final Set<String> EXPECTED_NO_WRITE = Set.of(
            "role", "permission", "sync", "authz", "oidc-token", "audit", "notify", "delegation");

    /** 流水台账删一行等于销毁证据；单例配置没有可删的对象。 */
    private static final Set<String> EXPECTED_NO_DELETE = Set.of(
            "sync", "authz", "oidc-token", "audit", "notify", "delegation",
            "brand", "login-page", "storage");

    @Test
    @DisplayName("不派发 write 的模块清单与预期一致")
    void writeSuppressionMatchesExpectation() {
        Set<String> actual = modulesMissing("write");

        assertEquals(new TreeSet<>(EXPECTED_NO_WRITE), new TreeSet<>(actual),
                "多一个说明摘掉了有端点消费的 write（那个模块的编辑能力会整体失效）；"
                        + "少一个说明又派发出一个勾了不授予能力的空框");
    }

    @Test
    @DisplayName("不派发 delete 的模块清单与预期一致")
    void deleteSuppressionMatchesExpectation() {
        assertEquals(new TreeSet<>(EXPECTED_NO_DELETE), new TreeSet<>(modulesMissing("delete")));
    }

    @Test
    @DisplayName("流水台账与单例配置的派生动作逐项固定")
    void suppressedModulesDeriveExactlyTheirRealActions() {
        Map<String, Set<String>> expected = new LinkedHashMap<>();
        expected.put("sync", Set.of("read", "run", "cancel"));
        expected.put("authz", Set.of("read", "decide", "simulate"));
        expected.put("oidc-token", Set.of("read", "revoke", "reveal"));
        expected.put("audit", Set.of("read", "export", "verify"));
        expected.put("notify", Set.of("read"));
        expected.put("delegation", Set.of("read", "grant", "revoke"));
        expected.put("brand", Set.of("read", "write", "publish"));
        expected.put("login-page", Set.of("read", "write", "publish"));
        expected.put("storage", Set.of("read", "write", "test"));
        expected.put("role", Set.of("read", "delete", "create", "update", "bind", "grant", "revoke"));
        expected.put("permission", Set.of("read", "delete", "create", "update"));

        Map<String, Set<String>> actual = actionsByModule();
        expected.forEach((module, actions) -> assertEquals(actions, actual.get(module), module + " 的派生动作集合"));
    }

    @Test
    @DisplayName("read 一个都不能少：审计员的全局只读靠每个模块都有 read")
    void everyModuleStillHasRead() {
        Map<String, Set<String>> actual = actionsByModule();

        actual.forEach((module, actions) -> assertTrue(actions.contains("read"),
                module + " 没有 read，审计员在这个模块上会一片空白"));
        assertEquals(45, actual.size(), "模块总数变了，权限点总数算式与词表登记要同步核对");
    }

    @Test
    @DisplayName("权限点总数 158：45 × 3 − 8 个 write − 9 个 delete + 40 个额外动作")
    void totalPermissionCountIsPinned() {
        List<PermissionDefinition> definitions = BuiltInCatalog.permissions();

        assertEquals(158, definitions.size(),
                "权限点总数不变式：45 个模块 × 3 − 8 个 write − 9 个 delete + 40 个额外动作 = 158，"
                        + "总数变了说明模块或动作词表被改过，需同步核对该算式");
        assertEquals(158, new LinkedHashSet<>(definitions.stream().map(PermissionDefinition::code).toList()).size(),
                "权限编码不能重复");
    }

    @Test
    @DisplayName("平台超管拿到全部派生码，一个不漏")
    void platformAdminGetsEveryDerivedCode() {
        Set<String> all = BuiltInCatalog.permissionCodesOf(BuiltInCatalog.PLATFORM_ADMIN);

        BuiltInCatalog.permissions().forEach(definition -> assertTrue(all.contains(definition.code()),
                "平台超管缺 " + definition.code()));
        assertEquals(158, all.size());
    }

    @Test
    @DisplayName("被移除的码不会出现在任何按前缀派生的角色中")
    void suppressedCodesReachNoPrefixDerivedRole() {
        for (BuiltInCatalog.BuiltInRole role : BuiltInCatalog.roles()) {
            if (role == BuiltInCatalog.PLATFORM_ADMIN || role == BuiltInCatalog.AUDITOR) {
                continue;
            }
            Set<String> codes = BuiltInCatalog.permissionCodesOf(role);
            for (String module : EXPECTED_NO_WRITE) {
                assertFalse(codes.contains(module + ":write"), role.code() + " 拿到了空框 " + module + ":write");
            }
            for (String module : EXPECTED_NO_DELETE) {
                assertFalse(codes.contains(module + ":delete"), role.code() + " 拿到了空框 " + module + ":delete");
            }
        }
    }

    private static Set<String> modulesMissing(String action) {
        Set<String> missing = new LinkedHashSet<>();
        actionsByModule().forEach((module, actions) -> {
            if (!actions.contains(action)) {
                missing.add(module);
            }
        });
        return missing;
    }

    private static Map<String, Set<String>> actionsByModule() {
        Map<String, Set<String>> byModule = new LinkedHashMap<>();
        for (PermissionDefinition definition : BuiltInCatalog.permissions()) {
            int split = definition.code().indexOf(':');
            byModule.computeIfAbsent(definition.code().substring(0, split), key -> new LinkedHashSet<>())
                    .add(definition.code().substring(split + 1));
        }
        return byModule;
    }
}