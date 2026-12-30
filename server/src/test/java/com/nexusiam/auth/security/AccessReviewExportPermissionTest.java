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
 * 审查报告导出的权限码：{@code review:export} 单列，不复用 {@code review:read}，也不落到前缀推导的
 * {@code review:write}。
 *
 * <p>三件事必须同时成立，缺一条就会出现「管理员填完才发现 403」或「只读岗带走权限矩阵」：</p>
 *
 * <ol>
 *   <li><b>规则层与控制器同码</b>：控制器里写的是 {@code review:export}，规则层若不是这个码，
 *       两层就构成「与」门禁，单独勾任何一个都授予不了能力；</li>
 *   <li><b>码已播种</b>：不在 {@link BuiltInCatalog} 里，权限点树上根本勾不到；</li>
 *   <li><b>出厂角色的持有者是对的</b>：合规官与租户管理员按前缀派生拿到它，审计员作为全局只读
 *       拿不到——「能看进度」与「能把全租户权限名单拷走」不是同一个能力。</li>
 * </ol>
 */
class AccessReviewExportPermissionTest {

    private static final String REVIEWS = "/api/v1/access-reviews";

    @Test
    @DisplayName("导出端点在规则层就要求 review:export，与控制器里的 requirePermission 同码")
    void exportRequiresItsOwnCode() {
        ApiAccessRules.Decision decision = ApiAccessRules.decide(REVIEWS + "/7/export", HttpMethod.POST);
        assertEquals(ApiAccessRules.Kind.REQUIRE, decision.kind());
        assertEquals("review:export", decision.permission());
    }

    @Test
    @DisplayName("报告抽屉仍只需要 review:read：导出的门禁不往上抬，只读合规岗照常能看")
    void reportStaysOnRead() {
        assertEquals("review:read", ApiAccessRules.decide(REVIEWS + "/7/report", HttpMethod.GET).permission());
        assertEquals("review:read", ApiAccessRules.decide(REVIEWS + "/7/items", HttpMethod.GET).permission());
    }

    @Test
    @DisplayName("导出的码与「生成明细 / 超期处置」仍然分开：review:run 授予不了导出")
    void exportIsNotTheRunCode() {
        assertEquals("review:run", ApiAccessRules.decide(REVIEWS + "/7/items/generate", HttpMethod.POST).permission());
        assertEquals("review:run", ApiAccessRules.decide(REVIEWS + "/7/overdue", HttpMethod.POST).permission());
        assertTrue(seededCodes().contains("review:export"));
        assertFalse("review:run".equals(
                ApiAccessRules.decide(REVIEWS + "/7/export", HttpMethod.POST).permission()));
    }

    @Test
    @DisplayName("review:export 已播种，且只按前缀派生给持有 review 的出厂角色；审计员拿不到")
    void seedAndRoleHoldersAreAsIntended() {
        assertTrue(seededCodes().contains("review:export"),
                "没播种的码在权限点树上勾不到，除平台超管外恒 403");

        assertTrue(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.COMPLIANCE_OFFICER).contains("review:export"),
                "合规官是审查报告的主要使用者，拿不到导出就只能手工抄");
        assertTrue(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.TENANT_ADMIN).contains("review:export"));

        Set<String> auditor = BuiltInCatalog.permissionCodesOf(BuiltInCatalog.AUDITOR);
        assertTrue(auditor.contains("review:read"), "审计员仍要能看审查进度");
        assertFalse(auditor.contains("review:export"),
                "审计员是全局只读：把导出挂上去等于给每个只读岗发一份可带走的权限矩阵");
        assertFalse(BuiltInCatalog.permissionCodesOf(BuiltInCatalog.HELPDESK).contains("review:export"));
    }

    private static Set<String> seededCodes() {
        Set<String> codes = new LinkedHashSet<>();
        BuiltInCatalog.permissions().forEach(definition -> codes.add(definition.code()));
        return codes;
    }
}
