package com.nexusiam.common.tenant;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 「物理租户 vs 生效租户」的分离（纯 POJO，无 Spring）。
 *
 * <p>本组测试固定切换租户功能的基础语义：{@code tenantId()} 决定读取哪一个会话 Cookie、
 * 决定登录登出归属哪个租户；{@code effectiveTenantId()} 决定数据读写归属哪个租户。
 * 两者合并为一个字段后，平台管理员切换到租户 B 时浏览器会请求并不存在的
 * {@code {前缀}_T{B}} Cookie，导致当前会话失效，且登出会清除租户 B 的会话台账。</p>
 */
class TenantContextActingTest {

    private static final Long HOME = 1L;
    private static final Long TARGET = 42L;

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("没有上下文：物理租户回落平台，但数据作用域拒绝作答")
    void withoutContextEffectiveRefusesToAnswer() {
        assertThrows(IllegalStateException.class, TenantContext::effectiveTenantId,
                "回落平台租户会让这一行以 tenant_id = 0 落库，变成全平台可见且不报错");
        assertEquals(TenantContext.PLATFORM_TENANT_ID, TenantContext.tenantId());
        assertNull(TenantContext.actingTenantId());
        assertFalse(TenantContext.isActingAsTenant());
    }

    @Test
    @DisplayName("未切换：生效租户与物理租户相同")
    void withoutSwitchEffectiveEqualsPhysical() {
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(HOME)
                .tenantCode("default")
                .build());

        assertEquals(HOME, TenantContext.effectiveTenantId());
        assertEquals("default", TenantContext.tenantCode());
        assertFalse(TenantContext.isActingAsTenant());
    }

    @Test
    @DisplayName("切换只改数据作用域：物理租户与租户编码一个字节都不动")
    void actingChangesEffectiveButNotPhysical() {
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(HOME)
                .tenantCode("default")
                .actingTenantId(TARGET)
                .actingTenantCode("acme")
                .platformAdmin(true)
                .build());

        assertEquals(TARGET, TenantContext.effectiveTenantId(),
                "业务读写必须落到切换目标，否则就是「界面显示 B、改动落在 A」这种不报错的错");
        assertEquals(HOME, TenantContext.tenantId(),
                "物理租户决定会话 Cookie 名与登录登出对象，跟着切换走等于平台管理员把自己踢下线");
        assertEquals("default", TenantContext.tenantCode(),
                "租户编码同样属于物理租户：它参与协议端点与 Cookie 名，不是数据作用域的标记");
        assertEquals("acme", TenantContext.actingTenantCode());
        assertTrue(TenantContext.isActingAsTenant());
    }

    @Test
    @DisplayName("runAs 必须清除继承的切换态：否则 effectiveTenantId 仍返回外层目标，runAs 不生效")
    void runAsClearsInheritedActing() {
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(HOME)
                .tenantCode("default")
                .actingTenantId(TARGET)
                .actingTenantCode("acme")
                .platformAdmin(true)
                .build());

        Object[] seen = new Object[2];
        TenantContext.runAs(7L, false, () -> {
            // 必须在 runAs 内部当场读：出栈就已经还原了
            seen[0] = TenantContext.effectiveTenantId();
            seen[1] = TenantContext.actingTenantId();
            return null;
        });

        assertEquals(7L, seen[0],
                "定时任务与初始化引导靠 runAs 指定租户；继承外层的切换会让它们写回管理员正在看的那个租户");
        assertNull(seen[1], "runAs 期间不该同时存在两个「目标租户」");

        // 出栈还原：外层仍处在以 TARGET 操作的状态
        assertEquals(HOME, TenantContext.tenantId());
        assertEquals(TARGET, TenantContext.effectiveTenantId());
    }

    @Test
    @DisplayName("没有上一层上下文时 runAs 结束后不留残余")
    void runAsWithoutPreviousContextLeavesNothingBehind() {
        TenantContext.runAs(7L, false, () -> TenantContext.effectiveTenantId());

        assertNull(TenantContext.get(),
                "ThreadLocal 泄漏会让同一条线程上的下一个请求带着上一个租户的上下文跑");
        assertThrows(IllegalStateException.class, TenantContext::effectiveTenantId);
    }
}
