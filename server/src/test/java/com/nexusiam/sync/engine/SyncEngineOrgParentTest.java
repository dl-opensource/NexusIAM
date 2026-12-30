package com.nexusiam.sync.engine;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * 同步落地组织时，父级该怎么算（纯函数，不起 Spring）。
 *
 * <p>要防的症状：飞书侧「公司 → 研发部 / 产品部」两层，同步后研发部、产品部不是挂在
 * 引导创建的根组织（{@code code = ROOT}）下面，而是与它<b>平级</b>，形成两棵组织树。</p>
 *
 * <p>成因在飞书报文：根部门固定是 {@code "0"}，其下第一层部门的 {@code parent_department_id}
 * 就是 {@code "0"}，连接器把它归一成「没有父级」。而 {@code OrgService.upsertFromSource}
 * 把 {@code parentId = null} 归成 {@code parent_id = 0} —— 那正是「顶级组织」的写法。
 * 所以父级必须在这里兜到租户根组织，不能把 null 传下去。</p>
 */
class SyncEngineOrgParentTest {

    private static final Long TARGET_ORG_ID = 30L;
    private static final Long ROOT_ORG_ID = 1L;
    private static final Long RESOLVED_PARENT_ID = 42L;

    @Test
    @DisplayName("源侧顶级组织：挂到配置的落地组织下")
    void aTopLevelOrgLandsUnderTheConfiguredTarget() {
        assertEquals(TARGET_ORG_ID, SyncEngine.orgParentId(TARGET_ORG_ID, ROOT_ORG_ID, true, null),
                "配了 targetOrgId 就以它为准，租户根组织只是它没配时的兜底");
    }

    @Test
    @DisplayName("源侧顶级组织且没配落地组织：挂到租户根组织，而不是再建一个顶级组织")
    void aTopLevelOrgFallsBackToTheTenantRoot() {
        assertEquals(ROOT_ORG_ID, SyncEngine.orgParentId(null, ROOT_ORG_ID, true, null),
                "返回 null 会一路传到 OrgService.upsertFromSource，在那里变成 parent_id = 0 ——"
                        + "也就是第二个「公司」，与根组织平级。飞书根部门下的第一层部门走的就是这一档");
    }

    @Test
    @DisplayName("父级在本轮已落地：用它，两个兜底都不该抢在它前面")
    void aResolvedParentWins() {
        assertEquals(RESOLVED_PARENT_ID,
                SyncEngine.orgParentId(TARGET_ORG_ID, ROOT_ORG_ID, false, RESOLVED_PARENT_ID),
                "显式父子关系优先，否则整棵子树都会被压平到落地组织下");
    }

    @Test
    @DisplayName("父级标识本轮解不出：回落到落地组织，不是把部门搬成顶级")
    void anUnresolvedParentFallsBackInsteadOfPromoting() {
        assertEquals(TARGET_ORG_ID, SyncEngine.orgParentId(TARGET_ORG_ID, ROOT_ORG_ID, false, null),
                "增量轮次可能只读到部分部门，父级不在本批时也要挂在一个真实组织下");
        assertEquals(ROOT_ORG_ID, SyncEngine.orgParentId(null, ROOT_ORG_ID, false, null));
    }

    @Test
    @DisplayName("租户里连根组织都没有：只能返回 null，不造 0 或负数出来")
    void withoutAnyLandingOrgItStaysNull() {
        assertNull(SyncEngine.orgParentId(null, null, true, null),
                "此时落库仍是 parent_id = 0，没有可挂的父级；伪造一个 0 会变成「指向不存在的组织」");
    }
}
