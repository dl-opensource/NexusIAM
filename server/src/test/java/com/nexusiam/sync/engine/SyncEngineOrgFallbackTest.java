package com.nexusiam.sync.engine;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * 增量同步解析不出组织时，主组织该写成什么（纯函数，不起 Spring）。
 *
 * <p>{@code SyncEngine.resolveOrgIds} 只查<b>本轮内存里</b>的组织映射表。于是「解析结果为空」
 * 在两种轮次里含义完全不同：全量轮次源确实枚举了每一个部门，空就是真的空；
 * 增量轮次只 SELECT 了水位之后有变化的行，空的意思仅仅是<b>本轮没选中这个用户的部门</b>。</p>
 *
 * <p>把两者都兜到落地根组织，后果是一次增量同步在 SOURCE_WINS 下把所有本轮未被选中的人
 * 从原部门搬到根组织——不报错、不留痕，只有人事在月底对花名册时才发现。</p>
 */
class SyncEngineOrgFallbackTest {

    private static final Long TARGET_ORG_ID = 30L;

    @Test
    @DisplayName("增量轮次解析不出组织：主组织留空，不把人搬到落地根组织")
    void anIncrementalRoundLeavesThePrimaryOrgAlone() {
        assertNull(SyncEngine.fallbackPrimaryOrgId(true, TARGET_ORG_ID),
                "null 会让 UserService.upsertFromSource 的 orgTouched 守卫整块跳过"
                        + "（它要求 primaryOrgId != null || orgIds != null），"
                        + "而 primaryOrgId 又刻意不在 CLEARABLE_USER_FIELDS 里，"
                        + "所以既不会被重新绑定、也不会被清空。写成落地根组织的话，"
                        + "一次增量同步就会把所有本轮未被选中的人从原部门搬到根组织");
    }

    @Test
    @DisplayName("全量轮次解析不出组织：仍然落到落地根组织，此时源确实枚举了每一个部门")
    void aFullRoundStillFallsBackToTheLandingRoot() {
        assertEquals(TARGET_ORG_ID, SyncEngine.fallbackPrimaryOrgId(false, TARGET_ORG_ID),
                "全量轮次的空是真的空。这一档不能跟着增量一起改成 null，"
                        + "否则新建的用户会落在没有任何组织归属的状态里");
    }

    @Test
    @DisplayName("落地根组织本身没配时，全量轮次也只能给出 null——不能造一个 0 或负数出来")
    void aMissingLandingRootYieldsNullEvenOnAFullRound() {
        assertNull(SyncEngine.fallbackPrimaryOrgId(false, null));
        assertNull(SyncEngine.fallbackPrimaryOrgId(true, null));
    }
}
