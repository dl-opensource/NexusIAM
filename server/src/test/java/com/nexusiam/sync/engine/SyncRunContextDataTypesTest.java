package com.nexusiam.sync.engine;

import com.nexusiam.sync.SyncConstants;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link SyncRunContext#syncs(String)}：分类闸的唯一判定。
 *
 * <p>入站四阶段、删除检测、试跑计数、出站阶段全部复用这一个方法，因此它的两种边界必须固定：
 * 空/未勾选集合必须「全部执行」（NULL 语义，否则存量身份源升级后静默停摆），
 * 非空集合必须只放行勾选的那几类（漏判会变成「只同步组织却停用了全员」这类静默数据破坏）。</p>
 */
class SyncRunContextDataTypesTest {

    @Test
    @DisplayName("dataTypes 为 null：任何类都同步（存量 NULL 语义，行为与新增本列前一致）")
    void nullMeansSyncEverything() {
        SyncRunContext ctx = SyncRunContext.builder().build();

        assertTrue(ctx.syncs(SyncConstants.OBJECT_USER));
        assertTrue(ctx.syncs(SyncConstants.OBJECT_ORG));
        assertTrue(ctx.syncs(SyncConstants.OBJECT_USER_ORG));
        assertTrue(ctx.syncs(SyncConstants.OBJECT_ROLE));
    }

    @Test
    @DisplayName("dataTypes 为空集：等同不过滤，全部同步")
    void emptyMeansSyncEverything() {
        SyncRunContext ctx = SyncRunContext.builder().dataTypes(Set.of()).build();

        assertTrue(ctx.syncs(SyncConstants.OBJECT_PERMISSION));
        assertTrue(ctx.syncs(SyncConstants.OBJECT_ROLE_PERMISSION));
    }

    @Test
    @DisplayName("dataTypes 非空：只放过勾选的分类，其余一律跳过")
    void nonEmptyFiltersToSelectedOnly() {
        SyncRunContext ctx = SyncRunContext.builder()
                .dataTypes(Set.of(SyncConstants.OBJECT_ORG, SyncConstants.OBJECT_USER_ORG))
                .build();

        assertTrue(ctx.syncs(SyncConstants.OBJECT_ORG));
        assertTrue(ctx.syncs(SyncConstants.OBJECT_USER_ORG));
        assertFalse(ctx.syncs(SyncConstants.OBJECT_USER));
        assertFalse(ctx.syncs(SyncConstants.OBJECT_ROLE));
        assertFalse(ctx.syncs(SyncConstants.OBJECT_PERMISSION));
        assertFalse(ctx.syncs(SyncConstants.OBJECT_ROLE_PERMISSION));
    }
}
