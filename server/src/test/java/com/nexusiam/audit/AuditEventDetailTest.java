package com.nexusiam.audit;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link AuditEvent#addDetail} 对不可变 Map 的容忍度。
 *
 * <p>该约束不是代码风格问题：{@code AuditService.enrich} 在平台管理员切换租户时向 detail 补充
 * {@code actingTenantId} / {@code actorHomeTenantId}，而 {@code record()} 按设计忽略异常。
 * 调用方传入 {@code Map.of(...)} 且管理员正在切换租户时，该条审计记录会静默丢失，
 * 而它是事后唯一能确定操作者与生效租户的记录。</p>
 */
class AuditEventDetailTest {

    @Test
    @DisplayName("不可变 detail（Map.of）上追加：不抛异常，原有键值保留")
    void addDetailToleratesImmutableMap() {
        AuditEvent event = AuditEvent.builder()
                .eventType("user.import")
                .detail(Map.of("total", 3))
                .build();

        assertDoesNotThrow(() -> event.addDetail("actingTenantId", 42L),
                "Map.of 返回的是不可变实现，直接 put 会抛 UnsupportedOperationException");

        assertEquals(3, event.getDetail().get("total"));
        assertEquals(42L, event.getDetail().get("actingTenantId"));
    }

    @Test
    @DisplayName("拷贝只发生一次：第二次追加之后仍是同一个可变实例")
    void detailIsCopiedOnlyOnce() {
        AuditEvent event = AuditEvent.builder().detail(Map.of("a", 1)).build();

        event.addDetail("b", 2);
        Map<String, Object> afterFirst = event.getDetail();
        event.addDetail("c", 3);

        assertSame(afterFirst, event.getDetail(),
                "每次追加都重新拷贝一遍的话，长明细会在热路径上反复分配");
        assertEquals(3, event.getDetail().size());
    }

    @Test
    @DisplayName("detail 缺省时按插入顺序追加，同一请求内的字段顺序可预测")
    void addDetailKeepsInsertionOrder() {
        AuditEvent event = AuditEvent.builder().build();

        event.addDetail("actingTenantId", 42L).addDetail("actorHomeTenantId", 1L);

        assertTrue(event.getDetail() instanceof LinkedHashMap,
                "入库顺序不必与哈希一致（AuditCanonical 会递归排序），但同一次请求内要可预测，"
                        + "否则排查时同一组字段一会儿在前、一会儿在后");
        assertEquals(List.of("actingTenantId", "actorHomeTenantId"),
                List.copyOf(event.getDetail().keySet()));
    }

    @Test
    @DisplayName("detail 的键顺序不影响规范化载荷：哈希只认内容")
    void canonicalPayloadIgnoresDetailOrder() {
        Map<String, Object> forward = new LinkedHashMap<>();
        forward.put("actingTenantId", 42L);
        forward.put("actorHomeTenantId", 1L);
        Map<String, Object> backward = new LinkedHashMap<>();
        backward.put("actorHomeTenantId", 1L);
        backward.put("actingTenantId", 42L);

        AuditEvent a = AuditEvent.builder().eventType("user.update").detail(forward).build();
        AuditEvent b = AuditEvent.builder().eventType("user.update").detail(backward).build();

        /*
         * 这一条才是「Map.of 能不能用」的真正答案：校验端只能看到 MySQL 回读的 detail，
         * 而 JSON 列会按自己的规则重排键。规范化如果不对键排序，一条完好的记录会被
         * 算成篡改——这正是必须排序、而不是必须保持插入顺序的原因。
         */
        assertEquals(a.canonicalPayload(), b.canonicalPayload(),
                "规范化载荷随键顺序变化的话，Map.of 的未定义遍历顺序会直接破坏哈希链校验");
    }
}
