package com.nexusiam.sync.connector;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 固定 {@code id} 与 {@code uuid} 作为<b>出站</b>推送字段的行为。
 *
 * <p>两个字段都是「只出不进」：推送后让对方保存一个回指本站的稳定引用，
 * 入站方向上则刻意没有它们（那一侧由 {@code FieldMapperUuidTargetTest} 覆盖）。
 * 这里要防的是三件不会报错的事：</p>
 * <ul>
 *   <li><b>取值取错</b>：{@code valueOf} 的 switch 少一个分支就会落进 {@code default} 抛
 *       {@code IllegalStateException}，那是每轮推送每个用户都失败，可见；
 *       但分支写错、比如 {@code case "uuid" -> user.getExternalId()}，推送的就是一串
 *       形式上完全合法的外部 ID，对方拿它当关联键，<b>永远无法回指同一个用户</b>。</li>
 *   <li><b>占位符与绑定值对不上</b>：MySQL 形态下非主键列的值要重复绑定两遍
 *       （INSERT 一遍、UPDATE 一遍），多一个字段就多一次错位的机会。错一位不会报错，
 *       只会让某两列的值互换。</li>
 *   <li><b>空值被写成空串</b>：主键列为空时 {@code ON DUPLICATE KEY UPDATE} 不触发，
 *       若目标表主键又是自增列，每轮同步都会插出一条新行。</li>
 * </ul>
 */
class DatabasePushPlanIdUuidTest {

    private static final String UUID = "3f9a1c7b6d5e4f20817a6b5c4d3e2f10";
    private static final long USER_ID = 11L;

    @Test
    @DisplayName("id 与 uuid 都可以充当对方的主键列，取到的分别是数据库主键与 uuid")
    void idAndUuidCanServeAsTheRemotePrimaryKeyColumn() {
        DatabasePushPlan byUuid = plan("iam_uuid", mapping("uuid", "iam_uuid", "username", "user_name"));
        DatabasePushPlan byId = plan("iam_id", mapping("id", "iam_id", "username", "user_name"));

        assertEquals(UUID, byUuid.primaryKeyValue(user(UUID)),
                "uuid 档取到的不是 uuid：对方按这一列定位目标行，取错就会把 A 的资料写进 B");
        assertEquals(USER_ID, byId.primaryKeyValue(user(UUID)), "id 档取到的不是 nxi_user.id");
        assertEquals(List.of("uuid", "username"), byUuid.fields());
        assertEquals(List.of("id", "username"), byId.fields());
    }

    @Test
    @DisplayName("两个字段也可以只是普通列：MySQL 形态下重复绑定的那一份取值与第一份逐位相同")
    void idAndUuidCanBeOrdinaryColumnsAlongsideTheKey() {
        DatabasePushPlan plan = plan("ext_id", mapping(
                "externalId", "ext_id",
                "uuid", "iam_uuid",
                "id", "iam_id",
                "username", "user_name"));

        assertEquals(List.of("ext_id", "iam_uuid", "iam_id", "user_name"), plan.columns(),
                "主键列必须排在最前，values() 与占位符靠这个顺序对齐");
        assertEquals(List.of("e-1", UUID, USER_ID, "u-1", UUID, USER_ID, "u-1"), plan.values(user(UUID)),
                "MySQL 的 ON DUPLICATE KEY UPDATE 用占位符把非主键列再绑一遍，"
                        + "错一位不会报错，只会让某两列的值互换");
        assertEquals(placeholders(plan.sql()), plan.values(user(UUID)).size(),
                "绑定值个数与语句里的 ? 不等，PreparedStatement 会在运行时报参数下标越界");
        assertTrue(plan.sql().contains("ON DUPLICATE KEY UPDATE iam_uuid = ?, iam_id = ?, user_name = ?"),
                "主键列不该出现在更新子句里: " + plan.sql());
    }

    @Test
    @DisplayName("字段名大小写不敏感，且归一成词表里的那一种拼写")
    void fieldNamesAreNormalizedToTheVocabularySpelling() {
        DatabasePushPlan plan = plan("iam_uuid", mapping("UUID", "iam_uuid", "Id", "iam_id"));

        assertEquals(List.of("uuid", "id"), plan.fields(),
                "归一化没做：valueOf 的 switch 只认词表里那一种拼写，"
                        + "留着大写形态就会在推送时抛「未知的推送字段」");
        assertEquals(List.of(UUID, USER_ID, USER_ID), plan.values(user(UUID)),
                "MySQL 形态下非主键列的值要重复绑定两遍，这里是 iam_id 那一列");
    }

    @Test
    @DisplayName("认不出来的字段名被拒绝，且报错里列出整个词表（含 id 与 uuid）")
    void anUnknownFieldIsRejectedWithTheWholeVocabularyInTheMessage() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> plan("iam_uuid", mapping("userId", "iam_id", "uuid", "iam_uuid")));

        assertTrue(e.getMessage().contains("userId"), "报错要点名认不出来的那个字段: " + e.getMessage());
        assertTrue(e.getMessage().contains("id, uuid, externalId"),
                "报错要把可选字段一并列出来 —— 管理员看到「不支持」却不知道能填什么，"
                        + "而下拉框与这份词表必须是同一份: " + e.getMessage());
    }

    @Test
    @DisplayName("uuid 缺失时推 null，不推空串；主键列取不到值时调用方必须跳过这个用户")
    void aMissingValueIsPushedAsNullNotAsAnEmptyString() {
        DatabasePushPlan plan = plan("ext_id", mapping("externalId", "ext_id", "uuid", "iam_uuid"));

        assertEquals(Arrays.asList("e-1", null, null), plan.values(user(null)),
                "空值被写成空串的话，对方那一列会从 NULL 变成 ''，"
                        + "而 '' 是一个合法的、可以和别行相等的值");
        DatabasePushPlan byUuid = plan("iam_uuid", mapping("uuid", "iam_uuid", "username", "user_name"));
        assertNull(byUuid.primaryKeyValue(user(null)),
                "主键为空时 ON DUPLICATE KEY UPDATE 不会触发，若目标表主键又是自增列，"
                        + "每轮同步都会插出一条新行——调用方必须据此跳过这个用户，而不是照写");
    }

    // ==================== 夹具 ====================

    private static DatabasePushPlan plan(String primaryKeyColumn, Map<String, String> columnByField) {
        return DatabasePushPlan.build(DatabasePushPlan.Dialect.MYSQL, "iam_user", primaryKeyColumn,
                columnByField, "ACTIVE", "DISABLED");
    }

    /** 用 LinkedHashMap：列顺序就是绑定顺序，Map.of 会打乱它，断言就每次都不一样。 */
    private static Map<String, String> mapping(String... fieldThenColumn) {
        Map<String, String> map = new LinkedHashMap<>();
        for (int i = 0; i < fieldThenColumn.length; i += 2) {
            map.put(fieldThenColumn[i], fieldThenColumn[i + 1]);
        }
        return map;
    }

    private static OutboundUser user(String uuid) {
        return OutboundUser.builder()
                .userId(USER_ID)
                .externalId("e-1")
                .username("u-1")
                .uuid(uuid)
                .status("ACTIVE")
                .build();
    }

    private static int placeholders(String sql) {
        int count = 0;
        for (int i = 0; i < sql.length(); i++) {
            if (sql.charAt(i) == '?') {
                count++;
            }
        }
        return count;
    }
}
