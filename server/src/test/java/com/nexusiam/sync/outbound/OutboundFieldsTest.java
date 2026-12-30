package com.nexusiam.sync.outbound;

import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.DatabasePushPlan;
import com.nexusiam.sync.connector.ObjectSyncConfig;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code OutboundFields}：六类出站对象的字段词表与展示名。
 *
 * <p>词表是保存期校验与控制台下拉的<b>唯一</b>依据，所以这里固定的是四件会导致两侧不一致的事：</p>
 * <ul>
 *   <li>用户这一类必须原样就是 {@link DatabasePushPlan#PUSH_FIELDS}，不是另行维护的一份
 *       （{@link #theUserVocabularyIsThePushVocabularyItself}）；</li>
 *   <li>每一类的入站定位字段都必须能在自己的词表里找到，否则 {@code requireInboundKeys}
 *       那道闸门会提出一个<b>无法满足</b>的要求（{@link #everyInboundLocatorIsInTheVocabulary}）；</li>
 *   <li>「只出站」名单里的每个名字都还得在词表里，且不能与入站定位字段重叠 ——
 *       字段改名后留下一个无效条目，等于真正只出站的那个字段失去标记
 *       （{@link #outboundOnlyFieldsAreNamedAndInTheVocabulary}、
 *       {@link #noInboundLocatorIsMarkedOutboundOnly}）；</li>
 *   <li>展示名绝不返回 {@code null}：明细表里一行没有名字的记录会使管理员无法判断是哪条数据推送失败
 *       （{@link #aNamelessObjectStillGetsADisplayName}）。</li>
 * </ul>
 */
class OutboundFieldsTest {

    // ============================== 词表 ==============================

    @Test
    @DisplayName("用户这一类的词表原样就是推送词表，不是另行维护的一份")
    void theUserVocabularyIsThePushVocabularyItself() {
        assertSame(DatabasePushPlan.PUSH_FIELDS, OutboundFields.namesOf(SyncConstants.OBJECT_USER),
                "那份词表已经有 33 个测试覆盖，重复一份会在某个字段上产生不一致");

        Set<String> unified = new java.util.LinkedHashSet<>(DatabasePushPlan.PUSH_FIELDS);
        unified.addAll(ObjectSyncConfig.USER_INBOUND_ONLY);
        assertEquals(unified, ObjectSyncConfig.vocabularyOf(SyncConstants.OBJECT_USER),
                "统一映射两个方向共用，所以它是推送词表的超集；出站那一腿由 outboundColumnByField 剔除多出来的两个");
    }

    @Test
    @DisplayName("五类非用户对象的词表与统一配置读到的完全一致：两侧读同一份")
    void nonUserVocabulariesAreSharedWithTheSaveTimeGate() {
        for (String objectType : List.of(SyncConstants.OBJECT_ORG, SyncConstants.OBJECT_USER_ORG,
                SyncConstants.OBJECT_ROLE, SyncConstants.OBJECT_PERMISSION,
                SyncConstants.OBJECT_ROLE_PERMISSION)) {
            assertEquals(OutboundFields.namesOf(objectType), ObjectSyncConfig.vocabularyOf(objectType),
                    objectType + " 的词表在保存期与下拉里必须是同一份");
            assertFalse(OutboundFields.namesOf(objectType).isEmpty(), objectType + " 没有词表就等于拒绝一切映射");
        }
    }

    @Test
    @DisplayName("未知类型返回空集：调用方据此拒绝，而不是放行一切")
    void unknownTypesGetAnEmptyVocabulary() {
        assertTrue(OutboundFields.of("GROUP").isEmpty());
        assertTrue(OutboundFields.namesOf("GROUP").isEmpty());
    }

    @Test
    @DisplayName("每一类的入站定位字段都在自己的词表里：闸门不许提出一个填不出来的要求")
    void everyInboundLocatorIsInTheVocabulary() {
        for (String objectType : ObjectSyncConfig.OBJECT_TYPES) {
            Set<String> vocabulary = ObjectSyncConfig.vocabularyOf(objectType);
            for (List<String> group : ObjectSyncConfig.inboundKeyGroupsOf(objectType)) {
                assertTrue(group.stream().anyMatch(vocabulary::contains),
                        objectType + " 要求映射 " + group + " 里至少一个，但词表里一个都没有: " + vocabulary);
            }
        }
    }

    @Test
    @DisplayName("关系类没有可推的自增 ID：身份由两端自然键构成")
    void relationVocabulariesCarryBothEnds() {
        Set<String> userOrg = OutboundFields.namesOf(SyncConstants.OBJECT_USER_ORG);
        assertTrue(userOrg.containsAll(List.of("userExternalId", "userUuid", "username",
                "orgExternalId", "orgCode", "orgName")), userOrg.toString());
        assertFalse(userOrg.contains("id"), "nxi_user_org.id 在外部库里没有任何意义，推过去只是占一列");

        Set<String> rolePermission = OutboundFields.namesOf(SyncConstants.OBJECT_ROLE_PERMISSION);
        assertEquals(Set.of("roleExternalId", "roleCode", "permissionExternalId", "permissionCode", "effect"),
                rolePermission);
    }

    @Test
    @DisplayName("每个字段的说明都不许是空的承诺：label 必填，hint 可选")
    void everyFieldHasALabel() {
        for (String objectType : List.of(SyncConstants.OBJECT_ORG, SyncConstants.OBJECT_USER_ORG,
                SyncConstants.OBJECT_ROLE, SyncConstants.OBJECT_PERMISSION,
                SyncConstants.OBJECT_ROLE_PERMISSION)) {
            for (OutboundFields.Field field : OutboundFields.of(objectType)) {
                assertFalse(field.name().isBlank(), objectType + " 有一个没有名字的字段");
                assertFalse(field.label().isBlank(), objectType + "." + field.name() + " 没有中文标签");
            }
        }
    }

    // ============================== 方向 ==============================

    @Test
    @DisplayName("只出站不入站的字段逐个点名，且每一个都在自己那一类的词表里")
    void outboundOnlyFieldsAreNamedAndInTheVocabulary() {
        assertEquals(Set.of("id", "path", "level", "leaderUsername", "status"),
                OutboundFields.outboundOnlyOf(SyncConstants.OBJECT_ORG));
        assertEquals(Set.of("userUuid", "orgName"),
                OutboundFields.outboundOnlyOf(SyncConstants.OBJECT_USER_ORG));
        assertEquals(Set.of("id", "maxMembers", "reviewIntervalDays"),
                OutboundFields.outboundOnlyOf(SyncConstants.OBJECT_ROLE));
        assertEquals(Set.of("id"), OutboundFields.outboundOnlyOf(SyncConstants.OBJECT_PERMISSION));
        assertEquals(Set.of("roleCode", "permissionCode"),
                OutboundFields.outboundOnlyOf(SyncConstants.OBJECT_ROLE_PERMISSION));

        for (String objectType : List.of(SyncConstants.OBJECT_ORG, SyncConstants.OBJECT_USER_ORG,
                SyncConstants.OBJECT_ROLE, SyncConstants.OBJECT_PERMISSION,
                SyncConstants.OBJECT_ROLE_PERMISSION)) {
            assertTrue(OutboundFields.namesOf(objectType).containsAll(OutboundFields.outboundOnlyOf(objectType)),
                    objectType + " 的方向名单里有词表外的名字：字段改名后它会变成一个永不生效的死条目，"
                            + "而真正只出站的那个字段反倒失去标记");
        }
    }

    @Test
    @DisplayName("入站定位字段一律不在只出站名单里：闸门不许要求映射一个入站读不到的列")
    void noInboundLocatorIsMarkedOutboundOnly() {
        for (String objectType : ObjectSyncConfig.OBJECT_TYPES) {
            Set<String> outboundOnly = OutboundFields.outboundOnlyOf(objectType);
            for (List<String> group : ObjectSyncConfig.inboundKeyGroupsOf(objectType)) {
                assertTrue(group.stream().noneMatch(outboundOnly::contains),
                        objectType + " 把 " + group + " 当入站定位字段，却又把它标成只出站");
            }
        }
    }

    @Test
    @DisplayName("USER 与未知类型都没有条目：用户那一类的方向标记由 provider 自己维护")
    void theUserTypeCarriesNoEntryHere() {
        assertTrue(OutboundFields.outboundOnlyOf(SyncConstants.OBJECT_USER).isEmpty(),
                "用户的入站专用字段是 hireDate / lastModified，出站专用的是 id 与 attributes.*，"
                        + "两份都长在用户特有的语义上，由 SyncPushFieldProvider 打标");
        assertTrue(OutboundFields.outboundOnlyOf("GROUP").isEmpty());
    }

    // ============================== 展示名 ==============================

    @Test
    @DisplayName("对象类型的人话名称；未知类型原样回显，不猜")
    void labels() {
        assertEquals("用户", OutboundFields.labelOf(SyncConstants.OBJECT_USER));
        assertEquals("组织", OutboundFields.labelOf(SyncConstants.OBJECT_ORG));
        assertEquals("用户组织关系", OutboundFields.labelOf(SyncConstants.OBJECT_USER_ORG));
        assertEquals("角色", OutboundFields.labelOf(SyncConstants.OBJECT_ROLE));
        assertEquals("权限点", OutboundFields.labelOf(SyncConstants.OBJECT_PERMISSION));
        assertEquals("角色权限关系", OutboundFields.labelOf(SyncConstants.OBJECT_ROLE_PERMISSION));
        assertEquals("GROUP", OutboundFields.labelOf("GROUP"));
        assertEquals("对象", OutboundFields.labelOf(null));
    }

    @Test
    @DisplayName("非关系类按 编码 → 名称 → 外部 ID → 自增 ID 取第一个非空值")
    void displayNameFallsBackInAFixedOrder() {
        assertEquals("AUDITOR", OutboundFields.displayName(
                object(SyncConstants.OBJECT_ROLE, Map.of("code", "AUDITOR", "name", "审计员"))));
        assertEquals("审计员", OutboundFields.displayName(
                object(SyncConstants.OBJECT_ROLE, Map.of("name", "审计员", "externalId", "r1"))));
        assertEquals("r1", OutboundFields.displayName(
                object(SyncConstants.OBJECT_ROLE, Map.of("externalId", "r1", "id", 5L))));
        assertEquals("5", OutboundFields.displayName(object(SyncConstants.OBJECT_ROLE, Map.of("id", 5L))));
    }

    @Test
    @DisplayName("关系类展示成「两端各取一个最能认出来的键」")
    void relationDisplayNamesShowBothEnds() {
        assertEquals("alice → SALES", OutboundFields.displayName(object(SyncConstants.OBJECT_USER_ORG,
                Map.of("username", "alice", "userUuid", "u-1", "orgCode", "SALES", "orgName", "销售部"))));
        assertEquals("u-1 → 销售部", OutboundFields.displayName(object(SyncConstants.OBJECT_USER_ORG,
                Map.of("userUuid", "u-1", "orgName", "销售部"))));
        assertEquals("AUDITOR → user:read", OutboundFields.displayName(object(
                SyncConstants.OBJECT_ROLE_PERMISSION,
                Map.of("roleCode", "AUDITOR", "permissionCode", "user:read", "effect", "ALLOW"))));
    }

    @Test
    @DisplayName("一个值都没有的对象也要有展示名，绝不返回 null")
    void aNamelessObjectStillGetsADisplayName() {
        assertEquals("(空)", OutboundFields.displayName(object(SyncConstants.OBJECT_ROLE, Map.of())));
        assertEquals("(空) → (空)", OutboundFields.displayName(
                object(SyncConstants.OBJECT_USER_ORG, Map.of())));
        assertEquals("(未知对象)", OutboundFields.displayName(null));
        // 值为 null 与值缺失同样落到「(空)」：装配时算不出来的列是允许推 NULL 的
        Map<String, Object> nulls = new LinkedHashMap<>();
        nulls.put("code", null);
        nulls.put("name", "  ");
        assertEquals("(空)", OutboundFields.displayName(object(SyncConstants.OBJECT_ROLE, nulls)));
    }

    // ============================== 载荷 ==============================

    @Test
    @DisplayName("载荷允许 null 值：「这一列推空」与「这一列不推」是两件事")
    void thePayloadAllowsNullValues() {
        Map<String, Object> values = new LinkedHashMap<>();
        values.put("code", "AUDITOR");
        values.put("externalId", null);
        OutboundObject object = new OutboundObject(SyncConstants.OBJECT_ROLE, values);

        assertEquals("AUDITOR", object.value("code"));
        assertNull(object.value("externalId"));
        assertTrue(object.values().containsKey("externalId"),
                "换成 Map.copyOf 会让一个空组织列表变成启动期异常");
        assertNull(object.value("不在词表里的字段"));
        assertThrows(UnsupportedOperationException.class, () -> object.values().put("code", "x"));
    }

    @Test
    @DisplayName("没有对象类型的载荷直接拒，缺 values 按空表处理")
    void thePayloadRejectsABlankObjectType() {
        assertThrows(IllegalArgumentException.class, () -> new OutboundObject(null, Map.of()));
        assertThrows(IllegalArgumentException.class, () -> new OutboundObject("  ", Map.of()));
        assertTrue(new OutboundObject(SyncConstants.OBJECT_ROLE, null).values().isEmpty());
    }

    private static OutboundObject object(String objectType, Map<String, Object> values) {
        return new OutboundObject(objectType, values);
    }
}
