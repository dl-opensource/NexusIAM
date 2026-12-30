package com.nexusiam.app.provisioning;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.support.UserStatusFlow;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SCIM 载荷与查重表达式的契约。
 *
 * <p>每一条都对应一类重试无法修复的下游脏数据：externalId 取自可变字段、
 * 查重属性与查重值不匹配、停用载荷删除了姓名、过滤表达式未转义导致 400。
 * 它们不会在控制台报错，只表现为下游系统新增重复账号或改名后重复建号。</p>
 */
class ScimUserPayloadTest {

    @Test
    @DisplayName("externalId 恒取 uuid，与 matchAttribute 选什么无关")
    void externalIdAlwaysUsesUuid() {
        UserEntity user = user();
        assertEquals("uuid-1", ScimUserPayload.externalId(user));

        ProvisioningConfig byName = config(ProvisioningConfig.MATCH_ATTRIBUTE_USER_NAME);
        Map<String, Object> body = ScimUserPayload.build(user, null);
        assertEquals("uuid-1", body.get("externalId"),
                "按 userName 查重时载荷里的 externalId 仍应是 uuid，否则切换匹配方式后无法识别历史账号");
        assertEquals("zhangsan", ScimUserPayload.matchValue(byName, user));
    }

    @Test
    @DisplayName("uuid 为空时回落到 u-{id}，避免一次未执行的迁移中断整条投递链")
    void externalIdFallsBackToLocalId() {
        UserEntity user = user();
        user.setUuid(null);
        assertEquals("u-500", ScimUserPayload.externalId(user));
    }

    @Test
    @DisplayName("查重属性与查重值同步回落：选了 email 但没填邮箱时改成按 externalId")
    void matchAttributeFallsBackTogetherWithValue() {
        UserEntity user = user();
        user.setEmail(null);
        ProvisioningConfig byEmail = config(ProvisioningConfig.MATCH_ATTRIBUTE_EMAIL);

        assertEquals(ProvisioningConfig.MATCH_ATTRIBUTE_EXTERNAL_ID,
                ScimUserPayload.effectiveAttribute(byEmail, user));
        assertEquals("uuid-1", ScimUserPayload.matchValue(byEmail, user),
                "属性回落成 externalId 时值也必须是 externalId，否则会拿 uuid 去 emails.value 上查");
    }

    @Test
    @DisplayName("待激活账号在下游是启用的：它还没有口令，但账号本身应该存在")
    void pendingActivationCountsAsActive() {
        UserEntity user = user();
        user.setStatus(UserStatusFlow.PENDING_ACTIVATION);
        assertTrue(ScimUserPayload.active(user));

        user.setStatus(UserStatusFlow.SUSPENDED);
        assertFalse(ScimUserPayload.active(user));
    }

    @Test
    @DisplayName("锁定不算下游停用：锁定期内的任何一次 UPSERT 都不能把账号停掉")
    void lockedStaysActiveDownstream() {
        UserEntity user = user();
        user.setStatus(UserStatusFlow.LOCKED);

        assertTrue(ScimUserPayload.active(user),
                "锁定只终止会话与令牌；此处若判定为停用，修改昵称即可导致下游账号被停用");
        assertEquals(Boolean.TRUE, JsonUtils.toMap(ScimUserPayload.toJson(
                ScimUserPayload.build(user, null))).get("active"));

        user.setStatus(UserStatusFlow.OFFBOARDED);
        assertFalse(ScimUserPayload.active(user), "只有离职才判定为停用");
    }

    @Test
    @DisplayName("停用只翻转 active，其余字段原样保留（PUT 是全量替换）")
    void withActiveKeepsOtherFields() {
        String json = JsonUtils.toJson(ScimUserPayload.build(user(), null));

        String deactivated = ScimUserPayload.withActive(json, false);

        Map<String, Object> body = JsonUtils.toMap(deactivated);
        assertEquals(Boolean.FALSE, body.get("active"));
        assertEquals("张三", body.get("displayName"));
        assertEquals("zhangsan@example.com", ((Map<?, ?>) ((java.util.List<?>) body.get("emails")).get(0)).get("value"));
    }

    @Test
    @DisplayName("没有历史载荷时返回 null，由调用方决定改用最小载荷")
    void withActiveReturnsNullForBlankPayload() {
        assertNull(ScimUserPayload.withActive(null, false));
        assertNull(ScimUserPayload.withActive("  ", false));
    }

    @Test
    @DisplayName("最小载荷必须带 userName：SCIM 服务端会因缺它直接 400")
    void minimalPayloadKeepsUserName() {
        Map<String, Object> body = JsonUtils.toMap(ScimUserPayload.minimalPayload("uuid-1", "gone.user", false));
        assertEquals("gone.user", body.get("userName"));
        assertEquals("uuid-1", body.get("externalId"));
        assertEquals(Boolean.FALSE, body.get("active"));
    }

    @Test
    @DisplayName("过滤表达式：email 走 emails.value，引号与反斜杠按 RFC 7644 转义")
    void filterUsesScimPathsAndEscapesLiterals() {
        assertEquals("externalId eq \"uuid-1\"",
                ScimUserPayload.filter(ProvisioningConfig.MATCH_ATTRIBUTE_EXTERNAL_ID, "uuid-1"));
        assertEquals("userName eq \"zhangsan\"",
                ScimUserPayload.filter(ProvisioningConfig.MATCH_ATTRIBUTE_USER_NAME, "zhangsan"));
        assertEquals("emails.value eq \"a@b.com\"",
                ScimUserPayload.filter(ProvisioningConfig.MATCH_ATTRIBUTE_EMAIL, "a@b.com"));

        String escaped = ScimUserPayload.filter(ProvisioningConfig.MATCH_ATTRIBUTE_USER_NAME, "a\"b\\c");
        assertEquals("userName eq \"a\\\"b\\\\c\"", escaped);
    }

    // ------------------------------------------------------------------ 夹具

    private static UserEntity user() {
        UserEntity user = new UserEntity();
        user.setId(500L);
        user.setTenantId(1L);
        user.setUuid("uuid-1");
        user.setUsername("zhangsan");
        user.setDisplayName("张三");
        user.setEmail("zhangsan@example.com");
        user.setStatus(UserStatusFlow.ACTIVE);
        return user;
    }

    private static ProvisioningConfig config(String matchAttribute) {
        return ProvisioningConfig.parse(Map.of(
                ProvisioningConfig.ENDPOINT, "https://crm.example.com/scim/v2",
                ProvisioningConfig.MATCH_ATTRIBUTE, matchAttribute));
    }
}
