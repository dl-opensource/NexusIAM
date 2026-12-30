package com.nexusiam.app.provisioning;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code provisioning_config} 的解析契约：缺 endpoint 时不得返回形式上完整的配置对象。
 *
 * <p>返回 {@code null} 而不是一个带空 endpoint 的对象，使唯一的分支点落在调用方：
 * 入队时跳过、出站时记 SKIPPED、手工同步直接 400。返回不完整对象时，
 * 这三种情形需各自判空 endpoint，漏掉任何一处都会向 {@code null} 发起请求。</p>
 */
class ProvisioningConfigTest {

    @Test
    @DisplayName("没有 endpoint 时解析结果为 null")
    void missingEndpointYieldsNull() {
        assertNull(ProvisioningConfig.parse(Map.of()));
        assertNull(ProvisioningConfig.parse(Map.of(ProvisioningConfig.ENDPOINT, "   ")));
        assertNull(ProvisioningConfig.parse(null));
    }

    @Test
    @DisplayName("缺省值：Authorization/Bearer、externalId、停用即禁用、不删号、10 秒超时")
    void defaultsAreSafe() {
        ProvisioningConfig config = ProvisioningConfig.parse(Map.of(
                ProvisioningConfig.ENDPOINT, "https://crm.example.com/scim/v2"));

        assertEquals(ProvisioningConfig.DEFAULT_AUTH_HEADER, config.authHeaderName());
        assertEquals(ProvisioningConfig.DEFAULT_AUTH_SCHEME, config.authScheme());
        assertEquals(ProvisioningConfig.MATCH_ATTRIBUTE_EXTERNAL_ID, config.matchAttribute());
        assertTrue(config.deactivateOnSuspend(), "默认要停用：下游账号继续可用才是危险的默认值");
        assertEquals(false, config.deleteOnRemove());
        assertEquals(ProvisioningConfig.DEFAULT_TIMEOUT_MS, config.timeoutMs());
        assertNull(config.bearerToken());
    }

    @Test
    @DisplayName("matchAttribute 只接受白名单取值，非法值回落到 externalId")
    void matchAttributeIsWhitelisted() {
        assertEquals(ProvisioningConfig.MATCH_ATTRIBUTE_USER_NAME,
                ProvisioningConfig.parse(config(ProvisioningConfig.MATCH_ATTRIBUTE_USER_NAME)).matchAttribute());
        assertEquals(ProvisioningConfig.MATCH_ATTRIBUTE_EMAIL,
                ProvisioningConfig.parse(config(ProvisioningConfig.MATCH_ATTRIBUTE_EMAIL)).matchAttribute());
        // 下游支持任意路径，但本平台只承诺这三个；不加限制会使过滤表达式拼出任意内容
        assertEquals(ProvisioningConfig.DEFAULT_MATCH_ATTRIBUTE,
                ProvisioningConfig.parse(config("emails[type eq \"work\"].value")).matchAttribute());
    }

    @Test
    @DisplayName("超时被限定在 1 秒到 60 秒之间")
    void timeoutIsClamped() {
        Map<String, Object> tooSmall = config(ProvisioningConfig.MATCH_ATTRIBUTE_EXTERNAL_ID);
        tooSmall.put(ProvisioningConfig.TIMEOUT_MS, 5);
        assertEquals(1_000, ProvisioningConfig.parse(tooSmall).timeoutMs());

        Map<String, Object> tooLarge = config(ProvisioningConfig.MATCH_ATTRIBUTE_EXTERNAL_ID);
        tooLarge.put(ProvisioningConfig.TIMEOUT_MS, 600_000);
        assertEquals(ProvisioningConfig.MAX_TIMEOUT_MS, ProvisioningConfig.parse(tooLarge).timeoutMs());
    }

    @Test
    @DisplayName("usersUrl 允许填 /scim/v2 或已经带 /Users，两种情况都指向同一个集合")
    void usersUrlIsNormalized() {
        assertEquals("https://crm.example.com/scim/v2/Users",
                ProvisioningConfig.parse(Map.of(ProvisioningConfig.ENDPOINT, "https://crm.example.com/scim/v2"))
                        .usersUrl());
        assertEquals("https://crm.example.com/scim/v2/Users",
                ProvisioningConfig.parse(Map.of(ProvisioningConfig.ENDPOINT, "https://crm.example.com/scim/v2/"))
                        .usersUrl());
        assertEquals("https://crm.example.com/scim/v2/Users",
                ProvisioningConfig.parse(Map.of(ProvisioningConfig.ENDPOINT, "https://crm.example.com/scim/v2/Users"))
                        .usersUrl());
    }

    @Test
    @DisplayName("鉴权头：无令牌时不添加该头；authScheme 留空表示令牌本身即完整头值")
    void authHeaderValue() {
        assertNull(ProvisioningConfig.parse(Map.of(ProvisioningConfig.ENDPOINT, "https://crm.example.com/scim/v2"))
                .authHeaderValue());

        Map<String, Object> bearer = config(ProvisioningConfig.MATCH_ATTRIBUTE_EXTERNAL_ID);
        bearer.put(ProvisioningConfig.BEARER_TOKEN, "t-1");
        assertEquals("Bearer t-1", ProvisioningConfig.parse(bearer).authHeaderValue());

        Map<String, Object> raw = config(ProvisioningConfig.MATCH_ATTRIBUTE_EXTERNAL_ID);
        raw.put(ProvisioningConfig.BEARER_TOKEN, "t-1");
        raw.put(ProvisioningConfig.AUTH_SCHEME, "  ");
        assertEquals("t-1", ProvisioningConfig.parse(raw).authHeaderValue());
    }

    private static Map<String, Object> config(String matchAttribute) {
        Map<String, Object> config = new HashMap<>();
        config.put(ProvisioningConfig.ENDPOINT, "https://crm.example.com/scim/v2");
        config.put(ProvisioningConfig.MATCH_ATTRIBUTE, matchAttribute);
        return config;
    }
}
