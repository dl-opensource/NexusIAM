package com.nexusiam.app.service;

import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.support.AppProtocol;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.service.TenantQuotaService;
import com.nexusiam.sso.cas.mapper.CasServiceMapper;
import com.nexusiam.sso.saml.SamlSpMapper;
import com.nexusiam.sync.service.SourceConfigSecrets;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * 应用每分钟请求上限（{@code jwt_config.rateLimitRpm}）的三条口径，与 {@code jwtTtlSeconds} 同构：
 * <b>保存期严、运行期宽</b>，并且<b>只服务真正会读它的协议</b>。
 *
 * <p>差别在非法值的回落方向：有效期回落<b>默认 3600 秒</b>（必须签发一张带有效期的令牌），
 * 而限流回落<b>不限</b>。限流是商业约束，把无法解析的残留字段解释成「每分钟 0 次」
 * 会使整个应用全量返回 429，即一次脏数据导致一次服务中断。</p>
 *
 * <p>三态语义：{@code null} 保留已存值、{@code 0} 清空、正数写入。
 * 与两个登出端点、{@code subSource} 一致，因为后端 PUT 是全量覆盖，
 * 「未提交该字段」与「显式要求不限」必须可区分。</p>
 */
class AppServiceRateLimitTest {

    private static final String KEY = AppService.CFG_RATE_LIMIT_RPM;

    private AppService appService;

    @BeforeEach
    void setUp() {
        appService = new AppService(mock(AppMapper.class), mock(DataCryptoService.class),
                mock(SourceConfigSecrets.class), mock(AuditService.class),
                mock(IdentityEventPublisher.class), mock(OidcClientRegistrar.class), mock(JdbcTemplate.class),
                mock(TenantQuotaService.class), mock(SamlSpMapper.class), mock(CasServiceMapper.class));
    }

    // ============================== 保存期 ==============================

    @Test
    @DisplayName("null 表示保留已存值：全量覆盖的 PUT 未携带该字段时，不得清除管理员已配置的上限")
    void nullKeepsTheStoredValue() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put(KEY, 600);
        appService.putOrRemoveRateLimitRpm(config, null, AppProtocol.OIDC);
        assertEquals(600, config.get(KEY));
    }

    @Test
    @DisplayName("0 与负数都表示清空：删除该键而不是写 0，详情页才不会显示为「已配置 0」")
    void zeroClearsTheKey() {
        for (int clearing : new int[]{0, -1}) {
            Map<String, Object> config = new LinkedHashMap<>();
            config.put(KEY, 600);
            appService.putOrRemoveRateLimitRpm(config, clearing, AppProtocol.OIDC);
            assertFalse(config.containsKey(KEY), clearing + " 应该删键");
        }

        Map<String, Object> absent = new LinkedHashMap<>();
        appService.putOrRemoveRateLimitRpm(absent, 0, AppProtocol.OIDC);
        assertFalse(absent.containsKey(KEY), "从未配置过时不应新增该键");
    }

    @Test
    @DisplayName("正数原样写入，上限边界 1000000 算合法")
    void aPositiveValueIsStoredAsIs() {
        Map<String, Object> config = new LinkedHashMap<>();
        appService.putOrRemoveRateLimitRpm(config, 600, AppProtocol.OIDC);
        assertEquals(600, config.get(KEY));

        Map<String, Object> bounded = new LinkedHashMap<>();
        appService.putOrRemoveRateLimitRpm(bounded, AppService.RATE_LIMIT_RPM_MAX, AppProtocol.OIDC);
        assertEquals(AppService.RATE_LIMIT_RPM_MAX, bounded.get(KEY), "闭区间的端点不该被拒");
    }

    @Test
    @DisplayName("超过上限在保存期即拒绝，消息中带上原值与上限")
    void aboveTheMaximumIsRejectedOnSave() {
        Map<String, Object> config = new LinkedHashMap<>();
        int tooBig = AppService.RATE_LIMIT_RPM_MAX + 1;

        BizException error = assertThrows(BizException.class,
                () -> appService.putOrRemoveRateLimitRpm(config, tooBig, AppProtocol.OIDC));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), error.getCode());
        assertTrue(error.getMessage().contains(String.valueOf(tooBig)), error.getMessage());
        assertTrue(error.getMessage().contains(String.valueOf(AppService.RATE_LIMIT_RPM_MAX)),
                "不给出上限时管理员只能查阅文档: " + error.getMessage());
        assertFalse(config.containsKey(KEY), "被拒绝的请求不得留下部分写入");
    }

    @Test
    @DisplayName("只有注册客户端的三个协议保留这一项：其他协议不经过被限流的端点，保存该键不产生作用")
    void onlyClientCredentialProtocolsKeepTheValue() {
        for (AppProtocol protocol : AppProtocol.values()) {
            Map<String, Object> config = new LinkedHashMap<>();
            config.put(KEY, 600);
            appService.putOrRemoveRateLimitRpm(config, 900, protocol);
            if (protocol.requiresClientCredential()) {
                assertEquals(900, config.get(KEY), protocol + " 会注册客户端，配的值必须留下");
            } else {
                assertFalse(config.containsKey(KEY),
                        protocol + " 不经过 AppRateLimitFilter，保留上限只会使管理员误判修改有效");
            }
        }
    }

    // ============================== 运行期 ==============================

    @Test
    @DisplayName("运行期读到脏值一律按不限处理，而不是让一个残留字段使整个应用全量返回 429")
    void dirtyValuesFallBackToUnlimited() {
        assertEquals(0, AppService.rateLimitRpmOf(null), "整个协议参数为空");
        assertEquals(0, AppService.rateLimitRpmOf(Map.of()), "没有这个键");
        assertEquals(0, AppService.rateLimitRpmOf(Map.of(KEY, 0)), "0 就是不限");
        assertEquals(0, AppService.rateLimitRpmOf(Map.of(KEY, -5)), "负数");
        assertEquals(0, AppService.rateLimitRpmOf(Map.of(KEY, AppService.RATE_LIMIT_RPM_MAX + 1)), "越界");
        assertEquals(0, AppService.rateLimitRpmOf(Map.of(KEY, "not-a-number")), "非数字字符串");
        assertEquals(0, AppService.rateLimitRpmOf(Map.of(KEY, "")), "空串");

        Map<String, Object> nullValue = new LinkedHashMap<>();
        nullValue.put(KEY, null);
        assertEquals(0, AppService.rateLimitRpmOf(nullValue), "Map.of 不接受 null 值，该情形单独构造");
    }

    @Test
    @DisplayName("运行期可识别整数、数字字符串与整值浮点，并原值返回")
    void aCleanValueIsUsedAsIs() {
        assertEquals(600, AppService.rateLimitRpmOf(Map.of(KEY, 600)));
        assertEquals(600, AppService.rateLimitRpmOf(Map.of(KEY, "600")));
        assertEquals(600, AppService.rateLimitRpmOf(Map.of(KEY, " 600 ")), "JSON 里带空格的字符串很常见");
        assertEquals(600, AppService.rateLimitRpmOf(Map.of(KEY, 600.0d)), "600.0 是一个整数，不是脏值");
        assertEquals(1, AppService.rateLimitRpmOf(Map.of(KEY, 1)), "每分钟 1 次是合法的严格上限");
    }
}