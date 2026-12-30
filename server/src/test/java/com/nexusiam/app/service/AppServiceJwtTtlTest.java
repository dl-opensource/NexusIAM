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
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * JWT 直发有效期（{@code jwt_config.jwtTtlSeconds}）的两条口径。
 *
 * <p><b>保存期严、运行期宽</b>：管理员在界面填写的非法值当场拒绝（静默改为默认值会使管理员
 * 误判所配的 30 天已生效），而库里的脏值（{@code jwt_config} 是 JSON 列，可绕过保存校验直接写库）
 * 在签发时回落默认值：一次签发不应因一个残留字段返回 500。</p>
 *
 * <p>另一半是「只服务 JWT 协议」：这个键只被 {@code JwtDirectTokenService} 读取，
 * 留在 OIDC / SAML 应用上不产生作用，且会使管理员误判它对这些协议同样有效。</p>
 */
class AppServiceJwtTtlTest {

    private static final String KEY = AppService.CFG_JWT_TTL_SECONDS;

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
    @DisplayName("只有 JWT 协议保留这一项：其他协议上显式提交的值也须被丢弃")
    void onlyDirectTokenProtocolsKeepTheValue() {
        for (AppProtocol protocol : AppProtocol.values()) {
            Map<String, Object> config = new LinkedHashMap<>();
            config.put(KEY, 900);
            appService.putOrRemoveJwtTtl(config, protocol);
            if (protocol.issuesDirectTokens()) {
                assertEquals(900, config.get(KEY), protocol + " 是直发协议，配的值必须留下");
            } else {
                assertFalse(config.containsKey(KEY),
                        protocol + " 不读这个键，保存它只会使管理员误判修改有效");
            }
        }
    }

    @Test
    @DisplayName("空值等于「清掉」：null 与空串都删键，不写默认值")
    void clearingTheValueRemovesTheKey() {
        Map<String, Object> nullValue = new LinkedHashMap<>();
        nullValue.put(KEY, null);
        appService.putOrRemoveJwtTtl(nullValue, AppProtocol.JWT);
        assertFalse(nullValue.containsKey(KEY));

        Map<String, Object> blank = new LinkedHashMap<>();
        blank.put(KEY, "  ");
        appService.putOrRemoveJwtTtl(blank, AppProtocol.JWT);
        assertFalse(blank.containsKey(KEY),
                "空串表示清除，与两态语义的两个登出端点一致；写回 3600 会使详情页显示为已配置");

        Map<String, Object> absent = new LinkedHashMap<>();
        appService.putOrRemoveJwtTtl(absent, AppProtocol.JWT);
        assertFalse(absent.containsKey(KEY), "从未配置过时不应新增该键");
    }

    @Test
    @DisplayName("数字字符串归一成整数，边界值 60 与 86400 都算合法")
    void aNumericStringIsNormalizedToAnInteger() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put(KEY, " 600 ");
        appService.putOrRemoveJwtTtl(config, AppProtocol.JWT);
        assertEquals(600, config.get(KEY));
        assertTrue(config.get(KEY) instanceof Integer, "归一后必须是整数，不得让字符串 \"600\" 进入签发路径");

        for (int boundary : List.of(AppService.JWT_TTL_MIN_SECONDS, AppService.JWT_TTL_MAX_SECONDS)) {
            Map<String, Object> bounded = new LinkedHashMap<>();
            bounded.put(KEY, boundary);
            appService.putOrRemoveJwtTtl(bounded, AppProtocol.JWT);
            assertEquals(boundary, bounded.get(KEY), boundary + " 是闭区间的端点，不该被拒");
        }
    }

    @Test
    @DisplayName("越界与非整数在保存期即拒绝，消息中带上原值与可选区间")
    void outOfRangeAndFractionalValuesAreRejectedOnSave() {
        for (Object invalid : List.<Object>of(59, AppService.JWT_TTL_MAX_SECONDS + 1, 0, -1, 12.5, "abc", "1e3")) {
            Map<String, Object> config = new LinkedHashMap<>();
            config.put(KEY, invalid);

            BizException error = assertThrows(BizException.class,
                    () -> appService.putOrRemoveJwtTtl(config, AppProtocol.JWT),
                    "接受 " + invalid + " 会签出一张有效期与管理员预期不符的令牌");

            assertEquals(ErrorCode.BAD_REQUEST.getCode(), error.getCode());
            assertTrue(error.getMessage().contains(String.valueOf(invalid)), error.getMessage());
            assertTrue(error.getMessage().contains(String.valueOf(AppService.JWT_TTL_MIN_SECONDS))
                            && error.getMessage().contains(String.valueOf(AppService.JWT_TTL_MAX_SECONDS)),
                    "不给出可选区间时管理员只能查阅文档: " + error.getMessage());
        }
    }

    @Test
    @DisplayName("12.5 判定为非法而不是截断成 12：静默截断等于代替管理员修改配置")
    void aFractionIsNeverSilentlyTruncated() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put(KEY, 600.7d);
        assertThrows(BizException.class, () -> appService.putOrRemoveJwtTtl(config, AppProtocol.JWT));

        Map<String, Object> integral = new LinkedHashMap<>();
        integral.put(KEY, 600.0d);
        appService.putOrRemoveJwtTtl(integral, AppProtocol.JWT);
        assertEquals(600, integral.get(KEY), "600.0 是整数值，在 JSON 中常见，不应判定为脏值");
    }

    // ============================== 运行期 ==============================

    @Test
    @DisplayName("运行期读到脏值回落默认 3600 秒，而不是使一次签发返回 500")
    void dirtyValuesFallBackToTheDefaultOnIssue() {
        assertEquals(AppService.JWT_TTL_DEFAULT_SECONDS, appService.jwtTtlSeconds("crm", null),
                "缺省没有配置");
        assertEquals(AppService.JWT_TTL_DEFAULT_SECONDS, appService.jwtTtlSeconds("crm", Map.of()));
        assertEquals(AppService.JWT_TTL_DEFAULT_SECONDS,
                appService.jwtTtlSeconds("crm", Map.of(KEY, 30)), "低于下限");
        assertEquals(AppService.JWT_TTL_DEFAULT_SECONDS,
                appService.jwtTtlSeconds("crm", Map.of(KEY, 604800)), "超过 24 小时");
        assertEquals(AppService.JWT_TTL_DEFAULT_SECONDS,
                appService.jwtTtlSeconds("crm", Map.of(KEY, "not-a-number")));
        // Map.of 不接受 null 值，用可变 Map 补这一档
        Map<String, Object> nullValue = new LinkedHashMap<>();
        nullValue.put(KEY, null);
        assertEquals(AppService.JWT_TTL_DEFAULT_SECONDS, appService.jwtTtlSeconds("crm", nullValue));
    }

    @Test
    @DisplayName("运行期可识别数字与数字字符串，并原值返回")
    void aCleanValueIsUsedAsIs() {
        assertEquals(600, appService.jwtTtlSeconds("crm", Map.of(KEY, 600)));
        assertEquals(600, appService.jwtTtlSeconds("crm", Map.of(KEY, "600")));
        assertEquals(AppService.JWT_TTL_MIN_SECONDS, appService.jwtTtlSeconds("crm", Map.of(KEY, 60)));
    }
}
