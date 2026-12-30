package com.nexusiam.app.service;

import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.support.AppProtocol;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.oidc.OidcSubjectResolver;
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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 「令牌里的 {@code sub} 取哪个字段」这项按应用配置的保存期规则。
 *
 * <p>放在 {@code com.nexusiam.app.service} 包里，因为被测的两个方法是包可见的
 * （沿用 {@code validateLogoutEndpointUri} 开放给同包测试的先例）。不加载 Spring 上下文、不连数据库，
 * {@code AppService} 的协作者一律 mock；只有重复邮箱计数走 {@code JdbcTemplate} 的桩。</p>
 *
 * <p>两道规则中，归一化属于数据质量，重复邮箱属于<b>安全边界</b>：接入方按 {@code sub}
 * 索引自身库中的本地账号，两个用户共用一个 {@code sub} 会把 A 的数据交给 B，
 * 而表现只是接入方关联到错误账号：本平台日志记录一次成功的令牌签发，接入方日志记录一次成功的登录。</p>
 */
class AppServiceSubSourceTest {

    private static final String KEY = AppService.CFG_SUB_SOURCE;
    private static final Long TENANT = 7L;

    private JdbcTemplate jdbcTemplate;
    private AppService appService;
    /** 计数查询实际发出的 SQL；用它断言「一个邮箱地址都没被读进 JVM」。 */
    private List<String> countQueries;

    @BeforeEach
    void setUp() {
        jdbcTemplate = mock(JdbcTemplate.class);
        countQueries = new ArrayList<>();
        when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any())).thenAnswer(call -> {
            countQueries.add(call.getArgument(0));
            return 0L;
        });
        appService = new AppService(mock(AppMapper.class), mock(DataCryptoService.class),
                mock(SourceConfigSecrets.class), mock(AuditService.class),
                mock(IdentityEventPublisher.class), mock(OidcClientRegistrar.class), jdbcTemplate,
                mock(TenantQuotaService.class), mock(SamlSpMapper.class), mock(CasServiceMapper.class));
    }

    // ============================== 归一化 ==============================

    @Test
    @DisplayName("大小写与前后空格在保存时即归一，库里只保存词表里那三个字面量")
    void theStoredValueIsNormalizedOnTheWayIn() {
        assertEquals("ID", store("id"));
        assertEquals("UUID", store("Uuid"));
        assertEquals("EMAIL", store("  email "),
                "前端提交的是下拉框的值，但这一层不能假设：手工调用 API 的管理员同样可能带入空格，"
                        + "OidcSubjectResolver 也归一化一次，但两处独立归一化不如在写入时即保证取值规范");
        assertEquals("EMAIL", store("EMAIL"));
    }

    @Test
    @DisplayName("解析器识别的每一档都可保存：保存期的词表不得窄于运行期")
    void everyTierTheResolverKnowsCanBeStored() {
        for (String source : OidcSubjectResolver.SOURCES) {
            assertEquals(source, store(source),
                    source + " 是 OidcSubjectResolver 识别的一档，保存期却无法写入；"
                            + "现象是界面选了它、保存没报错、令牌里还是数字主键");
        }
        assertEquals(3, OidcSubjectResolver.SOURCES.size(),
                "词表为空时上面的循环一次都不执行，本用例通过但未验证任何内容");
    }

    @Test
    @DisplayName("词表外的值被拒绝，消息中指出是哪一项、原值是什么、可选项有哪些")
    void aFourthValueIsRejectedWithTheWholeVocabularyInTheMessage() {
        Map<String, Object> config = new LinkedHashMap<>();

        BizException e = assertThrows(BizException.class,
                () -> appService.putOrRemoveSubSource(config, "USERNAME", AppProtocol.OIDC));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), e.getCode());
        assertTrue(e.getMessage().contains("sub 来源"), e.getMessage());
        assertTrue(e.getMessage().contains("USERNAME"), "不带上原值时管理员无法确定哪个字段填写错误: " + e.getMessage());
        for (String source : OidcSubjectResolver.SOURCES) {
            assertTrue(e.getMessage().contains(source), "可选项须列全，否则管理员只能查阅文档: " + e.getMessage());
        }
        assertFalse(config.containsKey(KEY),
                "校验必须发生在写入之前：留下部分写入的 config 时，一次保存失败即破坏应用配置");
    }

    @Test
    @DisplayName("两态语义与两个登出端点一致：空串表示清除，null 表示未提交该项")
    void clearingAndOmittingAreTwoDifferentThings() {
        Map<String, Object> cleared = new LinkedHashMap<>();
        cleared.put(KEY, "UUID");
        appService.putOrRemoveSubSource(cleared, "", AppProtocol.OIDC);
        assertFalse(cleared.containsKey(KEY),
                "清除必须是删键而不是写默认值：应用详情里「未配置」与「配置为 ID」应当呈现一致，"
                        + "否则管理员会以为默认档是一项需要维护的配置");

        Map<String, Object> kept = new LinkedHashMap<>();
        kept.put(KEY, "UUID");
        appService.putOrRemoveSubSource(kept, null, AppProtocol.OIDC);
        assertEquals("UUID", kept.get(KEY), "null 表示本次未修改该项，不得同时清除库里已有的取值");

        Map<String, Object> untouched = new LinkedHashMap<>();
        appService.putOrRemoveSubSource(untouched, null, AppProtocol.OIDC);
        assertFalse(untouched.containsKey(KEY), "从未配置过时不应新增该键");
    }

    @Test
    @DisplayName("不签发带 sub 的令牌的协议一律不带这一项：保留不生效的配置比不保留更差")
    void protocolsWithoutAClientCredentialNeverCarryASubSource() {
        for (AppProtocol protocol : List.of(AppProtocol.SAML2, AppProtocol.CAS,
                AppProtocol.PROXY, AppProtocol.FORWARD_AUTH)) {
            Map<String, Object> stored = new LinkedHashMap<>();
            stored.put(KEY, "UUID");
            appService.putOrRemoveSubSource(stored, null, protocol);
            assertFalse(stored.containsKey(KEY),
                    protocol + " 不签发带 sub 的 OIDC 令牌，库里保存这一项只会使管理员误判修改有效");

            Map<String, Object> requested = new LinkedHashMap<>();
            appService.putOrRemoveSubSource(requested, "UUID", protocol);
            assertFalse(requested.containsKey(KEY), protocol + " 上显式请求的 subSource 也必须被丢弃");

            // 协议改为 SAML2 之后，上一次保存留下的 EMAIL 档不应再触发一次全租户的用户表扫描
            Map<String, Object> email = new LinkedHashMap<>();
            email.put(KEY, "EMAIL");
            assertDoesNotThrow(() -> appService.validateSubSource(TENANT, email, protocol),
                    protocol + " 应用因一个不适用的设置而保存失败，现场没有任何线索指向 sub 来源");
        }
        verifyNoInteractions(jdbcTemplate);
    }

    @Test
    @DisplayName("JWT 协议保留这一项，且 EMAIL 档与 OIDC 走同一道重复邮箱扫描")
    void theJwtProtocolKeepsTheSubjectSource() {
        Map<String, Object> stored = new LinkedHashMap<>();
        appService.putOrRemoveSubSource(stored, "email", AppProtocol.JWT);
        assertEquals("EMAIL", stored.get(KEY),
                "JWT 直发令牌里同样有 sub，接入方同样用它索引本地账号；丢弃这一项后，"
                        + "管理员在界面上选择的那一档永远不会生效，表现只是接入方无法关联账号");

        Map<String, Object> config = new LinkedHashMap<>();
        config.put(KEY, "EMAIL");
        appService.validateSubSource(TENANT, config, AppProtocol.JWT);
        assertEquals(1, countQueries.size(),
                "两个用户共用一个 sub 的风险在 JWT 直发上与 OIDC 相同，该扫描不得跳过。实际查询: "
                        + countQueries);
    }

    // ============================== EMAIL 档的重复邮箱拦截 ==============================

    @Test
    @DisplayName("EMAIL 档 + 本租户有重复邮箱 ⇒ 拒绝保存，消息里有组数、没有任何一个邮箱地址")
    void theEmailTierIsRejectedWhenTheTenantHasDuplicateEmails() {
        when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any())).thenReturn(3L);
        Map<String, Object> config = new LinkedHashMap<>();
        config.put(KEY, "EMAIL");

        BizException e = assertThrows(BizException.class,
                () -> appService.validateSubSource(TENANT, config, AppProtocol.OIDC));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), e.getCode());
        assertTrue(e.getMessage().contains("3"), "须说明冲突数量，管理员才能判断影响范围: "
                + e.getMessage());
        assertTrue(e.getMessage().contains("sub"), "须指出后果是「两个用户取得同一个 sub」，而不是「数据不规范」: "
                + e.getMessage());
        assertTrue(e.getMessage().contains("UUID"), "须给出可执行的处置方式，而不是仅拒绝保存: " + e.getMessage());
        assertFalse(e.getMessage().contains("@"),
                "拒绝保存的理由里出现邮箱地址，等于把一批个人信息交给任何持有应用编辑权限的人，"
                        + "而那个权限并不包含读用户邮箱: " + e.getMessage());
        assertFalse(e.getMessage().contains("zhangsan"), e.getMessage());
    }

    @Test
    @DisplayName("没有重复邮箱时 EMAIL 档放行；计数查出 null 也算 0")
    void theEmailTierIsAllowedWhenThereIsNothingDuplicated() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put(KEY, "EMAIL");

        assertDoesNotThrow(() -> appService.validateSubSource(TENANT, config, AppProtocol.OIDC));

        when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any())).thenReturn(null);
        assertDoesNotThrow(() -> appService.validateSubSource(TENANT, config, AppProtocol.OIDC),
                "COUNT(*) 不该返回 null，但拆箱一个 null 会把一次保存变成 500");
    }

    @Test
    @DisplayName("只有 EMAIL 档执行那次全租户扫描，其余两档不查库")
    void theOtherTiersNeverRunTheDuplicateScan() {
        for (String source : List.of("ID", "UUID")) {
            Map<String, Object> config = new LinkedHashMap<>();
            config.put(KEY, source);
            appService.validateSubSource(TENANT, config, AppProtocol.OIDC);
        }
        // 机器凭据没有租户上下文，也不应为它执行一次扫描
        Map<String, Object> email = new LinkedHashMap<>();
        email.put(KEY, "EMAIL");
        appService.validateSubSource(null, email, AppProtocol.OIDC);

        assertTrue(countQueries.isEmpty(), "实际发出的查询: " + countQueries);
        verifyNoInteractions(jdbcTemplate);
    }

    @Test
    @DisplayName("计数查询取的是一个数字，不是一批地址；且带租户与软删条件")
    void theCountQueryReadsOneNumberAndNeverAnAddress() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put(KEY, "EMAIL");

        appService.validateSubSource(TENANT, config, AppProtocol.OIDC);

        assertEquals(1, countQueries.size(), "实际发出的查询: " + countQueries);
        String sql = countQueries.get(0).replaceAll("\\s+", " ");
        assertTrue(sql.startsWith("SELECT COUNT(*)"),
                "外层必须是一个 COUNT：把地址 SELECT 出来再在 Java 层计数，等于把一批个人信息读入 JVM，"
                        + "而它接下来就有机会出现在异常消息、日志或者调用方的响应里。实际 SQL: " + sql);
        assertTrue(sql.contains("GROUP BY email"), sql);
        assertTrue(sql.contains("HAVING COUNT(*) > 1"),
                "统计的是「有多少个邮箱被两个以上用户共用」，不是涉及多少用户: " + sql);
        assertTrue(sql.contains("tenant_id = ?"), "本项目没有租户拦截器，每条查询都须自行带上租户条件: " + sql);
        assertTrue(sql.contains("deleted = 0"), "已删除的用户不计入占用，把它们算进去会拒绝一次本来合法的保存: " + sql);
        assertTrue(sql.contains("email IS NOT NULL") && sql.contains("email <> ''"),
                "空值不是「重复邮箱」，而是多个用户均未填写；不排除就会把它们算成一组冲突: " + sql);
        verify(jdbcTemplate).queryForObject(anyString(), eq(Long.class), eq(TENANT));
    }

    // ============================== 夹具 ==============================

    private String store(String requested) {
        Map<String, Object> config = new LinkedHashMap<>();
        appService.putOrRemoveSubSource(config, requested, AppProtocol.OIDC);
        assertTrue(config.containsKey(KEY), "请求的 " + requested + " 本该被存进去");
        return String.valueOf(config.get(KEY));
    }
}
