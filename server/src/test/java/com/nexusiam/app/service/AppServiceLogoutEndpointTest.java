package com.nexusiam.app.service;

import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.support.AppProtocol;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.service.TenantQuotaService;
import com.nexusiam.session.impl.SingleLogoutService;
import com.nexusiam.sso.cas.mapper.CasServiceMapper;
import com.nexusiam.sso.saml.SamlSpMapper;
import com.nexusiam.sync.service.SourceConfigSecrets;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.jdbc.core.JdbcTemplate;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * 两个登出端点字段的保存期规则：两态语义 + 地址校验。
 *
 * <p>放在 {@code com.nexusiam.app.service} 包里，因为被测的两个方法是包可见的
 * （同 {@code SecurityConfig.releasesStandard} 开放给同包测试的做法）。不加载 Spring 上下文、
 * 不连数据库，{@code AppService} 的协作者一律 mock：这两条规则都是纯函数。</p>
 *
 * <p>单独覆盖的理由：这两个地址是<b>平台主动往外发请求的目标</b>。后端通道 POST 一张签过名的
 * 登出令牌，前端通道让浏览器带着会话访问。校验放松会使单点登出成为 SSRF／凭据外发路径；
 * 两态语义写错则字段永远清不掉。</p>
 */
class AppServiceLogoutEndpointTest {

    private static final String BACK = AppService.CFG_BACKCHANNEL_LOGOUT_URI;
    private static final String FRONT = AppService.CFG_FRONTCHANNEL_LOGOUT_URI;
    private static final String LABEL = "后端通道登出地址";

    private AppService appService;

    @BeforeEach
    void setUp() {
        appService = new AppService(mock(AppMapper.class), mock(DataCryptoService.class),
                mock(SourceConfigSecrets.class), mock(AuditService.class),
                mock(IdentityEventPublisher.class), mock(OidcClientRegistrar.class),
                mock(JdbcTemplate.class), mock(TenantQuotaService.class),
                mock(SamlSpMapper.class), mock(CasServiceMapper.class));
    }

    // ============================== 两态语义 ==============================

    @Test
    @DisplayName("请求携带地址时写进 config，且写入的是 trim 后的值")
    void requestedValueWins() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put(BACK, "https://old.example.com/logout");

        appService.putOrRemoveLogoutUri(config, BACK, "  https://new.example.com/logout  ", LABEL, AppProtocol.OIDC);

        assertEquals("https://new.example.com/logout", config.get(BACK));
    }

    @Test
    @DisplayName("请求为空串表示明确清除：删除该键，而不是保留空值")
    void emptyStringClearsTheKey() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put(BACK, "https://old.example.com/logout");
        config.put(FRONT, "https://old.example.com/front");

        appService.putOrRemoveLogoutUri(config, BACK, "", LABEL, AppProtocol.OIDC);
        appService.putOrRemoveLogoutUri(config, BACK, "   ", LABEL, AppProtocol.OIDC);

        // 必须是 remove 而不是写空串：SingleLogoutService 读的是原始 map，
        // 保留空键会使应用详情显示为「已配置空地址」，且 OidcClientRegistrar 需再判一次空白
        assertFalse(config.containsKey(BACK), "空串必须真的把键删掉");
        assertTrue(config.containsKey(FRONT), "未修改的另一个键不得受影响");
    }

    @Test
    @DisplayName("请求为 null 表示未提交该字段：库里已有的值原样保留")
    void nullKeepsTheStoredValue() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put(BACK, "https://stored.example.com/logout");

        appService.putOrRemoveLogoutUri(config, BACK, null, LABEL, AppProtocol.OIDC);

        assertEquals("https://stored.example.com/logout", config.get(BACK));
    }

    @Test
    @DisplayName("请求为 null 且库里也无值：不写入值为 null 的键")
    void nullWithoutStoredValueWritesNothing() {
        Map<String, Object> config = new LinkedHashMap<>();

        appService.putOrRemoveLogoutUri(config, BACK, null, LABEL, AppProtocol.OIDC);

        assertFalse(config.containsKey(BACK), "从未配置时应不存在该键，而不是存在一个值为 null 的键");
    }

    @Test
    @DisplayName("库里已存的值同样须通过校验：config 兜底路径不得绕过通配拒绝")
    void storedValueIsValidatedToo() {
        Map<String, Object> config = new LinkedHashMap<>();
        // validateRegisteredUri 曾接受 *.example.com，因此库里可能存在这样的值；
        // 兜底路径若不校验，一次「只修改应用名称」的保存就会原样保留并继续使用它
        config.put(BACK, "https://*.example.com/logout");

        BizException e = assertThrows(BizException.class,
                () -> appService.putOrRemoveLogoutUri(config, BACK, null, LABEL, AppProtocol.OIDC));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), e.getCode());
        assertTrue(e.getMessage().contains("不接受通配"), e.getMessage());
    }

    // ============================== 地址校验 ==============================

    @ParameterizedTest
    @ValueSource(strings = {
            "*.example.com/logout",
            "https://*.example.com/logout",
            "https://crm.example.com/*/logout",
            "https://crm.example.com/logout?tenant=*",
    })
    @DisplayName("拒绝通配地址一律：平台会向该地址实际发送已签名的登出令牌")
    void wildcardRejected(String uri) {
        BizException e = assertThrows(BizException.class,
                () -> appService.validateLogoutEndpointUri(uri, LABEL, AppProtocol.OIDC));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), e.getCode());
        assertTrue(e.getMessage().contains("不接受通配"), e.getMessage());
        // 必须指出是哪一项、报的是哪个地址：管理员一次可填写两个登出端点，
        // 仅说明「非法」无法确定应修改哪一个字段
        assertTrue(e.getMessage().contains(LABEL), e.getMessage());
        assertTrue(e.getMessage().contains(uri), e.getMessage());
    }

    @Test
    @DisplayName("通配拒绝比回调白名单严：同一个地址在回调那边是合法的")
    void wildcardIsAcceptedForRedirectUrisButNotForLogoutEndpoints() {
        // 回调地址由授权服务器做完整字符串精确匹配，通配项注册后也无法匹配；
        // 登出端点是出站请求的目标，通配等于允许投递到该后缀下任意一台主机。
        // 该差异是两个校验方法必须分开、不能复用 validateRegisteredUri 的理由
        assertDoesNotThrow(() -> appService.validateRegisteredUri("https://*.example.com/callback", AppProtocol.OIDC));

        BizException e = assertThrows(BizException.class,
                () -> appService.validateLogoutEndpointUri("https://*.example.com/callback", LABEL, AppProtocol.OIDC));
        // 必须断言拒绝理由就是通配那条规则：该地址即使没有通配检查也会因主机无法解析而被拒，
        // 仅断言「抛出异常」时，删除通配检查本用例仍会通过，对比失去意义
        assertTrue(e.getMessage().contains("不接受通配"), e.getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "https://crm.example.com/logout#done",
            "https://crm.example.com/logout#",
    })
    @DisplayName("含 fragment 的地址拒绝")
    void fragmentRejected(String uri) {
        BizException e = assertThrows(BizException.class,
                () -> appService.validateLogoutEndpointUri(uri, LABEL, AppProtocol.OIDC));
        assertTrue(e.getMessage().contains("fragment"), e.getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "crm.example.com/logout",
            "//crm.example.com/logout",
            "/logout",
            "logout",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
    })
    @DisplayName("不是 http(s) 绝对 URL 的一律拒绝，包括相对路径与不透明 URI")
    void notAnAbsoluteHttpUrl(String uri) {
        BizException e = assertThrows(BizException.class,
                () -> appService.validateLogoutEndpointUri(uri, LABEL, AppProtocol.OIDC));
        assertEquals(ErrorCode.BAD_REQUEST.getCode(), e.getCode());
        assertTrue(e.getMessage().contains("绝对 URL"), e.getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "ftp://crm.example.com/logout",
            "file:///etc/passwd",
            "ws://crm.example.com/logout",
            "ldap://crm.example.com/logout",
    })
    @DisplayName("带 :// 但 scheme 不是 http / https 时拒绝")
    void otherSchemesRejected(String uri) {
        BizException e = assertThrows(BizException.class,
                () -> appService.validateLogoutEndpointUri(uri, LABEL, AppProtocol.OIDC));
        assertTrue(e.getMessage().contains("只支持 http/https"), e.getMessage());
    }

    @Test
    @DisplayName("scheme 之后没有主机的拒绝")
    void missingHostRejected() {
        BizException e = assertThrows(BizException.class,
                () -> appService.validateLogoutEndpointUri("https:///logout", LABEL, AppProtocol.OIDC));
        assertTrue(e.getMessage().contains("主机非法"), e.getMessage());
    }

    @Test
    @DisplayName("非本机 http 对 OIDC 拒绝，本机与 https 放行")
    void plainHttpOnlyForLoopback() {
        BizException e = assertThrows(BizException.class,
                () -> appService.validateLogoutEndpointUri("http://crm.example.com/logout", LABEL, AppProtocol.OIDC));
        assertTrue(e.getMessage().contains("必须使用 https"), e.getMessage());

        assertDoesNotThrow(() -> appService.validateLogoutEndpointUri("http://localhost:8080/logout", LABEL, AppProtocol.OIDC));
        assertDoesNotThrow(() -> appService.validateLogoutEndpointUri("http://127.0.0.1:9000/logout", LABEL, AppProtocol.OIDC));
        assertDoesNotThrow(() -> appService.validateLogoutEndpointUri("https://crm.example.com/logout", LABEL, AppProtocol.OIDC));
    }

    @Test
    @DisplayName("PROXY / FORWARD_AUTH 允许非本机 http：这两个协议运行在网关之后，回调地址规则同样如此")
    void proxyProtocolsAllowPlainHttp() {
        assertDoesNotThrow(() -> appService.validateLogoutEndpointUri(
                "http://crm.internal/logout", LABEL, AppProtocol.PROXY));
        assertDoesNotThrow(() -> appService.validateLogoutEndpointUri(
                "http://crm.internal/logout", LABEL, AppProtocol.FORWARD_AUTH));
        // 其余协议不放行，逐个断言
        for (AppProtocol protocol : List.of(AppProtocol.OIDC, AppProtocol.OAUTH2_PROXY,
                AppProtocol.API, AppProtocol.JWT)) {
            assertThrows(BizException.class, () -> appService.validateLogoutEndpointUri(
                    "http://crm.internal/logout", LABEL, protocol), protocol.name());
        }
    }

    // ============================== 词表不漂移 ==============================

    @Test
    @DisplayName("写入的键名必须是 SingleLogoutService 实际读取的那几个")
    void logoutUriKeysMatchWhatSingleLogoutServiceReads() throws IOException {
        // 这是一条跨模块的字符串契约，编译期没有任何约束连接两侧：
        // 写侧修改常量值后读侧仍查找旧键，表现为地址已保存并显示、但单点登出不发起请求，
        // 且没有任何日志指向拼写差异。因此扫描源码核对两侧的字面量
        String reader = Files.readString(sourceOf(SingleLogoutService.class), StandardCharsets.UTF_8);

        assertTrue(reader.contains("\"" + AppService.CFG_BACKCHANNEL_LOGOUT_URI + "\""),
                "SingleLogoutService 不再按 " + AppService.CFG_BACKCHANNEL_LOGOUT_URI + " 读 jwt_config");
        assertTrue(reader.contains("\"" + AppService.CFG_FRONTCHANNEL_LOGOUT_URI + "\""),
                "SingleLogoutService 不再按 " + AppService.CFG_FRONTCHANNEL_LOGOUT_URI + " 读 jwt_config");
        assertTrue(reader.contains("\"" + OidcClientRegistrar.SETTING_BACKCHANNEL_LOGOUT_URI + "\""),
                "SingleLogoutService 不再按 " + OidcClientRegistrar.SETTING_BACKCHANNEL_LOGOUT_URI + " 读 client_settings");
        assertTrue(reader.contains("\"" + OidcClientRegistrar.SETTING_FRONTCHANNEL_LOGOUT_URI + "\""),
                "SingleLogoutService 不再按 " + OidcClientRegistrar.SETTING_FRONTCHANNEL_LOGOUT_URI + " 读 client_settings");
    }

    private static Path sourceOf(Class<?> type) {
        String relative = "src/main/java/" + type.getName().replace('.', '/') + ".java";
        Path dir = Path.of("").toAbsolutePath();
        for (int depth = 0; depth < 6 && dir != null; depth++, dir = dir.getParent()) {
            Path candidate = dir.resolve(relative);
            if (Files.exists(candidate)) {
                return candidate;
            }
        }
        throw new AssertionError("找不到源文件 " + relative + "，扫描式断言无法进行");
    }
}
