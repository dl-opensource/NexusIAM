package com.nexusiam.common.web;

import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.AppTenantDirectory;
import com.nexusiam.common.tenant.DeviceCodeTenantDirectory;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantResolver;
import jakarta.servlet.ServletException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 租户解析过滤器（{@code MockHttpServletRequest/Response}，不起 Spring）。
 *
 * <p>固定的六组事实：</p>
 * <ol>
 *   <li><b>显式指名但解析失败必须拒绝。</b>这是本过滤器唯一的隔离边界：降级为默认租户或平台租户后，
 *       匿名注册可在 {@code tenant_id = 0} 中创建账号，
 *       平台级共享行（系统配置、存储配置、邮件短信通道凭据）随之进入该账号的读取范围。
 *       界面无异常表现：登录页正常、注册成功、控制台可访问。</li>
 *   <li><b>缺少租户信号不是错误。</b>域名未匹配、未携带任何标识时均按规则回落默认租户；
 *       按「显式指名」拒绝会使每个未知 Host 返回 404，导致平台整体不可用。</li>
 *   <li><b>解析结果必须回显。</b>{@code WebConfig} 将 {@code X-Tenant-Code} 列在 CORS
 *       {@code exposedHeaders} 中，响应必须实际写入该头，否则前端无法判断
 *       请求的租户是否生效，品牌与配置按错误租户渲染时不会报错。</li>
 *   <li><b>协议端点绕过上述两条拒绝。</b>{@code /oauth2/*} 链路的租户由 client_id 决定，
 *       被本过滤器拦截会导致授权服务器整体不可用。</li>
 *   <li><b>协议端点的租户由 client_id 决定。</b>{@code /oauth2/authorize} 必须读取应用自身的租户，
 *       否则同一域名下不同租户的应用全部落到默认租户，
 *       租户 B 的用户在登录页得到「用户不存在」。本组测试固定该行为。</li>
 *   <li><b>同意页请求的 client_id 仅存在于表单体。</b>{@code consent.html} 的两个表单均为
 *       {@code method="post" th:action="${postAction}"}，而 {@code postAction} 即授权端点自身。
 *       因此参数读取范围限定在 form POST，不解析 JSON 体。</li>
 * </ol>
 */
class TenantResolveFilterTest {

    private TenantResolver resolver;
    private AppTenantDirectory appTenantDirectory;
    private DeviceCodeTenantDirectory deviceCodeTenantDirectory;
    private TenantResolveFilter filter;

    /** 一次过滤器调用的可观测结果。{@code tenantId} 为 {@code -1} 表示请求根本没被放行。 */
    private record Outcome(boolean chained, long tenantId, MockHttpServletResponse response) {
    }

    @BeforeEach
    void setUp() {
        resolver = mock(TenantResolver.class);
        // 四个入口一律先置为「解析失败」，每条测试再显式设置自身需要的入口。
        // 该默认方向使缺少 stub 时测试失败，而不是静默按默认租户通过。
        when(resolver.resolveByCode(anyString())).thenReturn(Optional.empty());
        when(resolver.resolveById(anyLong())).thenReturn(Optional.empty());
        when(resolver.resolveByDomain(anyString())).thenReturn(Optional.empty());
        when(resolver.resolveDefault()).thenReturn(Optional.empty());
        appTenantDirectory = mock(AppTenantDirectory.class);
        when(appTenantDirectory.tenantIdOfClient(anyString())).thenReturn(Optional.empty());
        deviceCodeTenantDirectory = mock(DeviceCodeTenantDirectory.class);
        when(deviceCodeTenantDirectory.tenantIdOfUserCode(anyString())).thenReturn(Optional.empty());
        filter = new TenantResolveFilter(Optional.of(resolver), Optional.of(appTenantDirectory),
                Optional.of(deviceCodeTenantDirectory));
    }

    @Test
    @DisplayName("X-Tenant-Code 指名了一个不存在的租户：404 拒绝，不降级成默认租户")
    void unknownHeaderCodeIsRejectedNotDegraded() throws Exception {
        // 默认租户必须存在：缺陷形态是解析失败后回落到默认租户，
        // 默认租户不存在时该用例在缺陷下同样拒绝，不构成有效断言
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "acme");

        Outcome outcome = run(request);

        assertFalse(outcome.chained(),
                "显式指名的租户解析不出来却仍然放行，上下文就会落到默认/平台租户：匿名注册能在 tenant_id = 0 里建号，"
                        + "并读到平台级共享行（系统配置、存储配置、邮件短信通道凭据）。必须在过滤器里拒绝。");
        assertEquals(404, outcome.response().getStatus(),
                "传输层状态要与业务码 TENANT_NOT_FOUND 同向，否则网关日志里「编码拼错了」与「租户被停用了」长得一模一样");
        assertTrue(outcome.response().getContentAsString().contains(String.valueOf(ErrorCode.TENANT_NOT_FOUND.getCode())),
                "前端要靠这个码把「租户入口无效」翻译成一句常驻的话，而不是一堆一闪而过的 toast");
        assertNull(outcome.response().getHeader(TenantResolveFilter.HEADER_TENANT_CODE),
                "没认出来就不能回显：回显一个别的编码会让前端以为「请求的租户被换掉了」，那是另一种误判");
    }

    @Test
    @DisplayName("/t/{code} 指名了一个不存在的租户：同样 404，这是控制台的路径式租户入口")
    void unknownPathTenantIsRejected() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        Outcome outcome = run(new MockHttpServletRequest("GET", "/t/acme/login"));

        assertFalse(outcome.chained(),
                "路径式租户入口与请求头是同一条隔离边界：放过 /t/{code} 就等于给注册页留了一个通往平台租户的后门");
        assertEquals(404, outcome.response().getStatus());
    }

    @Test
    @DisplayName("X-Tenant-Id 指名了一个不存在的租户：同样 404")
    void unknownHeaderIdIsRejected() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.addHeader(TenantResolveFilter.HEADER_TENANT_ID, "999");

        Outcome outcome = run(request);

        assertFalse(outcome.chained(), "按 ID 指名与按编码指名必须同罪，否则绕过隔离只需要换一个请求头");
        assertEquals(404, outcome.response().getStatus());
    }

    @Test
    @DisplayName("完全没有租户信号：回落默认租户，这不是错误")
    void absentSignalFallsBackToDefaultTenant() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(7L, "default", "ACTIVE")));

        Outcome outcome = run(new MockHttpServletRequest("GET", "/login"));

        assertTrue(outcome.chained(), "绝大多数部署只有一个租户、一个域名，没有任何租户信号是常态而不是异常");
        assertEquals(7L, outcome.tenantId());
        assertEquals("default", outcome.response().getHeader(TenantResolveFilter.HEADER_TENANT_CODE));
    }

    @Test
    @DisplayName("域名没匹配上不算显式指名：仍回落默认租户")
    void unmatchedHostIsNotAnExplicitRequest() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(7L, "default", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/login");
        request.setServerName("stranger.example.com");

        Outcome outcome = run(request);

        assertTrue(outcome.chained(),
                "域名解析是「有则用、无则回落」，把它升级成显式指名的话，任何一个没绑过租户的 Host（IP 直连、"
                        + "健康检查、扫描器）都会拿到 404，平台等于只对自己配过的那几个域名可用");
        assertEquals(7L, outcome.tenantId());
    }

    @Test
    @DisplayName("解析成功：回显 X-Tenant-Code，并把上下文切到该租户")
    void resolvedTenantIsEchoed() throws Exception {
        when(resolver.resolveByCode("acme")).thenReturn(Optional.of(tenant(42L, "acme", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "acme");

        Outcome outcome = run(request);

        assertTrue(outcome.chained());
        assertEquals(42L, outcome.tenantId());
        assertEquals("acme", outcome.response().getHeader(TenantResolveFilter.HEADER_TENANT_CODE),
                "这个回显是前端唯一能核对「我请求的租户生效了没有」的渠道，缺了它门户认错租户时不会有任何声响");
    }

    @Test
    @DisplayName("被停用的租户：403，但编码仍回显")
    void suspendedTenantIsForbiddenButStillEchoed() throws Exception {
        when(resolver.resolveByCode("acme")).thenReturn(Optional.of(tenant(42L, "acme", "SUSPENDED")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "acme");

        Outcome outcome = run(request);

        assertFalse(outcome.chained());
        assertEquals(403, outcome.response().getStatus());
        assertEquals("acme", outcome.response().getHeader(TenantResolveFilter.HEADER_TENANT_CODE),
                "回显必须排在 403 之前：被拒的租户同样要让调用方看清拒的是谁，"
                        + "否则前端只拿到一个 TENANT_FORBIDDEN，分不清是自己拼错了编码还是租户真被停用了");
        assertTrue(outcome.response().getContentAsString().contains(String.valueOf(ErrorCode.TENANT_FORBIDDEN.getCode())));
    }

    @Test
    @DisplayName("已到期的租户：403 + TENANT_EXPIRED，报文里带上到期时刻")
    void expiredTenantIsRejectedWithItsOwnCode() throws Exception {
        LocalDateTime expireAt = LocalDateTime.of(2026, 1, 1, 0, 0);
        when(resolver.resolveByCode("acme")).thenReturn(Optional.of(
                new TenantResolver.TenantInfo(42L, "acme", "Acme", "ACTIVE", false, expireAt)));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "acme");

        Outcome outcome = run(request);

        assertFalse(outcome.chained(),
                "状态位是 ACTIVE 不代表能用：到期时间过了的租户必须和挂起一样被拦住，"
                        + "否则「到期」就只是一个存着好看的日期");
        assertEquals(403, outcome.response().getStatus());
        assertTrue(outcome.response().getContentAsString().contains(String.valueOf(ErrorCode.TENANT_EXPIRED.getCode())),
                "到期与停用要分开报：续期就能恢复，找管理员解封是另一件事");
        String body = outcome.response().getContentAsString();
        assertTrue(body.contains("2026-01-01 00:00"),
                () -> "报文要说清是哪一刻到的期，否则管理员得回列表里一列一列对。实际：" + body);
        assertEquals("acme", outcome.response().getHeader(TenantResolveFilter.HEADER_TENANT_CODE),
                "被拒的租户同样要回显编码，与挂起那条同一个理由");
    }

    @Test
    @DisplayName("到期时刻还在未来：照常放行，不因为「设了到期时间」提前拦")
    void aTenantStillBeforeItsExpiryIsAllowed() throws Exception {
        when(resolver.resolveByCode("acme")).thenReturn(Optional.of(
                new TenantResolver.TenantInfo(42L, "acme", "Acme", "ACTIVE", false,
                        LocalDateTime.now().plusDays(30))));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "acme");

        Outcome outcome = run(request);

        assertTrue(outcome.chained(), "「填了到期日就立刻打不开」与「到期后仍能进」是两个方向相反的缺陷");
        assertEquals(42L, outcome.tenantId());
    }

    @Test
    @DisplayName("拒绝协议端点绕过「租户不存在」的：/oauth2/token 不能被这个过滤器 404 掉")
    void bypassPathsSkipTheNotFoundRejection() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/oauth2/token");
        request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "acme");

        Outcome outcome = run(request);

        assertTrue(outcome.chained(),
                "授权服务器那条链的租户由 client_id 决定，不看请求头；在这里拒绝就是把整台 IdP 停摆");
        assertEquals(TenantContext.PLATFORM_TENANT_ID, outcome.tenantId(),
                "绕过之后落到平台租户，由后续机器/客户端认证自己覆写上下文");
    }

    @Test
    @DisplayName("拒绝协议端点也绕过「租户已停用」的：停用之后仍要能撤销它已签发的令牌")
    void bypassPathsSkipTheForbiddenRejection() throws Exception {
        when(resolver.resolveByCode("acme")).thenReturn(Optional.of(tenant(42L, "acme", "SUSPENDED")));

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/oauth2/revoke");
        request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "acme");

        Outcome outcome = run(request);

        assertTrue(outcome.chained(),
                "租户被停用之后，撤销令牌、introspection 与 JWKS 必须仍然可用，"
                        + "否则「停用租户」等于把它已经签发出去的令牌变成没人能收回的黑户");
        assertEquals(42L, outcome.tenantId());
    }

    // ============================== 到期：协议端点不再豁免 ==============================

    @Test
    @DisplayName("到期之后，协议端点也不再豁免：/oauth2/token 一律 403 + TENANT_EXPIRED")
    void anExpiredTenantLosesItsProtocolEndpoints() throws Exception {
        when(resolver.resolveByCode("acme")).thenReturn(Optional.of(expiredTenant()));

        // token / authorize / revoke / introspect 全在 /oauth2/ 下：这些是租户对外提供的能力本身，
        // 只封控制台而继续发令牌，等于「到期」只是个界面提示
        for (String uri : new String[]{"/oauth2/token", "/oauth2/authorize", "/oauth2/revoke",
                "/oauth2/introspect", "/oauth2/device_verification", "/userinfo",
                "/.well-known/openid-configuration", "/saml2/sso", "/cas/serviceValidate",
                "/forward-auth"}) {
            MockHttpServletRequest request = new MockHttpServletRequest("POST", uri);
            request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "acme");

            Outcome outcome = run(request);

            assertFalse(outcome.chained(), "到期后仍然放过协议端点: " + uri);
            assertEquals(403, outcome.response().getStatus(), uri);
            assertTrue(outcome.response().getContentAsString()
                            .contains(String.valueOf(ErrorCode.TENANT_EXPIRED.getCode())),
                    "到期与停用仍要分开报: " + uri);
        }
    }

    @Test
    @DisplayName("即使请求带着租户头，/actuator 也不能被到期拦住：那是进程探针，不是租户资源")
    void theActuatorStaysReachableAfterExpiry() throws Exception {
        when(resolver.resolveByCode("acme")).thenReturn(Optional.of(expiredTenant()));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/actuator/health");
        request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "acme");

        Outcome outcome = run(request);

        assertTrue(outcome.chained(),
                "绑上去的话，一个租户到期就会让编排层以为整个进程死了，把平台一起摘流量");
    }

    @Test
    @DisplayName("到期之后仍然能退出：本地 / OIDC / SAML / CAS 四条登出路都放行")
    void allLogoutPathsSurviveExpiry() throws Exception {
        when(resolver.resolveByCode("acme")).thenReturn(Optional.of(expiredTenant()));

        for (String uri : new String[]{"/api/v1/auth/logout", "/connect/logout",
                "/saml2/slo", "/saml2/acme/slo", "/cas/logout"}) {
            MockHttpServletRequest request = new MockHttpServletRequest("POST", uri);
            request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "acme");

            Outcome outcome = run(request);

            assertTrue(outcome.chained(),
                    "拦住退出不会更安全，只会让 cookie 与下游登录态永远清不掉: " + uri);
            assertEquals(42L, outcome.tenantId(),
                    "登出必须读到被到期那个租户的会话，读错租户等于什么都没清: " + uri);
        }
    }

    @Test
    @DisplayName("只有 /connect/logout 精确路径放行：同前缀的其他端点照拦")
    void otherConnectEndpointsAreStillBlocked() throws Exception {
        when(resolver.resolveByCode("acme")).thenReturn(Optional.of(expiredTenant()));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/connect/other");
        request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "acme");

        assertFalse(run(request).chained(), "白名单必须是精确路径，不能是前缀");
    }

    @Test
    @DisplayName("停用但未到期：协议端点仍按原样豁免，不得同时改变「停用」的行为")
    void aSuspendedTenantStillKeepsItsProtocolEndpoints() throws Exception {
        when(resolver.resolveByCode("acme")).thenReturn(Optional.of(tenant(42L, "acme", "SUSPENDED")));

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/oauth2/revoke");
        request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "acme");

        assertTrue(run(request).chained(),
                "停用之后还要能撤销它已签发的令牌，否则那些令牌就成了没人能收回的黑户");
    }

    @Test
    @DisplayName("默认租户到期不得影响其他租户的机器凭据链：开放 API / SCIM / 同步回调一律弃权")
    void credentialScopedPathsAbstainFromTheDefaultTenantAvailabilityGate() throws Exception {
        // 这三条链的调用方用平台域名、不带租户信号，过滤器解出来的就是默认租户。
        // 拿它做到期判定等于判错了对象：默认租户一到期，全平台所有租户的集成一起 403
        when(resolver.resolveDefault()).thenReturn(Optional.of(expiredTenant()));

        for (String path : new String[]{"/open/v1/users", "/scim/v2/Users", "/api/v1/sync/callback/42"}) {
            Outcome outcome = run(new MockHttpServletRequest("POST", path));

            assertTrue(outcome.chained(), path + " 被默认租户的到期状态拦下了，而它的归属租户还没解析出来");
            assertEquals(42L, outcome.tenantId(),
                    "弃权只是不做可用性判定，上下文仍按解析结果填；归属租户由各自的认证环节反查并覆写");
        }
    }

    @Test
    @DisplayName("默认租户被停用同样不得中断机器凭据链")
    void credentialScopedPathsAbstainFromTheStatusGateToo() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "SUSPENDED")));

        for (String path : new String[]{"/open/v1/users", "/scim/v2/Users", "/api/v1/sync/callback/42"}) {
            assertTrue(run(new MockHttpServletRequest("POST", path)).chained(), path);
        }
    }

    @Test
    @DisplayName("弃权名单是前缀精确的：业务接口与协议端点仍被到期拦住")
    void abstentionDoesNotLeakIntoBusinessOrProtocolPaths() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(expiredTenant()));

        // 少了尾斜杠的 /api/v1/sync/callback 不是回调端点（回调必须带 sourceId），
        // /api/v1/sync/callbacks 是另一个资源；两者都不该蹭到豁免
        for (String path : new String[]{"/api/v1/users", "/api/v1/sync/jobs", "/api/v1/sync/callback",
                "/api/v1/sync/callbacks", "/oauth2/token", "/open/v10/users", "/scim/v20/Users"}) {
            assertFalse(run(new MockHttpServletRequest("POST", path)).chained(),
                    path + " 蹭到了机器凭据链的豁免，等于给这条路径上的所有租户开了一张永不过期的通行证");
        }
    }

    @Test
    @DisplayName("弃权不放宽隔离边界：机器凭据链上显式指名一个不存在的租户仍然 404")
    void abstentionKeepsTheUnresolvedCodeRejection() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/v1/sync/callback/42");
        request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "nope");

        Outcome outcome = run(request);

        assertFalse(outcome.chained(), "弃权针对的是可用性判定，不是「显式指名却解析不出来」这条隔离边界");
        assertEquals(404, outcome.response().getStatus());
    }

    private TenantResolver.TenantInfo expiredTenant() {
        // 状态仍是 ACTIVE：到期拦截不得依赖定时任务已将状态置为 SUSPENDED
        return new TenantResolver.TenantInfo(42L, "acme", "Acme", "ACTIVE", false,
                LocalDateTime.of(2026, 1, 1, 0, 0));
    }

    @Test
    @DisplayName("拒绝响应体不反射调用方送进来的编码——这是匿名可达的端点")
    void rejectionBodyReflectsNothingFromTheRequest() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "\"><script>alert(1)</script>");

        Outcome outcome = run(request);

        assertEquals(404, outcome.response().getStatus());
        String body = outcome.response().getContentAsString();
        assertFalse(body.contains("alert"), "把请求里的值抄回响应体就是一条反射通道，日志足够定位问题");
        assertFalse(body.contains("<"), "响应体里不该出现任何标记字符：它只包含固定的 code / message / timestamp");
    }

    @Test
    @DisplayName("容器里没有 TenantResolver 实现时：落到平台租户，不拒绝")
    void missingResolverBeanFallsThrough() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "acme");

        Outcome outcome = run(new TenantResolveFilter(Optional.empty(), Optional.empty(), Optional.empty()), request);

        assertTrue(outcome.chained(),
                "TenantResolver 是 Optional 注入的：没有身份模块时过滤器必须仍能放行，"
                        + "否则一个可选依赖会变成启动即 404 的硬故障");
        assertEquals(TenantContext.PLATFORM_TENANT_ID, outcome.tenantId());
    }

    // ============================== 协议端点按 client_id 定租户 ==============================

    @Test
    @DisplayName("/oauth2/authorize 上的 client_id 决定租户：同一域名下不同租户的应用不再串号")
    void protocolEndpointTakesTheTenantFromTheClientId() throws Exception {
        when(appTenantDirectory.tenantIdOfClient("tenant-b-app")).thenReturn(Optional.of(9L));
        when(resolver.resolveById(9L)).thenReturn(Optional.of(tenant(9L, "tenantb", "ACTIVE")));
        // 默认租户必须存在且与目标不同：缺陷形态是缺少 client_id 分支时直接落到默认租户，
        // 默认租户不存在时该用例在缺陷下会因落到平台租户而偶然通过
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
        request.setQueryString("response_type=code&client_id=tenant-b-app&redirect_uri=https%3A%2F%2Fb.example.com%2Fcb");

        Outcome outcome = run(request);

        assertTrue(outcome.chained());
        assertEquals(9L, outcome.tenantId(),
                "租户 B 的应用必须解析到租户 B。落到默认租户的话，登录会对默认租户做严格的按租户 "
                        + "findByLoginId，租户 B 的用户得到「用户不存在」——正是负责人报的那个现象");
        assertEquals("tenantb", outcome.response().getHeader(TenantResolveFilter.HEADER_TENANT_CODE));
    }

    @Test
    @DisplayName("client_id 这一档只对协议端点生效：控制台路径上带了也不看")
    void theClientIdTierDoesNotApplyToConsolePaths() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.setQueryString("client_id=tenant-b-app");

        Outcome outcome = run(request);

        assertEquals(1L, outcome.tenantId());
        verify(appTenantDirectory, never()).tenantIdOfClient(anyString());
    }

    @Test
    @DisplayName("查不到的 client_id 回落下一档，而不是像显式租户编码那样 404")
    void unknownClientIdFallsBackInsteadOfRejecting() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
        request.setQueryString("client_id=not-registered");

        Outcome outcome = run(request);

        assertTrue(outcome.chained(),
                "非法 client_id 是 Spring Authorization Server 的活，过滤器不该抢它的话。"
                        + "在这里 404 会让「客户端没注册」和「租户不存在」在网关日志里长得一模一样");
        assertEquals(1L, outcome.tenantId());
        verify(appTenantDirectory).tenantIdOfClient("not-registered");
    }

    @Test
    @DisplayName("查询串里没有 client_id 时从 client_secret_basic 头取，且 secret 那半段不外泄")
    void clientIdIsTakenFromTheBasicAuthHeaderWhenTheQueryHasNone() throws Exception {
        when(appTenantDirectory.tenantIdOfClient("tenant-b-app")).thenReturn(Optional.of(9L));
        when(resolver.resolveById(9L)).thenReturn(Optional.of(tenant(9L, "tenantb", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/oauth2/token");
        request.addHeader("Authorization", "Basic " + Base64.getEncoder()
                .encodeToString("tenant-b-app:s3cr3t-value".getBytes(StandardCharsets.UTF_8)));

        Outcome outcome = run(request);

        assertEquals(9L, outcome.tenantId());
        // 只定位第一个冒号：传给下游的值必须恰好是 client_id 本身。
        // 包含冒号或 secret 会使部分凭据进入日志、异常消息或上下文
        verify(appTenantDirectory).tenantIdOfClient("tenant-b-app");
        assertFalse(outcome.response().getHeader(TenantResolveFilter.HEADER_TENANT_CODE).contains("s3cr3t"));
    }

    @Test
    @DisplayName("不是 Basic、Base64 非法、没有冒号：一律当成没有 client_id，回落下一档")
    void unusableAuthorizationHeadersAreIgnored() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        for (String header : new String[]{"Bearer abc.def.ghi", "Basic !!!not-base64!!!",
                "Basic " + Base64.getEncoder().encodeToString("no-colon-here".getBytes(StandardCharsets.UTF_8)),
                "Basic " + Base64.getEncoder().encodeToString(":only-secret".getBytes(StandardCharsets.UTF_8))}) {
            MockHttpServletRequest request = new MockHttpServletRequest("POST", "/oauth2/token");
            request.addHeader("Authorization", header);

            Outcome outcome = run(request);

            assertTrue(outcome.chained(), "Authorization 头解不出来不该拦住请求: " + header);
            assertEquals(1L, outcome.tenantId());
        }
        verify(appTenantDirectory, never()).tenantIdOfClient(anyString());
    }

    @Test
    @DisplayName("显式的租户请求头仍然优先于 client_id：既有的接入方行为不能变")
    void anExplicitTenantHeaderStillOutranksTheClientId() throws Exception {
        when(resolver.resolveByCode("acme")).thenReturn(Optional.of(tenant(42L, "acme", "ACTIVE")));
        when(appTenantDirectory.tenantIdOfClient("tenant-b-app")).thenReturn(Optional.of(9L));
        when(resolver.resolveById(9L)).thenReturn(Optional.of(tenant(9L, "tenantb", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
        request.addHeader(TenantResolveFilter.HEADER_TENANT_CODE, "acme");
        request.setQueryString("client_id=tenant-b-app");

        assertEquals(42L, run(request).tenantId());
        verify(appTenantDirectory, never()).tenantIdOfClient(anyString());
    }

    @Test
    @DisplayName("查询档独立于表单体档：GET 上只读原始查询串，不触发参数表解析")
    void theQueryIsParsedWithoutTouchingTheParameterMap() throws Exception {
        when(appTenantDirectory.tenantIdOfClient("tenant-b-app")).thenReturn(Optional.of(9L));
        when(resolver.resolveById(9L)).thenReturn(Optional.of(tenant(9L, "tenantb", "ACTIVE")));

        // 只设 queryString、不设 parameter：MockHttpServletRequest 不会将查询串解析进参数表，
        // 因此读 getQueryString() 与读 getParameter() 在本用例中结果不同：
        // 改用 getParameter 的实现会得到 null，本用例失败。
        // 该分支自行解析查询串的另一原因是必须确定性地排在表单体分支之前，
        // 两处都带 client_id 时以查询串为准，与容器的取值顺序一致。
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
        request.setQueryString("client_id=tenant-b-app");

        assertEquals(9L, run(request).tenantId());
        assertTrue(request.getParameterMap().isEmpty(), "GET 上过滤器不该触发参数表解析");
    }

    @Test
    @DisplayName("百分号转义的 client_id 要先解码再拿去查")
    void aPercentEncodedClientIdIsDecoded() throws Exception {
        when(appTenantDirectory.tenantIdOfClient("tenant b/app")).thenReturn(Optional.of(9L));
        when(resolver.resolveById(9L)).thenReturn(Optional.of(tenant(9L, "tenantb", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
        request.setQueryString("client_id=tenant%20b%2Fapp");

        assertEquals(9L, run(request).tenantId());
    }

    // ============================== 同意页 POST：client_id 只在表单体里 ==============================

    @Test
    @DisplayName("form POST 上的 client_id 决定租户：同意页那一腿不再掉回默认租户")
    void theConsentPostBackLegResolvesTheTenantFromTheFormBody() throws Exception {
        when(appTenantDirectory.tenantIdOfClient("tenant-b-app")).thenReturn(Optional.of(9L));
        when(resolver.resolveById(9L)).thenReturn(Optional.of(tenant(9L, "tenantb", "ACTIVE")));
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        // 两种写法都要认：带 charset 后缀是真实浏览器/客户端常见的形态，
        // 大写是 RFC 允许的等价写法。用 equals 而不是 startsWith + 忽略大小写的实现会在这里变红
        for (String contentType : new String[]{"application/x-www-form-urlencoded",
                "application/x-www-form-urlencoded;charset=UTF-8",
                "APPLICATION/X-WWW-FORM-URLENCODED"}) {
            MockHttpServletRequest request = new MockHttpServletRequest("POST", "/oauth2/authorize");
            request.setContentType(contentType);
            request.setParameter("client_id", "tenant-b-app");

            Outcome outcome = run(request);

            assertEquals(9L, outcome.tenantId(),
                    "consent.html 的两个表单都是 method=post th:action=${postAction}，而 postAction 就是授权端点自己，"
                            + "client_id 只作为隐藏表单体字段存在。会话 Cookie 按租户拆分之后，"
                            + "解析到默认租户就等于读错 cookie、把用户弹回默认租户的登录页: " + contentType);
            assertEquals("tenantb", outcome.response().getHeader(TenantResolveFilter.HEADER_TENANT_CODE));
        }
    }

    @Test
    @DisplayName("查询串与表单体同时带 client_id 且值不同：以查询串为准")
    void theQueryStringWinsWhenTheClientIdAppearsInBothPlaces() throws Exception {
        when(appTenantDirectory.tenantIdOfClient("query-app")).thenReturn(Optional.of(9L));
        when(appTenantDirectory.tenantIdOfClient("body-app")).thenReturn(Optional.of(11L));
        when(resolver.resolveById(9L)).thenReturn(Optional.of(tenant(9L, "tenantb", "ACTIVE")));
        when(resolver.resolveById(11L)).thenReturn(Optional.of(tenant(11L, "tenantc", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/oauth2/authorize");
        request.setContentType("application/x-www-form-urlencoded");
        request.setQueryString("client_id=query-app");
        request.setParameter("client_id", "body-app");

        assertEquals(9L, run(request).tenantId(),
                "两档必须给出同一个答案，否则过滤器按 A 租户读 cookie、SAS 按 B 租户校验客户端，"
                        + "而容器的 getParameter 顺序为查询串在前");
    }

    @Test
    @DisplayName("JSON 体不去刨 client_id：读参数被限定在 form POST 这一档")
    void aJsonBodyIsNotMinedForTheClientId() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/oauth2/token");
        request.setContentType("application/json");
        request.setContent("{\"client_id\":\"tenant-b-app\"}".getBytes(StandardCharsets.UTF_8));
        // 显式向参数表写入一份，证明拦截来自 content type 分支，
        // 而不是 JSON 请求参数表为空带来的偶然结果
        request.setParameter("client_id", "tenant-b-app");

        Outcome outcome = run(request);

        assertTrue(outcome.chained());
        assertEquals(1L, outcome.tenantId(),
                "读取范围必须收窄到已证明安全的集合：@RequestBody 端点上 getParameter 不读取请求体，"
                        + "将其纳入会使「哪些请求会被解析表单体」的边界不明确");
        verify(appTenantDirectory, never()).tenantIdOfClient(anyString());
    }

    // ============================== client_id 缺席的两个协议端点 ==============================

    @Test
    @DisplayName("/connect/logout 只带 id_token_hint：租户取自 aud，否则会读到另一个租户的会话")
    void logoutTakesTheTenantFromTheIdTokenAudience() throws Exception {
        when(appTenantDirectory.tenantIdOfClient("hzy-app")).thenReturn(Optional.of(9L));
        when(resolver.resolveById(9L)).thenReturn(Optional.of(tenant(9L, "hzy", "ACTIVE")));
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/connect/logout");
        request.setQueryString("id_token_hint=" + idTokenHint("{\"aud\":\"hzy-app\",\"sub\":\"u-1\"}")
                + "&post_logout_redirect_uri=https%3A%2F%2Fhzy.example.com%2Fbye");

        Outcome outcome = run(request);

        assertEquals(9L, outcome.tenantId(),
                "登出读错租户就是读错会话：SAS 会拿默认租户的登录人与 id_token 的签发人比对，"
                        + "对不上回 invalid_token: sub（应用看到 400）；默认租户没有会话时更糟——"
                        + "302「成功」但应用真正登出的那个会话一个都没清");
        assertEquals("hzy", outcome.response().getHeader(TenantResolveFilter.HEADER_TENANT_CODE));
    }

    @Test
    @DisplayName("/connect/logout 的 aud 是数组时取第一个：两种受众写法都要认")
    void logoutAcceptsAnAudienceArray() throws Exception {
        when(appTenantDirectory.tenantIdOfClient("hzy-app")).thenReturn(Optional.of(9L));
        when(resolver.resolveById(9L)).thenReturn(Optional.of(tenant(9L, "hzy", "ACTIVE")));
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/connect/logout");
        request.setContentType("application/x-www-form-urlencoded");
        request.setParameter("id_token_hint", idTokenHint("{\"aud\":[\"hzy-app\",\"other\"],\"sub\":\"u-1\"}"));

        assertEquals(9L, run(request).tenantId(),
                "OIDC 允许多个受众；只认字符串形态会把数组写法的应用全部打回默认租户，"
                        + "而该分支为 form POST（有些客户端把整个登出请求发成 POST）");
    }

    @Test
    @DisplayName("/connect/logout 的 id_token_hint 不是 JWT：回落下一档，不允许 500")
    void aMalformedIdTokenHintFallsBack() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        for (String hint : new String[]{"not-a-jwt", "a.b", "a.!!!not-base64!!!.c", "a." + Base64.getUrlEncoder()
                .withoutPadding().encodeToString("not json".getBytes(StandardCharsets.UTF_8)) + ".c"}) {
            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/connect/logout");
            request.setQueryString("id_token_hint=" + hint);

            Outcome outcome = run(request);

            assertTrue(outcome.chained(), "畸形参数不应使过滤器抛出异常并返回 500: " + hint);
            assertEquals(1L, outcome.tenantId());
        }
        verify(appTenantDirectory, never()).tenantIdOfClient(anyString());
    }

    @Test
    @DisplayName("client_id 在场时不再看 id_token_hint：两个信号冲突时以规范里更明确的那个为准")
    void theClientIdStillOutranksTheIdTokenHint() throws Exception {
        when(appTenantDirectory.tenantIdOfClient("explicit-app")).thenReturn(Optional.of(11L));
        when(appTenantDirectory.tenantIdOfClient("aud-app")).thenReturn(Optional.of(9L));
        when(resolver.resolveById(11L)).thenReturn(Optional.of(tenant(11L, "tenantc", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/connect/logout");
        request.setQueryString("client_id=explicit-app&id_token_hint=" + idTokenHint("{\"aud\":\"aud-app\"}"));

        assertEquals(11L, run(request).tenantId(),
                "SAS 自己会校验 client_id 与 id_token 的 aud 一致（不一致直接 invalid_request），"
                        + "过滤器只需与它同口径：谁是显式参数就用谁");
        verify(appTenantDirectory, never()).tenantIdOfClient("aud-app");
    }

    @Test
    @DisplayName("id_token_hint 只在 /connect/logout 上生效：别的路径上带了也不看")
    void theIdTokenHintTierIsScopedToTheLogoutPath() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
        request.setQueryString("id_token_hint=" + idTokenHint("{\"aud\":\"hzy-app\"}"));

        assertEquals(1L, run(request).tenantId());
        verify(appTenantDirectory, never()).tenantIdOfClient("hzy-app");
    }

    @Test
    @DisplayName("/oauth2/device_verification 的 user_code 决定租户：设备确认也读对的会话")
    void deviceVerificationTakesTheTenantFromTheUserCode() throws Exception {
        when(deviceCodeTenantDirectory.tenantIdOfUserCode("WDJB-MJHT")).thenReturn(Optional.of(9L));
        when(resolver.resolveById(9L)).thenReturn(Optional.of(tenant(9L, "hzy", "ACTIVE")));
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/oauth2/device_verification");
        request.setContentType("application/x-www-form-urlencoded");
        request.setParameter("user_code", "WDJB-MJHT");

        assertEquals(9L, run(request).tenantId(),
                "这一腿没有 client_id，过去一路落到默认租户：租户 B 的人在设备上确认授权，"
                        + "读到的是默认租户的会话，或者被要求用默认租户的账号登录");
    }

    @Test
    @DisplayName("查不到的 user_code 回落默认租户：短码是查表键，报错是设备码端点的活")
    void anUnknownUserCodeFallsBackInsteadOfRejecting() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/device_verification");
        request.setQueryString("user_code=ZZZZ-ZZZZ");

        Outcome outcome = run(request);

        assertTrue(outcome.chained(), "打错短码必须由 SAS 回 invalid_grant，而不是过滤器给一个 404");
        assertEquals(1L, outcome.tenantId());
        verify(deviceCodeTenantDirectory).tenantIdOfUserCode("ZZZZ-ZZZZ");
    }

    @Test
    @DisplayName("超长 user_code 不进查表：不给一个匿名端点配无界查询")
    void anOverlongUserCodeIsIgnored() throws Exception {
        when(resolver.resolveDefault()).thenReturn(Optional.of(tenant(1L, "default", "ACTIVE")));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/device_verification");
        request.setQueryString("user_code=" + "A".repeat(65));

        assertEquals(1L, run(request).tenantId());
        verify(deviceCodeTenantDirectory, never()).tenantIdOfUserCode(anyString());
    }

    /** 造一枚只有 payload 有意义的 JWT：aud 解析只看中间那一段，不验签。 */
    private static String idTokenHint(String payloadJson) {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        return encoder.encodeToString("{\"alg\":\"RS256\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + encoder.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8)) + ".signature";
    }

    private Outcome run(MockHttpServletRequest request) throws ServletException, IOException {
        return run(filter, request);
    }

    private Outcome run(TenantResolveFilter target, MockHttpServletRequest request) throws ServletException, IOException {
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean chained = new AtomicBoolean();
        AtomicLong tenantId = new AtomicLong(-1);
        target.doFilter(request, response, (req, res) -> {
            chained.set(true);
            // 必须在链内读取：过滤器在 finally 中清空 ThreadLocal，离开链后无法读取该值
            tenantId.set(TenantContext.tenantId());
        });
        return new Outcome(chained.get(), tenantId.get(), response);
    }

    private static TenantResolver.TenantInfo tenant(long id, String code, String status) {
        return new TenantResolver.TenantInfo(id, code, code, status, false);
    }
}
