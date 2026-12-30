package com.nexusiam.common.web;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.common.api.TraceContext;
import com.nexusiam.common.tenant.AppTenantDirectory;
import com.nexusiam.common.tenant.DeviceCodeTenantDirectory;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.common.util.JsonUtils;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.Locale;
import java.util.Optional;

/**
 * 租户解析过滤器。识别优先级：
 * <ol>
 *   <li>显式请求头 {@code X-Tenant-Code} / {@code X-Tenant-Id}</li>
 *   <li>路径前缀 {@code /t/{tenantCode}/...}</li>
 *   <li>协议端点上的 {@code client_id} → 该应用所属的租户（见 {@link #clientIdOf}）</li>
 *   <li>自定义域名 / 租户子域</li>
 *   <li>平台默认租户</li>
 * </ol>
 * 解析结果写入 {@link TenantContext}，同时补充 IP、User-Agent 等风险信号采集所需的上下文。
 * 第 3 档只在 {@link #isInternalPath} 为真时生效：同一域名下不同租户的应用跳各自的 OIDC 登录链接时，
 * 请求上除了 {@code client_id} 没有任何租户信号，否则全都落到默认租户。
 */
@Slf4j
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
@RequiredArgsConstructor
public class TenantResolveFilter extends OncePerRequestFilter {

    public static final String HEADER_TENANT_CODE = "X-Tenant-Code";
    public static final String HEADER_TENANT_ID = "X-Tenant-Id";
    public static final String HEADER_DEVICE_FP = "X-Device-Fingerprint";
    public static final String PATH_TENANT_PREFIX = "/t/";
    /** OAuth2/OIDC 的客户端标识参数名。取自查询串、{@code Basic} 头或 form 表单体，见 {@link #clientIdOf}。 */
    private static final String PARAM_CLIENT_ID = "client_id";
    /** RP-Initiated Logout 的令牌提示：{@code client_id} 缺席时，应用归属只能从它的 {@code aud} 里取。 */
    private static final String PARAM_ID_TOKEN_HINT = "id_token_hint";
    /** 设备码流程里用户手输的短码，是那一腿唯一的租户信号。 */
    private static final String PARAM_USER_CODE = "user_code";
    private static final String BASIC_PREFIX = "Basic ";
    /** 只有这两个端点的 {@code client_id} 是可选的或完全不存在，见 {@link #ownerTenantOf}。 */
    private static final String PATH_LOGOUT = "/connect/logout";
    private static final String PATH_DEVICE_VERIFICATION = "/oauth2/device_verification";
    /** id_token_hint 是完整 JWT；超过该长度一律不解析，避免为畸形参数执行无界的解码与 JSON 解析。 */
    private static final int MAX_TOKEN_HINT_LENGTH = 8192;
    /** RFC 8628 的 user_code 通常为 8~9 个字符；上限 64 远超实际实现的取值长度。 */
    private static final int MAX_USER_CODE_LENGTH = 64;
    /** 到期拒绝里的时间展示格式。只到分钟：秒级精度对「什么时候过期」这件事没有信息量。 */
    private static final DateTimeFormatter EXPIRY_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    private final Optional<TenantResolver> tenantResolver;
    private final Optional<AppTenantDirectory> appTenantDirectory;
    private final Optional<DeviceCodeTenantDirectory> deviceCodeTenantDirectory;

    /**
     * 解析租户、回显解析结果、写入上下文。回显 {@code X-Tenant-Code}（已列入 {@code WebConfig} 的
     * CORS {@code exposedHeaders}）供前端与自己请求的租户对照：不一致说明前缀或域名没被认出来，
     * 此时必须报错而不是按默认租户渲染。
     *
     * <p><b>代价：</b>租户编码因此成为可枚举的公开标识——用猜测值发请求、看回显即可判断编码是否存在。
     * 接受这个代价，因为编码不是凭据：它写在租户登录页地址（{@code /t/{code}/login}）与子域回落规则
     * （{@code {code}.{基域}}）里，本来就是发给用户去访问的。</p>
     */
    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (isNestedDispatch(request)) {
            chain.doFilter(request, response);
            return;
        }
        TenantContext.Ctx ctx = TenantContext.Ctx.builder()
                .ip(IpUtils.clientIp(request))
                .userAgent(truncate(request.getHeader("User-Agent"), 512))
                // 与 userAgent 同口径：审计列 actor_device 是 VARCHAR(128)，超长指纹头会使 INSERT
                // 抛 Data too long，而 AuditService.record 忽略异常只留一行 log.error，
                // 攻击者提交超长指纹头即可使其操作不留审计痕迹。
                .deviceFingerprint(truncate(request.getHeader(HEADER_DEVICE_FP), 128))
                .tenantBypass(isInternalPath(request))
                .build();

        Resolution resolution = resolveTenant(request);
        if (resolution.unresolvedCode() != null && !ctx.isTenantBypass()) {
            // 不将编码写入响应体：该值由调用方传入，反射回响应会新增一条外部输入进入响应的
            // 路径，记录在日志中已足够定位。协议端点豁免拒绝：isInternalPath 只含 /oauth2 /connect
            // /userinfo /.well-known /saml2 /cas /forward-auth /actuator，匿名注册与业务接口均不在其中，
            // 因此落到平台租户后在平台租户建号的路径不会进入此分支；这些链的租户由 client_id / 断言 /
            // 会话反查并覆写上下文，拼写错误的 X-Tenant-Code 不应使整台 IdP 返回 404。
            log.warn("请求显式指定的租户不存在，已拒绝: {}", truncate(resolution.unresolvedCode(), 64));
            writeError(response, HttpServletResponse.SC_NOT_FOUND, ErrorCode.TENANT_NOT_FOUND, "指定的租户不存在或尚未生效");
            return;
        }
        TenantResolver.TenantInfo tenant = resolution.tenant();
        if (tenant != null) {
            ctx.setTenantId(tenant.id());
            ctx.setTenantCode(tenant.code());
            // 置于 403 分支之前：被拒绝时也须向调用方回显租户编码，否则前端只收到
            // TENANT_FORBIDDEN，无法区分编码拼写错误与租户被停用
            response.setHeader(HEADER_TENANT_CODE, tenant.code());
            /*
             * 到期判定排在状态判定之前，且不接受 tenantBypass 豁免。到期会被 TenantExpiryTask 自动置为
             * 「已挂起」，两个条件同时成立；先判状态会使所有到期表现为「当前不可用」，而续期与
             * 人工解封是两种不同的处置。协议端点（授权、令牌、断言、Forward Auth、发现文档）同样是
             * 租户对外的能力，到期后继续签发令牌等同于只限制控制台，因此只豁免退出与探针，
             * 见 isExpiryExemptPath。
             */
            if (isCredentialScopedPath(request)) {
                /*
                 * 机器凭据链在这里弃权，不是放行。这三条链的调用方（下游集成、SCIM 客户端、
                 * 源侧目录系统）用平台域名、不带租户信号，本过滤器解出的是默认租户，拿它做
                 * 到期/停用判定是判错对象：默认租户一到期，全平台所有租户的开放 API、SCIM 与
                 * 同步回调一起 403。反过来默认租户健康时也放行不了越权，真正的归属租户要等各自的
                 * 认证环节从凭据里反查。判定因此必须落在反查之后，三条链各有一处，缺一处就是该
                 * 租户停用/到期后其集成仍能读写自己的目录：
                 *   OpenApiTokenService.requireActiveTenantCode
                 *   ScimGuard.requireTenantId
                 *   SyncCallbackService.requireActiveSourceTenant
                 * 三处都用 TenantResolver.TenantInfo.isActive()，判据只有这一份。
                 */
                log.trace("机器凭据链，租户可用性交由凭据反查后的各自闸门判定: {}", request.getRequestURI());
            } else if (tenant.isExpired()) {
                if (!isExpiryExemptPath(request)) {
                    writeError(response, HttpServletResponse.SC_FORBIDDEN, ErrorCode.TENANT_EXPIRED,
                            "租户 " + tenant.code() + " 已于 " + EXPIRY_FORMAT.format(tenant.expireAt()) + " 到期");
                    return;
                }
            } else if (!tenant.isStatusActive() && !ctx.isTenantBypass()) {
                // 状态判定仍豁免协议端点：停用后撤销令牌、introspection 与 JWKS 还要能跑，
                // 否则已签发的令牌没人能收回
                writeError(response, HttpServletResponse.SC_FORBIDDEN, ErrorCode.TENANT_FORBIDDEN,
                        "租户 " + tenant.code() + " 当前不可用");
                return;
            }
        } else {
            ctx.setTenantId(TenantContext.PLATFORM_TENANT_ID);
        }

        try {
            TenantContext.set(ctx);
            // 会话 Cookie 的名字在请求结束时才写出来，那时上下文可能已被清空（Spring Session 的
            // 会话过滤器在 ERROR 派发上还会再跑一遍）。请求属性在错误页转发与 ERROR 派发里都保留。
            request.setAttribute(TenantContext.ATTR_TENANT_ID, ctx.getTenantId());
            if (ctx.getTenantId() != null) {
                MDC.put(TraceContext.MDC_TENANT_ID, String.valueOf(ctx.getTenantId()));
            }
            chain.doFilter(request, response);
        } finally {
            TenantContext.clear();
        }
    }

    /**
     * 判断是否为<b>嵌套</b>调度。只接受 {@code FORWARD}（{@code RequestDispatcher.forward}）与
     * {@code ERROR}（容器错误页）：两者将 URI 换为<b>不带租户信号</b>的地址（典型是 {@code /error}），
     * 而请求仍是原请求。{@code ASYNC} 不在其中：URI 仍为原始 URI，重解析结果相同，只增加一次查库。
     */
    private static boolean isNestedDispatch(HttpServletRequest request) {
        DispatcherType type = request.getDispatcherType();
        return type == DispatcherType.FORWARD || type == DispatcherType.ERROR;
    }

    /**
     * 解析结果。{@code unresolvedCode} 与 {@code tenant} 互斥，用于区分「根本没有租户信号」
     * （回落域名 / 默认租户，设计意图）与「显式指名了一个解析不出来的租户」（必须拒绝）。
     * 两者在 {@code Optional.empty()} 里无法区分：后者若不拒绝，上下文会落到平台租户
     * （{@code tenant_id = 0}），匿名注册就能在平台租户里建号，平台级共享行（系统配置、存储配置、
     * 邮件短信通道凭据）会进入该账号的读取范围，构成隔离漏洞。
     */
    private record Resolution(TenantResolver.TenantInfo tenant, String unresolvedCode) {

        static Resolution of(TenantResolver.TenantInfo tenant) {
            return new Resolution(tenant, null);
        }

        static Resolution unresolved(String code) {
            return new Resolution(null, code);
        }

        static Resolution none() {
            return new Resolution(null, null);
        }
    }

    private Resolution resolveTenant(HttpServletRequest request) {
        if (tenantResolver.isEmpty()) {
            return Resolution.none();
        }
        TenantResolver resolver = tenantResolver.get();

        String headerCode = request.getHeader(HEADER_TENANT_CODE);
        if (headerCode != null && !headerCode.isBlank()) {
            return explicitlyRequested(resolver.resolveByCode(headerCode.trim()), headerCode.trim());
        }
        String headerId = request.getHeader(HEADER_TENANT_ID);
        if (headerId != null && headerId.matches("\\d+")) {
            return explicitlyRequested(resolver.resolveById(Long.parseLong(headerId)), headerId);
        }

        String uri = request.getRequestURI();
        if (uri != null && uri.startsWith(PATH_TENANT_PREFIX)) {
            String rest = uri.substring(PATH_TENANT_PREFIX.length());
            int slash = rest.indexOf('/');
            String code = slash > 0 ? rest.substring(0, slash) : rest;
            if (!code.isBlank()) {
                return explicitlyRequested(resolver.resolveByCode(code), code);
            }
        }

        if (isInternalPath(request)) {
            Optional<Long> ownerTenant = ownerTenantOf(request);
            if (ownerTenant.isPresent()) {
                Optional<TenantResolver.TenantInfo> byClient = resolver.resolveById(ownerTenant.get());
                if (byClient.isPresent()) {
                    return Resolution.of(byClient.get());
                }
            }
        }

        String host = request.getServerName();
        if (host != null && !host.isBlank() && !"localhost".equalsIgnoreCase(host)) {
            Optional<TenantResolver.TenantInfo> byDomain = resolver.resolveByDomain(host);
            if (byDomain.isPresent()) {
                return Resolution.of(byDomain.get());
            }
        }
        // 域名没匹配上不算错误：绝大多数部署只有一个域名，回落默认租户是设计意图
        return resolver.resolveDefault().map(Resolution::of).orElseGet(Resolution::none);
    }

    /** 显式指名了租户却没解析出来：记成「未解析」，由调用方拒绝，而不是静默降级成平台租户。 */
    private Resolution explicitlyRequested(Optional<TenantResolver.TenantInfo> found, String requested) {
        return found.map(Resolution::of).orElseGet(() -> Resolution.unresolved(requested));
    }

    /**
     * 协议端点上的应用归属租户，三级取值顺序：
     * {@code client_id} → RP-Initiated Logout 的 {@code id_token_hint.aud} → 设备码的 {@code user_code}。
     * 后两级是读取正确会话的前提：登录态按租户拆分为 {@code {前缀}_T{租户id}} 多个 Cookie，读取哪一个
     * 取决于此处解析出的租户，而这两个端点的地址栏均不含 {@code client_id}。
     * <ul>
     *   <li>{@code /connect/logout} 的 {@code client_id} 是<b>可选</b>参数，Spring 的
     *       {@code OidcClientInitiatedLogoutSuccessHandler} 与多数客户端库默认只带
     *       {@code id_token_hint}。回落默认租户会读取默认租户的会话，
     *       {@code OidcLogoutAuthenticationProvider} 的「当前登录人 == 令牌签发人」比对失败并返回
     *       {@code invalid_token: sub}（登出 400）；默认租户没有会话时 SAS 跳过比对返回 302「成功」，
     *       而应用实际需要登出的会话未被清除。</li>
     *   <li>{@code /oauth2/device_verification} 的第一步（手动输入短码后的 POST）只有
     *       {@code user_code}，租户误落默认租户会读错会话或将用户导向默认租户登录页。</li>
     * </ul>
     * <b>两者都只用于选择 Cookie 名，不参与授权判定。</b>伪造 {@code aud} 指向其它租户最多只能读到该
     * 租户的 Cookie 名：SAS 随即按库中授权记录校验该令牌（查不到即 {@code invalid_token: id_token_hint}），
     * 不会返回会话内容。{@code user_code} 是设备端显示、用户手动输入的一次性凭据，取值错误只返回
     * {@code invalid_grant}。查不到一律返回 empty 并回落下一级，不按显式信号那样拒绝：它们只是查表键，
     * 非法值由 Spring Authorization Server 按协议报错。
     */
    private Optional<Long> ownerTenantOf(HttpServletRequest request) {
        String clientId = clientIdOf(request);
        if (clientId != null) {
            Optional<Long> owner = appTenantDirectory.flatMap(directory -> directory.tenantIdOfClient(clientId));
            if (owner.isEmpty()) {
                log.debug("client_id 未能解析出租户，回落下一个识别档: {}", truncate(clientId, 64));
            }
            return owner;
        }
        String uri = request.getRequestURI();
        if (PATH_LOGOUT.equals(uri)) {
            // 权威归属在已签发令牌的 aud 上：SAS 从不为登出写库，请求参数里也只有可能没有 client_id
            String audience = audienceOf(idTokenHintOf(request));
            return audience == null
                    ? Optional.empty()
                    : appTenantDirectory.flatMap(directory -> directory.tenantIdOfClient(audience));
        }
        if (PATH_DEVICE_VERIFICATION.equals(uri)) {
            return deviceCodeTenantDirectory
                    .flatMap(directory -> directory.tenantIdOfUserCode(userCodeOf(request)));
        }
        return Optional.empty();
    }

    /**
     * 取出本次请求的 {@code client_id}，取不到返回 null。识别顺序：查询串 → {@code Basic} 头 → form
     * 表单体。第三档覆盖同意页：{@code consent.html} 的两个表单都是
     * {@code method="post" th:action="${postAction}"}，{@code postAction} 即授权端点自己，
     * {@code client_id} 只作为隐藏表单体字段存在；少了这一档，同意 POST 解析到默认租户，会读错按租户
     * 拆分的会话 Cookie 并把用户弹回默认租户登录页。
     *
     * <p>读表单体在本仓安全：{@code request.getParameter} 对 {@code application/x-www-form-urlencoded}
     * 会让容器把表单体解析进参数表并缓存，下游 {@code getParameter} 读那份缓存；受影响的是读裸流的组件，
     * 而 {@code getInputStream} / {@code getReader} / {@code ContentCachingRequestWrapper} 在
     * {@code main/java} 下只有 {@code MultipartFile} 那一处命中。SAS 在这些端点上的转换器
     * （{@code OAuth2AuthorizationCodeRequestAuthenticationConverter}、
     * {@code OAuth2AuthorizationConsentAuthenticationConverter}、{@code ClientSecretPostAuthenticationConverter}）
     * 全是参数式的；{@code getParameter} 对非 form-urlencoded 的 content type 不碰请求体，
     * {@code @RequestBody} 端点零影响。查询串与表单体同时带 {@code client_id} 时以查询串为准，
     * 与 {@code getParameter} 的取值顺序一致，避免过滤器与 SAS 认定不同的客户端。</p>
     */
    private String clientIdOf(HttpServletRequest request) {
        String fromQuery = queryParam(request.getQueryString(), PARAM_CLIENT_ID);
        if (fromQuery != null) {
            return fromQuery;
        }
        String fromBasic = basicAuthClientId(request.getHeader("Authorization"));
        if (fromBasic != null) {
            return fromBasic;
        }
        return formParam(request, PARAM_CLIENT_ID);
    }

    /**
     * 仅在 form POST 上读表单体里的参数，其余请求一律返回 null。方法 + content type 两档限定收窄
     * 影响半径：没有任何 JSON 体端点需要 {@code client_id}。
     */
    private static String formParam(HttpServletRequest request, String name) {
        if (!"POST".equalsIgnoreCase(request.getMethod())) {
            return null;
        }
        String contentType = request.getContentType();
        if (contentType == null
                || !contentType.toLowerCase(Locale.ROOT).startsWith(MediaType.APPLICATION_FORM_URLENCODED_VALUE)) {
            return null;
        }
        String value = request.getParameter(name);
        return value == null || value.isBlank() ? null : value.trim();
    }

    /** RP-Initiated Logout 的 {@code id_token_hint}：查询串优先，其次 form 体（SAS 的登出转换器两种都认）。 */
    private static String idTokenHintOf(HttpServletRequest request) {
        String fromQuery = queryParam(request.getQueryString(), PARAM_ID_TOKEN_HINT);
        return fromQuery != null ? fromQuery : formParam(request, PARAM_ID_TOKEN_HINT);
    }

    /** 设备码短码：同样两级取值，并拒绝超长输入。 */
    private static String userCodeOf(HttpServletRequest request) {
        String fromQuery = queryParam(request.getQueryString(), PARAM_USER_CODE);
        String code = fromQuery != null ? fromQuery : formParam(request, PARAM_USER_CODE);
        return code == null || code.length() > MAX_USER_CODE_LENGTH ? null : code;
    }

    /**
     * 从 {@code id_token_hint} 中只读取 {@code aud}，<b>不验签</b>。该值只用于选择读取哪一个会话
     * Cookie，认证与授权全部由 SAS 按库中的授权记录完成（验签、aud、iss、当前登录人比对）。
     * 此处不得验签：{@code /connect/logout} 匿名可达，令牌可能已过期（规范允许过期后仍用于登出），
     * 验签与时效校验会拒绝该令牌，而此时必须允许登出。{@code aud} 可能是字符串或数组（多个受众），两种均接受。
     * JSON 使用 Jackson 的 {@code readTree}：畸形输入只抛异常返回 null，不会将 8KB 无效字符串写入日志；
     * 带 warn 的 {@code JsonUtils.toMap} 会使该匿名端点成为日志放大器。
     */
    private static String audienceOf(String idTokenHint) {
        if (idTokenHint == null || idTokenHint.isEmpty() || idTokenHint.length() > MAX_TOKEN_HINT_LENGTH) {
            return null;
        }
        int first = idTokenHint.indexOf('.');
        int second = first < 0 ? -1 : idTokenHint.indexOf('.', first + 1);
        if (second < 0) {
            return null;
        }
        JsonNode payload;
        try {
            payload = JsonUtils.mapper().readTree(new String(
                    Base64.getUrlDecoder().decode(idTokenHint.substring(first + 1, second)), StandardCharsets.UTF_8));
        } catch (IllegalArgumentException | JsonProcessingException e) {
            // 不是 JWT、base64url 坏掉、payload 不是 JSON：一律当成「没有线索」，回落下一档
            return null;
        }
        JsonNode aud = payload == null ? null : payload.get("aud");
        if (aud == null) {
            return null;
        }
        if (aud.isTextual()) {
            return aud.asText().isBlank() ? null : aud.asText();
        }
        if (aud.isArray()) {
            for (JsonNode item : aud) {
                if (item.isTextual() && !item.asText().isBlank()) {
                    return item.asText();
                }
            }
        }
        return null;
    }

    /** 手写查询串解析：让查询档与表单体档分开取值，两处都带 {@code client_id} 时确定性地以查询串为准。 */
    private static String queryParam(String queryString, String name) {
        if (queryString == null || queryString.isBlank()) {
            return null;
        }
        for (String pair : queryString.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0 || !name.equals(pair.substring(0, eq))) {
                continue;
            }
            try {
                String value = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8).trim();
                if (!value.isEmpty()) {
                    return value;
                }
            } catch (IllegalArgumentException e) {
                // 百分号转义坏了：这不是本过滤器该报错的事，交给下游按非法请求处理
                return null;
            }
        }
        return null;
    }

    /**
     * 从 {@code client_secret_basic} 的 Authorization 头中取出 client_id（第一个冒号之前的部分）。
     * <b>secret 部分不得离开本方法</b>：不进日志、不进异常消息、不进上下文，只定位第一个冒号，
     * 后半段随局部变量丢弃。无法解析（不是 Basic、Base64 非法、没有冒号、client_id 为空）一律返回
     * null，由调用方回落下一级，非法凭据由 Spring Authorization Server 拒绝。
     */
    private static String basicAuthClientId(String authorization) {
        if (authorization == null || !authorization.regionMatches(true, 0, BASIC_PREFIX, 0, BASIC_PREFIX.length())) {
            return null;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(authorization.substring(BASIC_PREFIX.length()).trim());
            String credentials = new String(decoded, StandardCharsets.UTF_8);
            int colon = credentials.indexOf(':');
            if (colon <= 0) {
                return null;
            }
            String clientId = credentials.substring(0, colon).trim();
            return clientId.isEmpty() ? null : clientId;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * 协议端点与内部端点不做域名级租户隔离：它们的租户来自请求携带的凭据或标识（SAML 由
     * {@code SamlIdpService} 用 {@code app.getTenantId()} 查授权，OIDC 由上面的 {@code client_id} 档解析）。
     * {@code /connect/}（RP-Initiated Logout）也在其中：租户停用后登出必须仍可用，与
     * {@code /oauth2/revoke} 同因，否则已签发的会话没人能收回；且不绕过时这里没有解析出的租户，
     * {@code OidcLogoutResponseHandler} 跳转门户登录页就带不上 {@code tenant} 参数。
     * <b>本判定不参与到期拦截</b>：它只表示「这些路径上的租户不能从域名推断」，不代表「到期后还能用」，
     * 后者由 {@link #isExpiryExemptPath} 回答。
     */
    private boolean isInternalPath(HttpServletRequest request) {
        String uri = request.getRequestURI();
        if (uri == null) {
            return false;
        }
        return uri.startsWith("/actuator")
                || uri.startsWith("/oauth2/")
                || uri.startsWith("/connect/")
                || uri.startsWith("/userinfo")
                || uri.startsWith("/.well-known/")
                || uri.startsWith("/saml2/")
                || uri.startsWith("/cas/")
                || uri.startsWith("/forward-auth");
    }

    /**
     * 到期后仍然放行的路径，只有两类：
     * <ul>
     *   <li><b>退出：</b>{@code /api/v1/auth/logout}、{@code /connect/logout}、{@code /saml2/slo}、
     *       {@code /cas/logout}。它们只执行删除会话与通知下游，拦截不提升安全性（有效期内的会话已
     *       被本过滤器拒绝），却会使浏览器 cookie 与下游登录态无法清除。到期期间本就无法登录，
     *       该出口只用于结束会话，不提供新的访问能力。</li>
     *   <li><b>进程探针：</b>{@code /actuator}。它不是租户资源，而是编排层的存活判据；绑定租户
     *       可用性会使单个租户到期即摘除整个平台的流量。</li>
     * </ul>
     * 除此之外一律拦截：{@code /oauth2/**}（含 authorize、token、revoke、introspect、
     * device_verification）、{@code /connect/**} 的其余端点、{@code /saml2/**} 的其余端点、
     * {@code /cas/**} 的其余端点、{@code /forward-auth}、{@code /userinfo}、{@code /.well-known/**}，
     * 以及 {@code /api/v1/**} 的全部业务接口。
     *
     * <p><b>机器凭据链不进入本方法</b>：{@code /open/v1/**}、{@code /scim/v2/**} 与
     * {@code /api/v1/sync/callback/**} 由 {@link #isCredentialScopedPath} 提前跳过，到期在各自认证
     * 环节反查归属租户后补充判定（{@code OpenApiTokenService.requireActiveTenantCode}、
     * {@code ScimGuard.requireTenantId}、{@code SyncCallbackService.requireActiveSourceTenant}）。
     * 接入新凭据链时必须同步补充该判定，不得认为过滤器已完成拦截。</p>
     */
    private static boolean isExpiryExemptPath(HttpServletRequest request) {
        String uri = request.getRequestURI();
        if (uri == null) {
            return false;
        }
        return uri.startsWith("/actuator")
                || "/api/v1/auth/logout".equals(uri)
                || "/logout".equals(uri)
                || "/connect/logout".equals(uri)
                || "/cas/logout".equals(uri)
                // SAML SLO 有两条路由：/saml2/slo 与 /saml2/{tenantCode}/slo
                || (uri.startsWith("/saml2/") && uri.endsWith("/slo"));
    }

    /**
     * 租户权威在<b>凭据</b>上而不在请求上的路径：开放 API、SCIM、身份源入站回调。与
     * {@link #isInternalPath} 刻意不合并：后者表示「租户不能从域名推断」（豁免域名级隔离与未解析编码的
     * 拒绝），本方法表示「这里解析出的租户不是判定对象」（豁免到期与停用拦截）。协议端点属于前者不属于
     * 后者——它们的租户由 {@code client_id} 反查得出，到期应在过滤器拦住。三条链都必须在自己的认证环节
     * 补判归属租户可用性（清单见 {@code doFilterInternal}）；往这里加路径而不同步加那道闸，等于给该链上
     * 的所有租户开一张永不过期的通行证。
     */
    private static boolean isCredentialScopedPath(HttpServletRequest request) {
        String uri = request.getRequestURI();
        if (uri == null) {
            return false;
        }
        return uri.startsWith("/open/v1/")
                || uri.startsWith("/scim/v2/")
                || uri.startsWith("/api/v1/sync/callback/");
    }

    private String truncate(String value, int max) {
        if (value == null || value.length() <= max) {
            return value;
        }
        return value.substring(0, max);
    }

    /**
     * 传输层状态与业务码同向：{@code TENANT_NOT_FOUND} 返回 404，{@code TENANT_FORBIDDEN} 返回 403。
     * 统一为 403 会使网关日志无法区分编码拼写错误与租户被停用，只能解析响应体的业务码。
     * 前端两种状态都读 {@code R.message} 提示，不会判定为会话失效（会话失效只认 401 / 2000）。
     */
    private void writeError(HttpServletResponse response, int status, ErrorCode code, String message) throws IOException {
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        response.getWriter().write(JsonUtils.toJson(R.fail(code, message)));
    }
}
