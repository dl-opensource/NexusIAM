package com.nexusiam.auth.security;

import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UriUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.format.DateTimeFormatter;
import java.util.Optional;

/**
 * 平台管理员的「以租户身份操作」开关。
 *
 * <p>{@code X-Act-As-Tenant} 带目标租户的<b>数字 id</b>，写进
 * {@link TenantContext.Ctx#getActingTenantId()}，业务读写按 {@link TenantContext#effectiveTenantId()}
 * 落到该租户；物理租户（{@link TenantContext#tenantId()}）不变。</p>
 *
 * <p><b>必须独立于 {@code X-Tenant-Id}</b>：后者由 {@code TenantResolveFilter} 改写
 * {@code TenantContext.tenantId()}，而会话 Cookie 名是 {@code {前缀}_T{tenantId}}
 * （{@code TenantScopedSessionIdResolver}）。复用它会让平台管理员的下一个请求去读租户 B 那颗
 * 不存在的 Cookie，本人被踢下线，登出还会清租户 B 的会话台账。</p>
 *
 * <p><b>作用路径刻意收窄</b>（见 {@link #scopedToSwitch}）：认证生命周期不接受切换，
 * 否则口令、MFA、会话会写到别人名下；租户管理自身也不接受，否则切过去后看不到租户列表、切不回来。
 * 非平台管理员带该头一律 403 而非静默忽略，以留下越权尝试的记录。</p>
 *
 * <p><b>第二个职责</b>：请求声明的租户必须等于主体归属租户，见 {@link #rejectsForeignPrincipal}。
 * 两者守同一道边界（一次请求作用在哪个租户），且都必须在认证之后、{@code AuthorizationFilter} 之前裁决。</p>
 */
@Slf4j
public class ActAsTenantFilter extends OncePerRequestFilter {

    /** 目标租户 id。与 {@code X-Tenant-Id} 刻意不同名，见类注释。 */
    public static final String HEADER_ACT_AS_TENANT = "X-Act-As-Tenant";

    private static final String API_PREFIX = "/api/v1/";
    /** 登录、改密、MFA、登出：这些端点的「租户」永远指主体自己的租户。 */
    private static final String AUTH_PREFIX = "/api/v1/auth/";
    /**
     * 唯一例外：{@code /me} 必须接受切换头。切换状态只存在于浏览器请求头，服务端不持有，
     * 控制台刷新后只有它能回答当前是否在以别的租户操作；不放行会出现「横幅消失、写操作仍落在 B」。
     * 它是纯读接口，不会像登录/改密/登出那样把口令、MFA 与会话写到其他租户。
     */
    private static final String ME_PATH = "/api/v1/auth/me";
    /** 租户管理必须保持平台视角，否则切换之后就没有入口能切回来了。 */
    private static final String TENANT_PREFIX = "/api/v1/tenants";
    /** 到期拒绝里的时间展示格式，与 {@code TenantResolveFilter} 保持同一口径。 */
    private static final DateTimeFormatter EXPIRY_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    private final ObjectProvider<TenantResolver> tenantResolver;

    public ActAsTenantFilter(ObjectProvider<TenantResolver> tenantResolver) {
        this.tenantResolver = tenantResolver;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        // 先裁「声明的租户是不是你的」再谈切换：顺序颠倒时伪造租户会先被写进上下文再被拒，
        // 日志里只剩一条「切换被拒」
        if (rejectsForeignPrincipal(request, response)) {
            return;
        }
        String raw = request.getHeader(HEADER_ACT_AS_TENANT);
        if (raw == null || raw.isBlank() || !scopedToSwitch(request)) {
            chain.doFilter(request, response);
            return;
        }
        Long target = parseTenantId(raw);
        if (target == null) {
            writeError(response, HttpServletResponse.SC_BAD_REQUEST, ErrorCode.BAD_REQUEST,
                    "切换租户的标识必须是数字租户 ID");
            return;
        }
        UserPrincipal principal = SecurityUtils.currentPrincipal().orElse(null);
        TenantContext.Ctx ctx = TenantContext.get();
        if (ctx == null || principal == null || !Boolean.TRUE.equals(principal.getPlatformAdmin())) {
            log.warn("拒绝非平台管理员的租户切换请求: uri={}, requested={}, principal={}",
                    request.getRequestURI(), raw, principal == null ? "ANONYMOUS" : principal.getUsername());
            writeError(response, HttpServletResponse.SC_FORBIDDEN, ErrorCode.TENANT_FORBIDDEN,
                    "只有平台管理员可以切换租户");
            return;
        }
        Optional<TenantResolver.TenantInfo> tenant = resolve(target);
        if (tenant.isEmpty()) {
            writeError(response, HttpServletResponse.SC_NOT_FOUND, ErrorCode.TENANT_NOT_FOUND,
                    "指定的租户不存在");
            return;
        }
        if (!tenant.get().isActive()) {
            /*
             * 到期先于状态判，与 TenantResolveFilter 同一口径：到期会被 TenantExpiryTask 置成
             * SUSPENDED，两条件同时成立，先判状态会让所有到期退化成「当前不可用」，
             * 而「延长到期时间」与「解除封禁」是两种不同处置。
             * 两个分支都回显租户编码，否则无法区分编码拼错与租户真被停用/到期。
             */
            if (tenant.get().isExpired()) {
                writeError(response, HttpServletResponse.SC_FORBIDDEN, ErrorCode.TENANT_EXPIRED,
                        "租户 " + tenant.get().code() + " 已于 " + EXPIRY_FORMAT.format(tenant.get().expireAt())
                                + " 到期，延长到期时间后才能切换过去操作");
            } else {
                writeError(response, HttpServletResponse.SC_FORBIDDEN, ErrorCode.TENANT_FORBIDDEN,
                        "租户 " + tenant.get().code() + " 当前不可用");
            }
            return;
        }
        /*
         * 切到自己所属租户等同于未切换。若仍写入 actingTenantId，isActingAsTenant() 为 true，
         * 同一份数据被判定为切换态：审计多出 actingTenantId / actorHomeTenantId、AppService 与
         * SigningKeyService 走更严的 acting 分支、/me 回传、控制台显示「正在以 X 操作」而 X 是本人。
         * 前端已禁用该项，但切换状态来自客户端请求头，服务端不能假定它不出现。
         * 归一化而非拒绝：进入自己的租户是成功且幂等的操作，报错会被误解为权限或租户状态异常。
         */
        if (tenant.get().id().equals(principal.getTenantId())) {
            log.debug("切换目标与主体归属租户相同，按未切换处理: tenantId={}, principal={}",
                    tenant.get().id(), principal.getUsername());
            /*
             * 显式清空而非什么都不做。Ctx 每请求由 TenantResolveFilter 新建、本类是唯一写 acting 处，
             * 这两行当前只是置 null；但「切到自己等于没切」须由本类自证，不能依赖上游没写过。
             * 上游若引入默认租户视角，假切换态会复发且无测试失败。
             */
            ctx.setActingTenantId(null);
            ctx.setActingTenantCode(null);
            chain.doFilter(request, response);
            return;
        }
        ctx.setActingTenantId(tenant.get().id());
        ctx.setActingTenantCode(tenant.get().code());
        chain.doFilter(request, response);
    }

    /**
     * 非平台管理员不得让「请求声明的租户」与「自己所属的租户」错开。
     *
     * <p><b>不只依赖会话 Cookie 名。</b>租户请求头（{@code X-Tenant-Code} / {@code X-Tenant-Id}）
     * 与路径前缀 {@code /t/{code}} 都<b>客户端可写</b>，服务层租户过滤以解析结果为准。
     * 另有一层隐式防线：Cookie 名为 {@code {前缀}_T{租户id}}，改头即读不到 Cookie、请求变匿名。
     * 它有三个代价：不出现在任何拒绝逻辑里，改 Cookie 命名、加裸基名回落或引入不依赖该 Cookie 的
     * 认证方式（机器凭证、无状态令牌）都会让它<b>静默失效</b>；失败形态是 401，把越权表现为登录过期；
     * 且无法约束 {@code TenantContext.tenantId()} 之外的租户来源（如域名/子域回落的默认租户）。</p>
     *
     * <p>故此处显式要求「主体租户 == 声明租户」，失败即 403 并留 WARN，阻止租户 A 的管理员
     * 将 {@code X-Tenant-Code} 改为 B 后读取 B 的数据。</p>
     *
     * <p><b>三个刻意豁免</b>：</p>
     * <ul>
     *   <li><b>平台管理员</b>：跨租户是其职责，切换走 {@code X-Act-As-Tenant}，物理租户不变。</li>
     *   <li><b>匿名请求</b>：公开端点（登录页品牌、验证码、公开词条）无主体，租户只决定渲染哪个租户的界面；
     *       需要数据的接口由 {@code AuthorizationFilter} 拒绝匿名访问。</li>
     *   <li><b>{@code /api/v1/auth/**}</b>：登录、登出、改密、MFA 生命周期端点必须能在
     *       「浏览器只持有其他租户会话」时完成（同机登录另一租户），等值断言会把正常登录拒为 403。</li>
     * </ul>
     *
     * <p>比较<b>物理</b>租户（{@link TenantContext#tenantId()}）而非生效租户：
     * 生效租户只可能被平台管理员改变，而该类已豁免。</p>
     */
    private boolean rejectsForeignPrincipal(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        if (!guardedPath(request)) {
            return false;
        }
        UserPrincipal principal = SecurityUtils.currentPrincipal().orElse(null);
        if (principal == null || Boolean.TRUE.equals(principal.getPlatformAdmin())) {
            return false;
        }
        Long home = principal.getTenantId();
        if (home == null) {
            // 无租户主体（非人类主体历史数据、正向代理模拟主体）不构成「A 读 B」攻击，
            // 拒绝会把未知但可能合法的主体类型挡在门外
            return false;
        }
        long declared = TenantContext.tenantId();
        if (declared == home) {
            return false;
        }
        // 只记两个租户 id 与用户名：编码由调用方提供，回写日志无信息量
        log.warn("拒绝租户与主体不一致的请求: uri={}, declared={}, principalTenant={}, principal={}",
                request.getRequestURI(), declared, home, principal.getUsername());
        writeError(response, HttpServletResponse.SC_FORBIDDEN, ErrorCode.TENANT_FORBIDDEN,
                "请求的租户与当前登录账号所属租户不一致");
        return true;
    }

    private boolean guardedPath(HttpServletRequest request) {
        String uri = path(request);
        return uri.startsWith(API_PREFIX) && !uri.startsWith(AUTH_PREFIX);
    }

    /**
     * 请求路径，剥掉 context-path、矩阵参数（{@code ;jsessionid=...} 这类）与段内百分号编码。
     *
     * <p><b>这是整道防线的判据，不是字符串工具。</b>直接对 {@code getRequestURI()} 做
     * {@code startsWith} 有两个 fail-open 方向：</p>
     * <ul>
     *   <li><b>context-path</b>：{@code getRequestURI()} 含它，部署到
     *       {@code server.servlet.context-path} 下会让所有前缀判断整体失配、等值断言静默失效且无日志。
     *       {@code getServletPath()} 不含它。</li>
     *   <li><b>矩阵参数与编码</b>：Spring 路径匹配按段剥掉 {@code ;} 之后部分并按段解码，
     *       而容器把原样的 {@code /api/v1;x/users} 交给过滤器；不剥则该请求既走业务又不被前缀识别。</li>
     * </ul>
     *
     * <p>只做<b>逐段</b>解码，不解码段内 {@code %2F}：那会让一段变两段，与容器拒绝编码斜杠
     * （Tomcat 默认 {@code allowEncodedSlash=false}）的口径冲突。</p>
     */
    private static String path(HttpServletRequest request) {
        String path = request.getServletPath();
        if (path == null || path.isEmpty()) {
            path = request.getRequestURI();
            if (path == null) {
                return "";
            }
            String context = request.getContextPath();
            if (context != null && !context.isEmpty() && path.startsWith(context)) {
                path = path.substring(context.length());
            }
        }
        if (path.indexOf(';') < 0 && path.indexOf('%') < 0) {
            return path;
        }
        String[] segments = path.split("/", -1);
        StringBuilder sb = new StringBuilder(path.length());
        for (int i = 0; i < segments.length; i++) {
            if (i > 0) {
                sb.append('/');
            }
            String segment = segments[i];
            int semi = segment.indexOf(';');
            if (semi >= 0) {
                segment = segment.substring(0, semi);
            }
            sb.append(decodeSegment(segment));
        }
        return sb.toString();
    }

    /** 段内百分号解码；解不开就原样返回，非法编码由容器先拒。 */
    private static String decodeSegment(String segment) {
        if (segment.indexOf('%') < 0) {
            return segment;
        }
        try {
            return UriUtils.decode(segment, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return segment;
        }
    }

    /**
     * 这个请求是否接受租户切换。
     *
     * <p>只有 {@code /api/v1/**} 下的业务接口接受，且排除认证生命周期与租户管理自身。
     * 协议端点（{@code /oauth2/**}、{@code /connect/**}、{@code /saml2/**}、{@code /cas/**}、
     * {@code /sso/**}、{@code /userinfo}、{@code /.well-known/**}）与开放 API（{@code /open/v1/**}）
     * 不在该前缀下，其租户由 {@code client_id}、entityID 或应用归属决定，与管理员切换状态无关。</p>
     */
    private boolean scopedToSwitch(HttpServletRequest request) {
        String uri = path(request);
        if (!uri.startsWith(API_PREFIX)) {
            return false;
        }
        if (ME_PATH.equals(uri)) {
            return true;
        }
        if (uri.startsWith(AUTH_PREFIX)) {
            return false;
        }
        return !uri.equals(TENANT_PREFIX) && !uri.startsWith(TENANT_PREFIX + "/");
    }

    private Long parseTenantId(String raw) {
        String value = raw.trim();
        if (!value.matches("\\d{1,18}")) {
            return null;
        }
        try {
            long id = Long.parseLong(value);
            return id < 0 ? null : id;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private Optional<TenantResolver.TenantInfo> resolve(Long tenantId) {
        TenantResolver resolver = tenantResolver.getIfAvailable();
        if (resolver == null) {
            log.warn("租户解析器未就绪，拒绝切换请求: tenantId={}", tenantId);
            return Optional.empty();
        }
        return resolver.resolveById(tenantId);
    }

    /** 与 {@code TenantResolveFilter} 同一套错误信封与状态码，前端两种都能读 {@code R.message}。 */
    private void writeError(HttpServletResponse response, int status, ErrorCode code, String message)
            throws IOException {
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        response.getWriter().write(JsonUtils.toJson(R.fail(code, message)));
    }
}
