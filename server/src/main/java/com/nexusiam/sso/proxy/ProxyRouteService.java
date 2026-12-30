package com.nexusiam.sso.proxy;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.service.AppService;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.JsonUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 反向代理路由的管理与匹配。
 *
 * <h2>匹配语义</h2>
 * <ol>
 *   <li>先按 {@code match_host} 过滤（为空表示匹配任意 host，支持 {@code *.example.com} 通配）；</li>
 *   <li>再在候选里按 {@code match_path_prefix} <b>最长前缀优先</b>取值，与 Nginx {@code location} 语义一致；</li>
 *   <li>host 精确声明的路由优先于 host 为空的路由；</li>
 *   <li>仍有并列时按 id 升序取第一条，保证判定确定可复现。</li>
 * </ol>
 *
 * <h2>租户解析</h2>
 * <p>有会话时租户取自主体，只在该租户内匹配。没有会话时无法确定租户，
 * 此时按 host + path 在<b>所有租户</b>里找命中项（见 {@link ProxyRouteMapper#selectActiveAcrossTenants(int)}，
 * 这是本模块唯一一处刻意的跨租户读取）：若最高优先级的命中项分属不同租户，则判定为
 * {@link ForwardAuthDecision#AMBIGUOUS_ROUTE} 并拒绝——<b>绝不猜租户</b>，
 * 猜错等于把一个租户的身份断言发给另一个租户的应用。</p>
 *
 * <h2>它不做反向代理</h2>
 * <p>{@code upstreamUrl} / {@code stripPath} 只是描述性元数据，供
 * {@code GET /forward-auth/deploy-hints} 生成网关配置片段与运维排查使用。
 * NexusIAM 只做「判定 + 头注入」，真正的流量转发永远由 Nginx / Traefik / Envoy 完成。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ProxyRouteService {

    /** 单次匹配最多载入的路由条数；路由是人工配置项，量级为几十条 */
    private static final int MAX_ROUTES = 1000;

    private static final Pattern HEADER_TOKEN = Pattern.compile("^[A-Za-z0-9!#$%&'*+\\-.^_`|~]{1,128}$");
    private static final Pattern HOST_NAME = Pattern.compile(
            "^(\\*\\.)?[A-Za-z0-9]([A-Za-z0-9\\-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9\\-]{0,61}[A-Za-z0-9])?)*$");

    /**
     * 禁止映射的头。这些头由网关或 HTTP 协议本身掌控，
     * 由身份断言去覆盖它们要么无意义、要么会破坏请求语义（例如伪造 Authorization 绕过上游鉴权）。
     */
    private static final Set<String> FORBIDDEN_HEADER_NAMES = Set.of(
            "host", "content-length", "content-type", "transfer-encoding", "connection", "keep-alive",
            "authorization", "proxy-authorization", "cookie", "set-cookie", "upgrade", "expect",
            "te", "trailer", "origin", "referer", "x-forwarded-for", "x-forwarded-proto",
            "x-forwarded-host", "x-forwarded-uri", "x-forwarded-server", "x-real-ip",
            "x-original-uri", "x-original-url", "x-envoy-original-path", "x-auth-mode");

    private final ProxyRouteMapper proxyRouteMapper;
    private final AppMapper appMapper;
    private final AppService appService;
    private final AuditService auditService;

    // ============================== 查询 ==============================

    public PageResult<ProxyRouteVO> page(Long tenantId, ProxyRouteQuery query) {
        ProxyRouteQuery condition = query == null ? new ProxyRouteQuery() : query;
        LambdaQueryWrapper<ProxyRouteEntity> wrapper = new LambdaQueryWrapper<ProxyRouteEntity>()
                .eq(ProxyRouteEntity::getTenantId, tenantId)
                .eq(hasText(condition.getMode()), ProxyRouteEntity::getMode, upper(condition.getMode()))
                .eq(hasText(condition.getStatus()), ProxyRouteEntity::getStatus, upper(condition.getStatus()))
                .eq(hasText(condition.getMatchHost()), ProxyRouteEntity::getMatchHost, trim(condition.getMatchHost()))
                .eq(condition.getAppId() != null, ProxyRouteEntity::getAppId, condition.getAppId())
                .like(hasText(condition.getMatchPathPrefix()),
                        ProxyRouteEntity::getMatchPathPrefix, trim(condition.getMatchPathPrefix()));
        String keyword = condition.getKeyword();
        wrapper.and(keyword != null, w -> w.like(ProxyRouteEntity::getName, keyword)
                .or().like(ProxyRouteEntity::getMatchPathPrefix, keyword)
                .or().like(ProxyRouteEntity::getMatchHost, keyword)
                .or().like(ProxyRouteEntity::getUpstreamUrl, keyword));
        wrapper.orderByDesc(ProxyRouteEntity::getId);
        IPage<ProxyRouteEntity> page = proxyRouteMapper.selectPage(
                Page.of(condition.getPageNum(), condition.getPageSize()), wrapper);
        return PageResult.of(page.getRecords().stream().map(ProxyRouteVO::from).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    public ProxyRouteEntity require(Long tenantId, Long id) {
        if (id == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "路由 ID 不能为空");
        }
        ProxyRouteEntity entity = proxyRouteMapper.selectOne(new LambdaQueryWrapper<ProxyRouteEntity>()
                .eq(ProxyRouteEntity::getId, id)
                .eq(ProxyRouteEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "反向代理路由不存在: " + id);
        }
        return entity;
    }

    public ProxyRouteVO detail(Long tenantId, Long id) {
        ProxyRouteEntity entity = require(tenantId, id);
        return ProxyRouteVO.from(entity, appName(entity));
    }

    /** 当前租户启用中的路由摘要，供 {@code GET /forward-auth/routes} 排查「这条路径归哪条规则管」。 */
    public List<ProxyRouteVO.Summary> summaries(Long tenantId) {
        return proxyRouteMapper.selectActiveByTenant(tenantId, MAX_ROUTES).stream()
                .map(entity -> ProxyRouteVO.from(entity).toSummary())
                .toList();
    }

    public List<ProxyRouteEntity> activeRoutes(Long tenantId) {
        return proxyRouteMapper.selectActiveByTenant(tenantId, MAX_ROUTES);
    }

    /**
     * 批量解析路由名称，供 {@code GET /forward-auth/stats} 把 routeId 翻译成可读名称。
     * {@code tenantId} 非空时只返回该租户的路由；为空表示平台管理员跨租户视图。
     */
    public Map<Long, String> namesOf(Long tenantId, java.util.Collection<Long> ids) {
        if (ids == null || ids.isEmpty()) {
            return Map.of();
        }
        List<ProxyRouteEntity> routes = proxyRouteMapper.selectList(new LambdaQueryWrapper<ProxyRouteEntity>()
                .select(ProxyRouteEntity::getId, ProxyRouteEntity::getName)
                .eq(tenantId != null, ProxyRouteEntity::getTenantId, tenantId)
                .in(ProxyRouteEntity::getId, ids));
        Map<Long, String> names = new LinkedHashMap<>();
        if (routes != null) {
            routes.forEach(route -> names.put(route.getId(), route.getName()));
        }
        return names;
    }

    /**
     * 轻量自检：真正执行一次启用路由查询，供 {@code GET /forward-auth/ready} 报告数据库可用性。
     * 刻意不用 SELECT 1，因为那测不出路由表本身的问题（表缺失、权限不足等）。
     */
    public boolean healthCheck() {
        try {
            proxyRouteMapper.selectActiveAcrossTenants(1);
            return true;
        } catch (RuntimeException e) {
            log.warn("proxy route readiness check failed: {}", e.getMessage());
            return false;
        }
    }

    // ============================== 匹配 ==============================

    /**
     * 找出所有覆盖 {@code host + path} 的启用路由，按特异性从高到低排序。
     *
     * @param tenantId 为 null 表示无会话、需要跨租户匹配（调用方必须自行处理多租户并列的情况）
     * @return 空列表表示没有任何路由覆盖该请求
     */
    public List<ProxyRouteEntity> findMatches(Long tenantId, String host, String path) {
        String normalizedHost = host == null ? "" : host.trim().toLowerCase(Locale.ROOT);
        String normalizedPath = ForwardAuthRequestParser.normalizePath(path);
        List<ProxyRouteEntity> routes = tenantId == null
                ? proxyRouteMapper.selectActiveAcrossTenants(MAX_ROUTES)
                : proxyRouteMapper.selectActiveByTenant(tenantId, MAX_ROUTES);
        if (routes == null || routes.isEmpty()) {
            return List.of();
        }
        List<ProxyRouteEntity> hits = new ArrayList<>();
        for (ProxyRouteEntity route : routes) {
            if (!hostMatches(route.getMatchHost(), normalizedHost)) {
                continue;
            }
            String prefix = route.getMatchPathPrefix();
            if (prefix == null || prefix.isBlank()) {
                continue;
            }
            if (pathMatchesPrefix(normalizedPath, prefix)) {
                hits.add(route);
            }
        }
        hits.sort(specificityComparator());
        return hits;
    }

    /**
     * 路径前缀匹配。<b>按路径段边界匹配，而不是直接 startsWith</b>。
     *
     * <p>直接 {@code startsWith} 会让声明为 {@code /public} 的路由同时命中
     * {@code /public-secret}：操作者只登记了 {@code /public} 是宽松的（无角色要求），
     * 结果 {@code /public-secret} 被一并放行——这是一个静默的 fail-open。
     * 反过来，一条严格路由也会把 403 泄漏到同前缀的兄弟路径上。</p>
     *
     * <p>规则与 nginx 的 {@code location /admin/} + {@code location = /admin} 组合等价：</p>
     * <ul>
     *   <li>去掉声明前缀末尾的斜杠（{@code /admin/} 与 {@code /admin} 同义）；</li>
     *   <li>前缀为空或为 {@code /} → 匹配全部路径；</li>
     *   <li>否则要求 {@code path} 恰好等于前缀，或以 {@code 前缀 + "/"} 开头。</li>
     * </ul>
     *
     * <p>{@code deploy-hints} 生成的网关片段必须与本方法保持同一语义，
     * 否则会出现「网关把请求送来了、IAM 说没有路由」或反过来的错配。</p>
     */
    static boolean pathMatchesPrefix(String path, String prefix) {
        if (path == null || prefix == null) {
            return false;
        }
        String declared = trimTrailingSlash(prefix.trim());
        if (declared.isEmpty() || "/".equals(declared)) {
            return true;
        }
        return path.equals(declared) || path.startsWith(declared + "/");
    }

    /**
     * 最高优先级命中项。若并列的第一名分属不同租户，返回 null 并把并列项写进 {@code ambiguous}。
     *
     * @param ambiguous 出参：仅当发生跨租户并列时被填充
     */
    public ProxyRouteEntity bestMatch(List<ProxyRouteEntity> matches, List<ProxyRouteEntity> ambiguous) {
        if (matches == null || matches.isEmpty()) {
            return null;
        }
        ProxyRouteEntity best = matches.get(0);
        List<ProxyRouteEntity> tied = new ArrayList<>();
        for (ProxyRouteEntity candidate : matches) {
            if (sameSpecificity(best, candidate)) {
                tied.add(candidate);
            } else {
                break;
            }
        }
        if (tied.size() > 1) {
            Set<Long> tenants = new LinkedHashSet<>();
            tied.forEach(route -> tenants.add(route.getTenantId()));
            if (tenants.size() > 1) {
                ambiguous.addAll(tied);
                return null;
            }
        }
        return best;
    }

    /**
     * 重定向白名单主机集合，用于 {@code /oauth2/start} 与 {@code /oauth2/callback} 的开放重定向防护。
     *
     * <p>来源有两处：</p>
     * <ol>
     *   <li>所有启用路由声明的 {@code match_host} 与 {@code upstream_url} 的主机部分
     *       ——这里必须跨租户读取，因为发起跳转时用户通常还没有会话，无法确定租户；
     *       只取主机名，不回传任何路由配置。</li>
     *   <li>这些路由所属租户下、状态为 ACTIVE 的应用的 {@code home_url} 主机部分
     *       ——这一条<b>显式带 tenant_id IN (...)</b>，把范围收敛到本次流程可能涉及的租户。</li>
     * </ol>
     */
    public Set<String> redirectWhitelistHosts() {
        Set<String> hosts = new LinkedHashSet<>();
        Set<Long> tenantIds = new LinkedHashSet<>();
        List<ProxyRouteEntity> routes = proxyRouteMapper.selectActiveAcrossTenants(MAX_ROUTES);
        if (routes != null) {
            for (ProxyRouteEntity route : routes) {
                if (route.getTenantId() != null) {
                    tenantIds.add(route.getTenantId());
                }
                if (hasText(route.getMatchHost())) {
                    addHost(hosts, route.getMatchHost());
                }
                addHost(hosts, hostOf(route.getUpstreamUrl()));
            }
        }
        if (!tenantIds.isEmpty()) {
            List<AppEntity> apps = appMapper.selectList(new LambdaQueryWrapper<AppEntity>()
                    .select(AppEntity::getHomeUrl)
                    .in(AppEntity::getTenantId, tenantIds)
                    .eq(AppEntity::getStatus, AppService.STATUS_ACTIVE)
                    .isNotNull(AppEntity::getHomeUrl)
                    .last("LIMIT 2000"));
            if (apps != null) {
                apps.forEach(app -> addHost(hosts, hostOf(app.getHomeUrl())));
            }
        }
        return hosts;
    }

    private static void addHost(Set<String> hosts, String host) {
        if (!hasText(host)) {
            return;
        }
        String value = host.trim().toLowerCase(Locale.ROOT);
        if (value.startsWith("*.")) {
            // 通配域名不能作为重定向白名单条目，展开没有意义，直接跳过
            return;
        }
        String stripped = ForwardAuthRequestParser.stripPort(value);
        if (hasText(stripped)) {
            hosts.add(stripped);
        }
    }

    private Comparator<ProxyRouteEntity> specificityComparator() {
        return Comparator
                .comparingInt((ProxyRouteEntity route) -> -prefixLength(route.getMatchPathPrefix()))
                .thenComparingInt(route -> hasText(route.getMatchHost()) ? 0 : 1)
                .thenComparing(route -> route.getTenantId() == null ? 0L : route.getTenantId())
                .thenComparing(route -> route.getId() == null ? 0L : route.getId());
    }

    private boolean sameSpecificity(ProxyRouteEntity left, ProxyRouteEntity right) {
        return prefixLength(left.getMatchPathPrefix()) == prefixLength(right.getMatchPathPrefix())
                && hasText(left.getMatchHost()) == hasText(right.getMatchHost());
    }

    /**
     * 特异性度量：去掉末尾斜杠后的前缀长度。
     * {@code /admin} 与 {@code /admin/} 在 {@link #pathMatchesPrefix} 里同义，
     * 特异性也必须相同，否则一个无意义的尾斜杠就能改变哪条路由胜出。
     */
    private static int prefixLength(String prefix) {
        return prefix == null ? 0 : trimTrailingSlash(prefix.trim()).length();
    }

    /** match_host 为空表示匹配任意 host；支持 {@code *.example.com} 单级/多级通配。 */
    static boolean hostMatches(String pattern, String host) {
        if (!hasText(pattern)) {
            return true;
        }
        if (host == null || host.isBlank()) {
            return false;
        }
        String declared = ForwardAuthRequestParser.stripPort(pattern.trim()).toLowerCase(Locale.ROOT);
        String actual = ForwardAuthRequestParser.stripPort(host.trim()).toLowerCase(Locale.ROOT);
        if (declared.equals(actual)) {
            return true;
        }
        if (declared.startsWith("*.")) {
            String suffix = declared.substring(1);
            return actual.endsWith(suffix) && actual.length() > suffix.length();
        }
        return false;
    }

    static String trimTrailingSlash(String value) {
        if (value == null) {
            return null;
        }
        String result = value;
        while (result.length() > 1 && result.endsWith("/")) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }

    // ============================== 变更 ==============================

    @Transactional(rollbackFor = Exception.class)
    public ProxyRouteVO create(Long tenantId, ProxyRouteSaveRequest request) {
        ProxyRouteEntity entity = new ProxyRouteEntity();
        entity.setTenantId(tenantId);
        apply(entity, request);
        requireUniqueName(tenantId, entity.getName(), null);
        proxyRouteMapper.insert(entity);
        audit(tenantId, "proxy_route.create", "CREATE", entity);
        return ProxyRouteVO.from(entity, appName(entity));
    }

    @Transactional(rollbackFor = Exception.class)
    public ProxyRouteVO update(Long tenantId, Long id, ProxyRouteSaveRequest request) {
        ProxyRouteEntity entity = require(tenantId, id);
        apply(entity, request);
        requireUniqueName(tenantId, entity.getName(), entity.getId());
        proxyRouteMapper.updateById(entity);
        audit(tenantId, "proxy_route.update", "UPDATE", entity);
        return ProxyRouteVO.from(require(tenantId, id), appName(entity));
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long id) {
        ProxyRouteEntity entity = require(tenantId, id);
        proxyRouteMapper.deleteById(entity.getId());
        audit(tenantId, "proxy_route.delete", "DELETE", entity);
    }

    private void apply(ProxyRouteEntity entity, ProxyRouteSaveRequest request) {
        entity.setName(validateName(request.getName()));
        entity.setMode(normalizeMode(request.getMode()));
        entity.setStatus(normalizeStatus(request.getStatus()));
        entity.setMatchPathPrefix(validatePathPrefix(request.getMatchPathPrefix()));
        entity.setMatchHost(validateHost(request.getMatchHost()));
        entity.setUpstreamUrl(validateUpstreamUrl(entity.getMode(), request.getUpstreamUrl()));
        entity.setAppId(validateAppId(request.getAppId()));
        entity.setRequiredScopes(ProxyRouteVO.normalizeCsv(request.getRequiredScopes()));
        entity.setRequiredRoles(ProxyRouteVO.normalizeCsv(request.getRequiredRoles()));
        entity.setCookieDomain(validateHost(request.getCookieDomain()));
        entity.setSessionTtlSeconds(validateTtl(request.getSessionTtlSeconds()));
        entity.setPassUserHeaders(Boolean.FALSE.equals(request.getPassUserHeaders()) ? 0 : 1);
        entity.setHeaderMappings(validateHeaderMappings(request.getHeaderMappings()));
        entity.setStripPath(Boolean.TRUE.equals(request.getStripPath()) ? 1 : 0);
    }

    private void requireUniqueName(Long tenantId, String name, Long selfId) {
        Long count = proxyRouteMapper.selectCount(new LambdaQueryWrapper<ProxyRouteEntity>()
                .eq(ProxyRouteEntity::getTenantId, tenantId)
                .eq(ProxyRouteEntity::getName, name)
                .ne(selfId != null, ProxyRouteEntity::getId, selfId));
        if (count != null && count > 0) {
            throw new BizException(ErrorCode.CONFLICT, "路由名称已存在: " + name);
        }
    }

    // ============================== 校验 ==============================

    /**
     * 路由名称校验。
     *
     * <p>名称会被 {@code GET /forward-auth/deploy-hints} 拼进 nginx / Traefik / Envoy 的配置片段，
     * 且总是出现在<b>注释行</b>里。含 CR / LF 的名称会提前终止注释，
     * 把攻击者可控的文本变成网关的真实配置指令（配置注入）。
     * 这里在入库前就挡掉，比在每个生成器里逐处转义更可靠。</p>
     */
    static String validateName(String name) {
        if (!hasText(name)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "路由名称不能为空");
        }
        String value = name.trim();
        if (value.chars().anyMatch(c -> c < 0x20 || c == 0x7F)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "路由名称不能包含控制字符（换行会被拼进网关配置片段的注释里，构成配置注入）");
        }
        return value;
    }

    static String normalizeMode(String mode) {
        if (!hasText(mode)) {
            return ProxyRouteEntity.MODE_FORWARD_AUTH;
        }
        String value = mode.trim().toUpperCase(Locale.ROOT);
        if (!ProxyRouteEntity.MODE_FORWARD_AUTH.equals(value) && !ProxyRouteEntity.MODE_OAUTH2_PROXY.equals(value)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "mode 只能是 FORWARD_AUTH 或 OAUTH2_PROXY，收到: " + mode);
        }
        return value;
    }

    static String normalizeStatus(String status) {
        if (!hasText(status)) {
            return ProxyRouteEntity.STATUS_ACTIVE;
        }
        String value = status.trim().toUpperCase(Locale.ROOT);
        if (!ProxyRouteEntity.STATUS_ACTIVE.equals(value) && !ProxyRouteEntity.STATUS_DISABLED.equals(value)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "status 只能是 ACTIVE 或 DISABLED，收到: " + status);
        }
        return value;
    }

    static String validatePathPrefix(String prefix) {
        if (!hasText(prefix)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "受保护路径前缀不能为空");
        }
        String value = prefix.trim();
        if (!value.startsWith("/")) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "受保护路径前缀必须以 / 开头，收到: " + value);
        }
        if (value.contains("?") || value.contains("#")) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "受保护路径前缀不能包含 ? 或 #，请只填路径部分: " + value);
        }
        if (value.chars().anyMatch(c -> c < 0x20 || c == 0x7F)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "受保护路径前缀不能包含控制字符");
        }
        // 前缀会被原样拼进 deploy-hints 生成的网关配置：Traefik / Envoy 的 YAML 双引号标量、
        // Traefik 规则里的反引号匹配器、nginx 的正则 location（双引号在 nginx 配置里是 token 分隔符）。
        // 真实路径前缀不会出现引号，直接在入库前挡掉，胜过在每个生成器里各自转义。
        if (value.indexOf('"') >= 0 || value.indexOf('\'') >= 0 || value.indexOf('`') >= 0
                || value.indexOf('\\') >= 0) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "受保护路径前缀不能包含引号或反斜杠（\" ' ` \\），它会被原样拼进网关配置片段: " + value);
        }
        String normalized = ForwardAuthRequestParser.normalizePath(value);
        if (normalized.contains("..")) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "受保护路径前缀不能包含路径穿越片段: " + value);
        }
        if (normalized.length() > 255) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "受保护路径前缀最长 255 字符");
        }
        return normalized;
    }

    /**
     * 允许为空（匹配任意 host），允许 {@code *.example.com} 通配。
     * Cookie 域常写成 {@code .example.com}，这里统一去掉前导点（现代浏览器语义等价）。
     */
    static String validateHost(String host) {
        if (!hasText(host)) {
            return null;
        }
        String value = host.trim();
        if (value.startsWith(".")) {
            value = value.substring(1);
        }
        if (value.isEmpty()) {
            return null;
        }
        if (value.length() > 255) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "主机名最长 255 字符");
        }
        if (!HOST_NAME.matcher(value).matches()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "主机名不合法（只允许域名、*.domain 通配，不含端口与协议）: " + host.trim());
        }
        return value.toLowerCase(Locale.ROOT);
    }

    /**
     * OAUTH2_PROXY 模式必须给出后端地址；两种模式下只要填写就必须是合法 http(s) URL。
     * 该地址只用于生成网关配置片段，NexusIAM 不会向它发起任何请求。
     */
    static String validateUpstreamUrl(String mode, String upstreamUrl) {
        boolean required = ProxyRouteEntity.MODE_OAUTH2_PROXY.equals(mode);
        if (!hasText(upstreamUrl)) {
            if (required) {
                throw new BizException(ErrorCode.VALIDATION_FAILED,
                        "mode=OAUTH2_PROXY 时 upstreamUrl 必填，网关需要据此把流量转发到后端");
            }
            return null;
        }
        String value = upstreamUrl.trim();
        if (value.length() > 512) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "后端地址最长 512 字符");
        }
        URI uri;
        try {
            uri = new URI(value);
        } catch (URISyntaxException e) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "后端地址不是合法 URL: " + value);
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "后端地址必须是 http(s) URL，收到 scheme: " + (uri.getScheme() == null ? "(空)" : uri.getScheme()));
        }
        if (!hasText(uri.getHost())) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "后端地址缺少主机名: " + value);
        }
        return value;
    }

    private Long validateAppId(Long appId) {
        if (appId == null) {
            return null;
        }
        // AppService.require 内部会校验存在性并调用 SecurityUtils.requireSameTenant，
        // 因此跨租户引用别家应用会被拒绝（平台管理员除外，与全站一致）。
        AppEntity app = appService.require(appId);
        return app.getId();
    }

    private String appName(ProxyRouteEntity entity) {
        if (entity == null || entity.getAppId() == null) {
            return null;
        }
        try {
            AppEntity app = appService.require(entity.getAppId());
            return app == null ? null : app.getName();
        } catch (BizException e) {
            // 应用被删除后路由仍可查看，只是不再显示应用名；这里不能让整个查询失败
            log.debug("proxy route {} references missing app {}: {}",
                    entity.getId(), entity.getAppId(), e.getMessage());
            return null;
        }
    }

    static Integer validateTtl(Integer ttl) {
        if (ttl == null) {
            return ProxyRouteEntity.DEFAULT_SESSION_TTL_SECONDS;
        }
        if (ttl < 60 || ttl > 604800) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "会话有效期必须在 60 ~ 604800 秒之间，收到: " + ttl);
        }
        return ttl;
    }

    /**
     * 校验自定义头映射。
     *
     * <p>值必须是 {@link ForwardAuthPrincipalField} 里登记过的字段码——取不到的字段一律拒绝保存。
     * 原因：这些头是发给上游应用的<b>可信身份断言</b>，静默注入空头会让上游把「没有邮箱」
     * 当成合法状态、甚至落到默认账号上，构成身份混淆。</p>
     */
    static String validateHeaderMappings(Map<String, String> mappings) {
        if (mappings == null || mappings.isEmpty()) {
            return null;
        }
        List<String> unknownFields = new ArrayList<>();
        List<String> illegalNames = new ArrayList<>();
        List<String> reservedNames = new ArrayList<>();
        Map<String, String> normalized = new LinkedHashMap<>();
        mappings.forEach((rawName, rawField) -> {
            String name = rawName == null ? "" : rawName.trim();
            String field = rawField == null ? "" : rawField.trim();
            if (!HEADER_TOKEN.matcher(name).matches()) {
                illegalNames.add(String.valueOf(rawName));
                return;
            }
            if (FORBIDDEN_HEADER_NAMES.contains(name.toLowerCase(Locale.ROOT))) {
                reservedNames.add(name);
                return;
            }
            if (ForwardAuthPrincipalField.byCode(field).isEmpty()) {
                unknownFields.add(name + " -> " + rawField);
                return;
            }
            normalized.put(name, ForwardAuthPrincipalField.byCode(field).orElseThrow().code());
        });
        if (!illegalNames.isEmpty()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "头名称不是合法的 HTTP token: " + illegalNames);
        }
        if (!reservedNames.isEmpty()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "以下头由网关或 HTTP 协议掌控，不允许作为身份断言注入: " + reservedNames);
        }
        if (!unknownFields.isEmpty()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "header_mappings 引用了 UserPrincipal 上不存在的字段: " + unknownFields
                            + "；可用字段见 GET /api/v1/meta/iam-fields?usage=proxyHeader，可选值: "
                            + ForwardAuthPrincipalField.codes());
        }
        if (normalized.isEmpty()) {
            return null;
        }
        return JsonUtils.toJson(normalized);
    }

    /** 反序列化并再次校验，供判定路径使用（历史数据可能包含非法字段码）。 */
    public static Map<String, String> safeMappings(ProxyRouteEntity entity) {
        Map<String, String> mappings = ProxyRouteVO.parseMappings(entity == null ? null : entity.getHeaderMappings());
        if (mappings == null || mappings.isEmpty()) {
            return Map.of();
        }
        Map<String, String> usable = new LinkedHashMap<>(mappings.size());
        mappings.forEach((name, field) -> {
            if (name == null || !HEADER_TOKEN.matcher(name.trim()).matches()) {
                return;
            }
            if (FORBIDDEN_HEADER_NAMES.contains(name.trim().toLowerCase(Locale.ROOT))) {
                return;
            }
            if (ForwardAuthPrincipalField.byCode(field).isEmpty()) {
                return;
            }
            usable.put(name.trim(), ForwardAuthPrincipalField.byCode(field).orElseThrow().code());
        });
        return usable;
    }

    static String hostOf(String url) {
        if (!hasText(url)) {
            return null;
        }
        try {
            String host = new URI(url.trim()).getHost();
            return hasText(host) ? host.toLowerCase(Locale.ROOT) : null;
        } catch (URISyntaxException e) {
            return null;
        }
    }

    // ============================== 审计 ==============================

    private void audit(Long tenantId, String eventType, String action, ProxyRouteEntity entity) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("mode", entity.getMode());
        detail.put("matchHost", entity.getMatchHost());
        detail.put("matchPathPrefix", entity.getMatchPathPrefix());
        detail.put("upstreamUrl", entity.getUpstreamUrl());
        detail.put("appId", entity.getAppId());
        detail.put("requiredRoles", entity.getRequiredRoles());
        detail.put("requiredScopes", entity.getRequiredScopes());
        detail.put("passUserHeaders", entity.getPassUserHeaders());
        detail.put("headerMappings", entity.getHeaderMappings());
        detail.put("status", entity.getStatus());
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.CONFIG)
                .eventType(eventType)
                .action(action)
                .result(AuditResult.SUCCESS)
                .severity(AuditSeverity.INFO)
                .actorType("USER")
                .actorId(SecurityUtils.currentUserId() == null ? null : String.valueOf(SecurityUtils.currentUserId()))
                .actorName(SecurityUtils.currentUsername())
                .targetType("PROXY_ROUTE")
                .targetId(String.valueOf(entity.getId()))
                .targetName(entity.getName())
                .appId(entity.getAppId())
                .resource("proxy-route:" + entity.getId())
                .detail(detail)
                .build());
    }

    // ============================== 小工具 ==============================

    static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String trim(String value) {
        return value == null ? null : value.trim();
    }

    private static String upper(String value) {
        return value == null ? null : value.trim().toUpperCase(Locale.ROOT);
    }
}
