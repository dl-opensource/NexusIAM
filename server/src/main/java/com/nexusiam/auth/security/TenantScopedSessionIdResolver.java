package com.nexusiam.auth.security;

import com.nexusiam.common.tenant.TenantContext;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.session.web.http.CookieSerializer;
import org.springframework.session.web.http.DefaultCookieSerializer;
import org.springframework.session.web.http.HttpSessionIdResolver;

import java.util.ArrayList;
import java.util.List;

/**
 * 按租户拆分会话 Cookie 的<b>会话 id 解析器</b>：同一个浏览器可以同时持有多个租户的会话，互不覆盖。
 *
 * <p><b>为什么必须拆。</b>授权服务器链是有状态的，而不拆分时全站只有一个 {@code NEXUSIAM_SESSION}。
 * 于是「已登录默认租户」的浏览器访问租户 B 的应用时，{@code TenantResolveFilter} 已按
 * {@code client_id} 正确解析出 B，Spring Session 返回的却仍是默认租户那个 {@code UserPrincipal}；
 * SAS 判定「已认证」后继续执行，跨租户直到 {@code OidcTenantIsolationProvider} 才被发现，
 * 此时已无法再跳转登录页。Cookie 名跟随<b>应用的</b>租户之后，B 的请求读不到默认租户的会话，
 * 匿名 → 走 SAS 既有的「未认证」分支 → 同意页受 {@code authenticated()} 约束 →
 * {@code ExceptionTranslationFilter} → {@code SpaAuthenticationEntryPoint} → 租户 B 的登录页。
 * 这也是「多租户会话并存」的实现点：登出只删除当前租户的 cookie，其余租户的会话不变。</p>
 *
 * <p><b>后缀用租户 id，不用租户编码。</b>三条理由：租户 id 永不为 null
 * （无租户信号时回落 {@code TenantContext.PLATFORM_TENANT_ID = 0}），而 {@code tenantCode()} 可以是 null，
 * 用编码需增加一条「无名」分支；编码在控制台可改，<b>修改一次编码即终止该租户全部会话</b>；
 * 而编码要进 cookie 名就必须做字符白名单消毒，消毒本身会产生碰撞（{@code a.b} 与 {@code a_b} 同名），
 * <b>两个租户共用一个 cookie 名正是本类要消除的隔离漏洞</b>。id 无需消毒、天然无碰撞。
 * 可读性由 {@code X-Tenant-Code} 响应头补充，DevTools 里两者同屏可见。</p>
 *
 * <h2>为什么是 {@link HttpSessionIdResolver} 而不是 {@code CookieSerializer}</h2>
 *
 * <p><b>读写必须用同一个名字，而 {@code CookieSerializer} 的写侧拿不到请求。</b>
 * {@code CookieSerializer#writeCookieValue(CookieValue)} 没有 {@code HttpServletRequest} 参数，
 * 于是名字只能从 {@link TenantContext} 这个 ThreadLocal 实时取得。而请求结束时写 cookie 的那一刻，
 * 租户上下文<b>可能已被清空</b>：Spring Session 的会话过滤器在 <b>ERROR 派发</b>上还会再执行一次
 * （{@code SessionRepositoryFilter#doFilterNestedErrorDispatch}），而那次派发发生在原请求的整条过滤器链
 * 退出之后，{@code TenantResolveFilter} 的 {@code finally} 已把上下文清空，
 * {@link TenantContext#tenantId()} 于是回落平台租户 0。</p>
 *
 * <p>具体后果：{@code /connect/logout} 的失败响应（SAS 走 {@code response.sendError}，
 * 因此触发错误页重入）会把<b>租户 B 的会话 id 写进平台租户的 {@code NEXUSIAM_SESSION_T0}</b>。
 * 浏览器于是同时持有 {@code _T2} 与 {@code _T0} 两个 cookie、值却是同一枚会话 id，
 * 与「按租户拆分会话」的目标相反。</p>
 *
 * <p>{@link HttpSessionIdResolver} 的三个方法（{@code resolveSessionIds} / {@code setSessionId} /
 * {@code expireSession}）<b>都带 request</b>，而请求属性在错误页转发与 ERROR 派发里都原样保留。
 * 于是名字改从 {@link TenantContext#ATTR_TENANT_ID} 这个请求属性取：
 * <b>同一次请求里读 cookie 与写 cookie 必然同名</b>，与上下文什么时候被清空无关。</p>
 *
 * <p><b>Domain 与租户隔离是两个正交的维度。</b>隔离由 cookie 名里的租户 id 保证：
 * {@code tenant-a.example.com} 与 {@code tenant-b.example.com} 解析出租户 a/b 之后各读各自的名字，
 * 即便 {@code Domain} 覆盖整个父域也读不到对方的会话。{@code Domain} 只决定
 * 「哪些主机能看见该 cookie」。默认留空（host-only）时，会话只在写入它的那个主机上可见，
 * 因此主域建立的会话在租户子域上读不到，表现为更换入口后需重新登录。
 * 部署在同一个父域下、需要租户子域直接复用主域登录态时，把 {@code Domain} 设为该父域。</p>
 *
 * <p>放宽 {@code Domain} 的代价是<b>子域互信</b>：父域下任一子域都能收到该 cookie。
 * 因此它必须是显式配置项而不是默认值，且只在 HTTPS（{@code secure=true}）下使用。
 * {@code HttpOnly} 恒为开启，脚本读不到值，风险面是子域被接管。
 * {@code SameSite=Lax} 在父子域之间仍算同站，不构成阻断。</p>
 */
public final class TenantScopedSessionIdResolver implements HttpSessionIdResolver {

    private static final String TENANT_SUFFIX_PREFIX = "_T";

    /** 与 Spring 自己的 {@code CookieHttpSessionIdResolver} 同义：同一次请求里只写一次 cookie。 */
    private static final String WRITTEN_SESSION_ID_ATTR = TenantScopedSessionIdResolver.class.getName()
            + ".WRITTEN_SESSION_ID_ATTR";

    private final String baseName;
    private final boolean secure;
    /** 为空表示 host-only；非空则作为 {@code Domain} 属性写出，已去掉前导点（{@code .example.com} → {@code example.com}）。 */
    private final String domain;

    public TenantScopedSessionIdResolver(String baseName, boolean secure, String domain) {
        this.baseName = baseName;
        this.secure = secure;
        this.domain = normalizeDomain(domain);
    }

    /**
     * 去掉前导点并去除首尾空白。
     *
     * <p>运维习惯写 {@code .example.com}（旧 RFC 的写法），但 Spring Session 的
     * {@code DefaultCookieSerializer.setDomainName} 用一个不允许前导点的正则做校验，
     * 透传过去会在<b>请求期</b>抛 {@code Invalid cookie domain}，登录返回 500，
     * 而配置本身显示为正常。RFC 6265 规定前导点被忽略，因此在入口归一化。
     * 归一化为空串等同于未配置，回到 host-only，而不是写出一个 {@code Domain=} 空值。</p>
     */
    private static String normalizeDomain(String domain) {
        if (domain == null) {
            return null;
        }
        String normalized = domain.trim();
        while (normalized.startsWith(".")) {
            normalized = normalized.substring(1);
        }
        return normalized.isEmpty() ? null : normalized;
    }

    /**
     * 只认当前租户那一个名字。
     *
     * <p><b>必须自己实现，不能只改写入侧</b>：{@code DefaultCookieSerializer.cookieName} 是私有字段，
     * 它的读侧只认那一个名字。这里是一次按名字精确匹配的扫描；因为写入侧关掉了 Base64，
     * 值原样返回、不做解码。浏览器里并存多颗租户 cookie 时<b>只返回当前租户那一个</b>，
     * 回落到「找不到就试试裸基名」会把旧 cookie 变成跨租户复用的通道，正是要堵的口。</p>
     */
    @Override
    public List<String> resolveSessionIds(HttpServletRequest request) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return List.of();
        }
        String name = cookieName(request);
        List<String> values = new ArrayList<>(1);
        for (Cookie cookie : cookies) {
            String value = cookie.getValue();
            if (name.equals(cookie.getName()) && value != null && !value.isEmpty()) {
                values.add(value);
            }
        }
        return values;
    }

    @Override
    public void setSessionId(HttpServletRequest request, HttpServletResponse response, String sessionId) {
        if (sessionId.equals(request.getAttribute(WRITTEN_SESSION_ID_ATTR))) {
            return;
        }
        request.setAttribute(WRITTEN_SESSION_ID_ATTR, sessionId);
        write(request, response, sessionId);
    }

    @Override
    public void expireSession(HttpServletRequest request, HttpServletResponse response) {
        // 空值即删除：CookieValue 对空值自动把 max-age 置 0
        write(request, response, "");
    }

    /**
     * 写 cookie。
     *
     * <p>每次调用新建一个委派实例。不能对共享实例 {@code setCookieName(...)}：那是单例 bean 上的可变共享状态，
     * 并发下两个请求会互相覆盖 cookie 名，表现为偶发读到其他主体的会话。也不做 map 缓存：
     * 一个十几个字段的 POJO 相对一次 Redis 往返可以忽略，而缓存会随历史租户无界增长。</p>
     *
     * <p>复用 {@link DefaultCookieSerializer} 而不是自行拼接 {@code Set-Cookie}，以避免重复实现
     * SameSite / Secure / Domain / Path / Max-Age 那套框架逻辑。配置与拆分之前逐项一致，
     * 尤其 {@code secure} 只由配置决定、不由请求 scheme 推导，这是对外承诺的运维契约。</p>
     */
    private void write(HttpServletRequest request, HttpServletResponse response, String value) {
        DefaultCookieSerializer delegate = new DefaultCookieSerializer();
        delegate.setCookieName(cookieName(request));
        delegate.setCookiePath("/");
        delegate.setUseHttpOnlyCookie(true);
        delegate.setUseSecureCookie(this.secure);
        // SameSite=Lax 阻断跨站 POST，是 Cookie 会话最实用的 CSRF 防线
        delegate.setSameSite("Lax");
        delegate.setUseBase64Encoding(false);
        // 每次调用都是新实例，所以在这里按需设置不构成上面说的共享可变状态问题。
        // 登出走的也是本方法（空值即 Max-Age=0），因此删除时自动带上同一个 Domain，
        // 不会出现「Domain 版写进去、host-only 版删不掉」的残留。
        // 用的是 setDomainName 而不是 setDomainNamePattern：后者会按当前请求 Host 推导，
        // 与「一个显式配置值」的语义不同，而且会在子域上写出各自不同的 Domain。
        if (this.domain != null) {
            delegate.setDomainName(this.domain);
        }
        delegate.writeCookieValue(new CookieSerializer.CookieValue(request, response, value));
    }

    /**
     * 本次请求的 cookie 名。
     *
     * <p>租户 id 取自<b>请求属性</b>（{@link TenantContext#ATTR_TENANT_ID}，由租户解析过滤器在请求入口写入），
     * 而不是现取 {@link TenantContext#tenantId()}：属性在错误页转发与 ERROR 派发里都保留，
     * 上下文不会。取不到属性时才回落到上下文——那是「租户过滤器没跑」的场景，
     * 此时回落平台租户 0 与旧行为一致。</p>
     */
    private String cookieName(HttpServletRequest request) {
        return this.baseName + TENANT_SUFFIX_PREFIX + tenantIdOf(request);
    }

    private long tenantIdOf(HttpServletRequest request) {
        Object attribute = request == null ? null : request.getAttribute(TenantContext.ATTR_TENANT_ID);
        if (attribute instanceof Number number) {
            return number.longValue();
        }
        return TenantContext.tenantId();
    }
}
