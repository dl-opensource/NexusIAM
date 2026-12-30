package com.nexusiam.sync.connector;

import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.sync.SyncConstants;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import javax.naming.Context;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.OperationNotSupportedException;
import javax.naming.PartialResultException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.naming.ldap.Control;
import javax.naming.ldap.InitialLdapContext;
import javax.naming.ldap.LdapContext;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Hashtable;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 通用 LDAP 连接器（OpenLDAP / 389 / ApacheDS / 网易企业 LDAP 等）。
 *
 * <p>基于 JDK 原生 JNDI（{@link InitialLdapContext}）实现，支持 ldap:// 与 ldaps://、
 * 简单绑定、referral 跟随、分页搜索（服务端不支持分页控件时自动回退简单搜索）、
 * entryUUID / objectGUID 稳定外部 ID，以及基于 modifyTimestamp 的增量拉取。</p>
 *
 * <p>每次 {@code pullFull} / {@code pullIncremental} 只返回一页，翻页由同步引擎驱动。
 * 分页 cookie 绑在连接上，所以上下文按身份源留在 {@link PagedSession} 里活过页边界，
 * 由 {@link #sweepIdleSessions()} 回收被取消的任务留下的连接。</p>
 */
@Slf4j
@Component
public class LdapConnector implements IdentitySourceConnector {

    public static final String DEFAULT_USER_FILTER = "(objectClass=person)";
    public static final String DEFAULT_ORG_FILTER = "(objectClass=organizationalUnit)";
    public static final int DEFAULT_PAGE_SIZE = 500;
    public static final int DEFAULT_MAX_RECORDS = 200000;
    private static final String STATE_ORGS_DONE = "orgsDone";
    private static final String STATE_ORG_SORT = "orgSortNo";
    private static final String PHASE_ORGS = "ORGS";
    private static final String PHASE_USERS = "USERS";

    /** 同时存活的分页枚举上限：正常并发由同步线程池决定，该上限只用于限制被遗弃的会话。 */
    private static final int MAX_LIVE_SESSIONS = 32;
    private static final long SESSION_IDLE_MS = 10 * 60 * 1000L;

    private final Map<Long, PagedSession> sessions = new ConcurrentHashMap<>();

    protected static final List<String> DEFAULT_USER_ATTRIBUTES = List.of(
            "entryUUID", "objectGUID", "nsUniqueId", "uid", "sAMAccountName", "userPrincipalName",
            "cn", "sn", "givenName", "displayName", "mail", "mobile", "telephoneNumber",
            "title", "employeeNumber", "employeeType", "department", "ou", "memberOf",
            "userAccountControl", "nsAccountLock", "modifyTimestamp", "uSNChanged",
            "description", "l", "postalCode", "preferredLanguage");

    protected static final List<String> DEFAULT_ORG_ATTRIBUTES = List.of(
            "entryUUID", "objectGUID", "nsUniqueId", "ou", "cn", "description",
            "telephoneNumber", "mail", "businessCategory", "modifyTimestamp");

    private static final List<String> DEFAULT_ID_ATTRIBUTES =
            List.of("entryUUID", "objectGUID", "nsUniqueId", "uid", "sAMAccountName");
    private static final List<String> DEFAULT_USERNAME_ATTRIBUTES =
            List.of("uid", "sAMAccountName", "userPrincipalName", "cn");
    private static final List<String> DEFAULT_EMAIL_ATTRIBUTES = List.of("mail", "userPrincipalName");
    private static final List<String> DEFAULT_MOBILE_ATTRIBUTES = List.of("mobile", "telephoneNumber");
    private static final List<String> DEFAULT_DISPLAY_NAME_ATTRIBUTES = List.of("displayName", "cn");
    private static final List<String> BINARY_ATTRIBUTES = List.of("objectGUID", "entryUUID", "nsUniqueId", "objectSid");

    /**
     * 全局默认超时与分页大小（nexusiam.identity-source.ldap.*）。
     *
     * <p>只在单个身份源自己的 config JSON 里没写对应键时才用；身份源级配置始终优先。
     * 这一组 @Value 之前是不存在的 —— application.yml 里那三行没有任何绑定者，
     * 运维改了 connect-timeout-ms 不会有任何效果，实际生效的是下面这三个默认值。
     * 默认值与接线前代码里写死的数字保持一致，接线本身不改变既有部署的行为。</p>
     */
    @Value("${nexusiam.identity-source.ldap.connect-timeout-ms:10000}")
    private int defaultConnectTimeoutMs;

    @Value("${nexusiam.identity-source.ldap.read-timeout-ms:60000}")
    private int defaultReadTimeoutMs;

    @Value("${nexusiam.identity-source.ldap.page-size:" + DEFAULT_PAGE_SIZE + "}")
    private int defaultPageSize;

    @Override
    public String type() {
        return SyncConstants.TYPE_LDAP;
    }

    @Override
    public ConnectorCapabilities capabilities() {
        return new ConnectorCapabilities(true, true, true, false, false, false, true);
    }

    // ============================== 连通性自检 ==============================

    @Override
    public void testConnection(SourceConfig cfg) {
        String providerUrl = providerUrl(cfg);
        if (providerUrl == null) {
            throw ConnectorException.connectFailed("身份源未配置 url", null);
        }
        LdapContext ctx = null;
        try {
            ctx = openContext(cfg);
            SearchControls controls = new SearchControls();
            controls.setSearchScope(SearchControls.OBJECT_SCOPE);
            controls.setCountLimit(1);
            controls.setTimeLimit(cfg.intVal("readTimeoutMs", defaultReadTimeoutMs));
            controls.setReturningAttributes(new String[]{"objectClass"});
            NamingEnumeration<SearchResult> results = ctx.search(baseDn(cfg), "(objectClass=*)", controls);
            try {
                if (!results.hasMore()) {
                    throw ConnectorException.connectFailed("绑定成功但 baseDn 下无任何条目: " + baseDn(cfg), null);
                }
            } finally {
                closeQuietly(results);
            }
        } catch (NamingException e) {
            throw ConnectorException.connectFailed("LDAP 连接失败: " + describe(e), e);
        } finally {
            closeQuietly(ctx);
        }
    }

    // ============================== 第一因子口令校验 ==============================

    /**
     * 用用户自己的口令对目录做一次 simple bind，校验登录页的第一因子。
     *
     * <p>安全取舍（这几条是本次能力的全部风险面）：空口令在连接之前就拒——AD 对
     * 「DN 正确 + 空密码」的 simple bind 返回成功（unauthenticated bind），不挡等于知道用户名就能登录；
     * DN 只取自搜索结果，绝不用用户名拼，拼出来的 DN 可能指向另一个人；过滤器值一律走 JNDI
     * 参数化占位符由其转义，用户名里的 {@code *)(} 不会被拼进过滤器；命中不恰好一条即判失败，
     * 不取第一条。超时与任何 NamingException 都按认证失败返回，绝不放行。</p>
     *
     * <p>日志只记异常类型：NamingException 的文本可能带上 providerUrl 一类连接配置，
     * 而 bindPassword 与用户口令在任何分支都不进日志。</p>
     */
    public boolean verifyPassword(SourceConfig cfg, String username, String email, String rawPassword) {
        if (rawPassword == null || rawPassword.isBlank()) {
            return false;
        }
        LdapContext ctx = null;
        try {
            ctx = openContext(cfg);
            String dn = findUserDn(cfg, ctx, username, email);
            if (dn == null) {
                return false;
            }
            return bindAsUser(cfg, dn, rawPassword);
        } catch (NamingException | RuntimeException e) {
            log.warn("LDAP 口令校验未通过 sourceId={}: {}", cfg.getSourceId(), e.getClass().getSimpleName());
            return false;
        } finally {
            closeQuietly(ctx);
        }
    }

    /**
     * username 档优先于 email 档，两档各自独立搜索而不是合成一个 OR 过滤器：
     * 合在一起时 A 的邮箱可能命中 B 的 uid，那就是拿别人的口令登自己的号。
     * 某一档命中多条即整体判失败，不再退到下一档——退下去等于换一个人认。
     */
    private String findUserDn(SourceConfig cfg, LdapContext ctx, String username, String email) throws NamingException {
        List<String> byUsername = searchDns(cfg, ctx, username,
                cfg.list("usernameAttributes", DEFAULT_USERNAME_ATTRIBUTES));
        if (byUsername.size() > 1) {
            log.warn("LDAP 口令校验按用户名命中 {} 条，无法确定是谁，按失败处理 sourceId={}",
                    byUsername.size(), cfg.getSourceId());
            return null;
        }
        if (byUsername.size() == 1) {
            return byUsername.get(0);
        }
        List<String> byEmail = searchDns(cfg, ctx, email, cfg.list("emailAttributes", DEFAULT_EMAIL_ATTRIBUTES));
        if (byEmail.size() != 1) {
            if (byEmail.size() > 1) {
                log.warn("LDAP 口令校验按邮箱命中 {} 条，无法确定是谁，按失败处理 sourceId={}",
                        byEmail.size(), cfg.getSourceId());
            }
            return null;
        }
        return byEmail.get(0);
    }

    /** 最多取两条 DN：多取一条才能把「恰好一条」与「多条」分开，countLimit=1 时两者不可分辨。 */
    private List<String> searchDns(SourceConfig cfg, LdapContext ctx, String value, List<String> attributes)
            throws NamingException {
        if (value == null || value.isBlank() || attributes.isEmpty()) {
            return List.of();
        }
        // 属性名来自管理员配置，值只出现在 {0} 占位符上，由 JNDI 转义；拼字符串就是 LDAP 注入
        StringBuilder or = new StringBuilder();
        for (String attribute : attributes) {
            or.append('(').append(attribute).append("={0})");
        }
        String filter = combine(userFilter(cfg), "(|" + or + ")");
        SearchControls controls = new SearchControls();
        controls.setSearchScope(SearchControls.SUBTREE_SCOPE);
        controls.setReturningObjFlag(false);
        // 只要 DN：1.1 是 LDAP 的「不返回任何属性」OID，避免把 memberOf 一类整份拉回来
        controls.setReturningAttributes(new String[]{"1.1"});
        controls.setCountLimit(2);
        controls.setTimeLimit(cfg.intVal("readTimeoutMs", defaultReadTimeoutMs));
        controls.setDerefLinkFlag(false);
        NamingEnumeration<SearchResult> results =
                ctx.search(baseDn(cfg), filter, new Object[]{value}, controls);
        List<String> dns = new ArrayList<>();
        try {
            while (dns.size() < 2 && results.hasMore()) {
                dns.add(results.next().getNameInNamespace());
            }
        } catch (PartialResultException e) {
            // 认证不接受部分结果：referral 没跟完时「恰好一条」可能只是假象，同步那边可以容忍，这里不行
            log.warn("LDAP 口令校验搜索只拿到部分结果，按失败处理 sourceId={}", cfg.getSourceId());
            return List.of();
        } finally {
            closeQuietly(results);
        }
        return dns;
    }

    private boolean bindAsUser(SourceConfig cfg, String dn, String rawPassword) {
        LdapContext ctx = null;
        try {
            ctx = openBindContext(cfg, dn, rawPassword);
            return true;
        } catch (NamingException | RuntimeException e) {
            log.debug("LDAP 用户 bind 未通过 sourceId={}: {}", cfg.getSourceId(), e.getClass().getSimpleName());
            return false;
        } finally {
            closeQuietly(ctx);
        }
    }

    /** 沿用同步那套 URL / TLS / 超时口径，只把认证主体换成搜索出来的 DN，不另立一套连接配置。 */
    protected Hashtable<String, Object> bindEnv(SourceConfig cfg, String dn, String rawPassword) {
        Hashtable<String, Object> env = buildEnv(cfg);
        env.put(Context.SECURITY_AUTHENTICATION, "simple");
        env.put(Context.SECURITY_PRINCIPAL, dn);
        env.put(Context.SECURITY_CREDENTIALS, rawPassword);
        // 同步用服务账号跟 referral 无所谓，这里跟下去等于把用户刚输入的域口令重放到另一台主机；
        // 校验口令只需要连上这一次，referral 一律不跟，抛出来按认证失败处理。
        env.put(Context.REFERRAL, "ignore");
        return env;
    }

    /** JNDI 在建立连接时就按 SECURITY_* 完成 bind，构造成功即口令正确，失败抛 AuthenticationException。 */
    protected LdapContext openBindContext(SourceConfig cfg, String dn, String rawPassword) throws NamingException {
        return new InitialLdapContext(bindEnv(cfg, dn, rawPassword), null);
    }

    // ============================== 拉取 ==============================

    @Override
    public PullResult pullFull(SourceConfig cfg, PullCursor cursor) {
        return pull(cfg, cursor, null);
    }

    @Override
    public PullResult pullIncremental(SourceConfig cfg, Instant since, PullCursor cursor) {
        if (since == null) {
            return pull(cfg, cursor, null);
        }
        try {
            return pull(cfg, cursor, since);
        } catch (ConnectorException e) {
            log.warn("{} 增量过滤器被服务端拒绝（{}），本次退化为全量拉取", type(), e.getMessage());
            return pull(cfg, cursor, null);
        }
    }

    protected String incrementalAttribute() {
        return "modifyTimestamp";
    }

    /**
     * 一次调用只翻一页，翻页由 {@code SyncEngine} 依据 {@code hasMore} + cursor 驱动。
     *
     * <p>组织与用户是两次独立枚举：先把组织一页页读完，再把 {@code orgsDone} 置位转入用户阶段。
     * 改造前一次调用会把整棵目录读进内存，取消检查点在页边界而这里没有页，
     * 任务计数在整轮结束前一直是 0。</p>
     */
    private PullResult pull(SourceConfig cfg, PullCursor cursor, Instant since) {
        PullCursor state = cursor == null ? PullCursor.first(pageSize(cfg)) : cursor;
        if (state.getPageSize() <= 0) {
            state.setPageSize(pageSize(cfg));
        }
        // 游标为空即新一轮：上一个任务/试跑被取消时留下的会话还停在半路，复用它会让本轮从半路接着读、
        // 前面几页的条目不被枚举，而删除判定却按「读完」生效。与数据库连接器同口径。
        if (state.getState().isEmpty()) {
            discardSession(cfg);
        }
        boolean orgsDone = Boolean.TRUE.equals(state.getState().get(STATE_ORGS_DONE));
        String rawOrgFilter = cfg.str("orgFilter", DEFAULT_ORG_FILTER);
        if (!orgsDone && (rawOrgFilter == null || rawOrgFilter.isBlank())) {
            orgsDone = true;
            state.getState().put(STATE_ORGS_DONE, Boolean.TRUE);
        }
        String phase = orgsDone ? PHASE_USERS : PHASE_ORGS;
        String filter = orgsDone
                ? combine(userFilter(cfg), incrementalFilter(cfg, since))
                : combine(rawOrgFilter, orgIncrementalFilter(cfg, since));
        String[] attributes = orgsDone
                ? userAttributes(cfg).toArray(new String[0])
                : cfg.list("orgAttributes", DEFAULT_ORG_ATTRIBUTES).toArray(new String[0]);

        PagedSession session = sessionFor(cfg, phase, filter, attributes);
        List<SearchResult> entries;
        boolean phaseDone;
        try {
            entries = readPage(cfg, session);
            phaseDone = session.simple || session.cookie.length == 0 || entries.isEmpty()
                    || session.read >= maxRecords(cfg);
        } catch (NamingException e) {
            discardSession(cfg);
            throw ConnectorException.connectFailed("LDAP 搜索失败: " + describe(e), e);
        }

        boolean capped = session.read >= maxRecords(cfg);
        // 命中上限不等于读完：分页模式还带着 cookie 就说明源里仍有未读条目；简单搜索用 countLimit
        // 兜规模，读满即可能还有更多。截断轮 hasMore 照常收尾，但引擎据此拒绝删除检测、不推进水位。
        boolean truncated = session.simple
                ? capped && !entries.isEmpty()
                : capped && session.cookie.length > 0 && !entries.isEmpty();

        List<SourceOrg> orgs = new ArrayList<>();
        List<SourceUser> users = new ArrayList<>();
        if (orgsDone) {
            for (SearchResult entry : entries) {
                try {
                    users.add(toSourceUser(cfg, entry));
                } catch (NamingException | RuntimeException e) {
                    log.warn("解析 LDAP 用户条目失败 dn={}: {}", safeName(entry), e.getMessage());
                }
            }
        } else {
            int sortNo = stateInt(state, STATE_ORG_SORT);
            for (SearchResult entry : entries) {
                try {
                    orgs.add(toSourceOrg(cfg, entry, sortNo++));
                } catch (NamingException | RuntimeException e) {
                    log.warn("解析 LDAP 组织条目失败 dn={}: {}", safeName(entry), e.getMessage());
                }
            }
            state.getState().put(STATE_ORG_SORT, sortNo);
        }

        boolean more;
        if (!phaseDone) {
            more = true;
        } else {
            discardSession(cfg);
            if (orgsDone) {
                more = false;
            } else {
                state.getState().put(STATE_ORGS_DONE, Boolean.TRUE);
                // 组织读完了，但用户还没开始：本轮不能报「读完」，否则引擎会拿它做删除判定
                more = true;
            }
        }
        String watermark = advanceWatermark(cfg, users, since, state.getWatermark());
        state.setWatermark(watermark);
        state.setHasMore(more);
        state.setCookie(null);
        return PullResult.builder()
                .users(users)
                .orgs(orgs)
                .cursor(state)
                .hasMore(more)
                .truncated(truncated)
                .readCount(users.size() + orgs.size())
                .watermark(watermark)
                .build();
    }

    /**
     * 一次分页枚举的存活上下文。
     *
     * <p><b>连接必须活过页边界。</b>RFC 2696 的 cookie 是服务端状态句柄，OpenLDAP 与 AD
     * 都把它绑在建立它的那条连接上：关掉 {@link LdapContext} 再拿同一个 cookie 续翻，
     * 服务端要么判为非法 cookie，要么从第一页重来。所以 LDAP 的逐页拉取不能像 HTTP 连接器
     * 那样「每页重连 + 带上游标」，只能让上下文留在内存里。</p>
     *
     * <p>连接器是单例 bean，上下文不能直接挂字段——两个身份源会互相踩。按 sourceId 存一份，
     * 口径与 {@code syncLock}「同一身份源同时只有一个任务」一致。</p>
     */
    private static final class PagedSession {
        private final LdapContext ctx;
        private final String phase;
        private final String baseDn;
        private final String filter;
        private final String[] attributes;
        private byte[] cookie = new byte[0];
        private boolean simple;
        private int read;
        private long touchedAt = System.currentTimeMillis();

        private PagedSession(LdapContext ctx, String phase, String baseDn, String filter, String[] attributes) {
            this.ctx = ctx;
            this.phase = phase;
            this.baseDn = baseDn;
            this.filter = filter;
            this.attributes = attributes;
        }
    }

    /**
     * 取出当前阶段的枚举上下文，阶段推进或过滤器变化时重建。
     *
     * <p>上下文被空闲清扫回收、或进程重启后这里拿到的是 null，此时<b>本阶段从第一页重来</b>：
     * cookie 已经随连接一起失效，没有别的续翻办法。重来的代价是前面几页的条目会被再读一遍，
     * 落地是幂等 upsert 所以结果不变，只有 readCount 会偏大。</p>
     */
    private PagedSession sessionFor(SourceConfig cfg, String phase, String filter, String[] attributes) {
        long key = sessionKey(cfg);
        PagedSession existing = sessions.get(key);
        if (existing != null && existing.phase.equals(phase)
                && existing.filter.equals(filter) && existing.baseDn.equals(baseDn(cfg))) {
            existing.touchedAt = System.currentTimeMillis();
            return existing;
        }
        discardSession(cfg);
        evictOldestIfFull();
        PagedSession session = new PagedSession(openContext(cfg), phase, baseDn(cfg), filter, attributes);
        session.simple = pageSize(cfg) <= 0;
        sessions.put(key, session);
        return session;
    }

    private long sessionKey(SourceConfig cfg) {
        return cfg.getSourceId() == null ? -1L : cfg.getSourceId();
    }

    private void discardSession(SourceConfig cfg) {
        PagedSession removed = sessions.remove(sessionKey(cfg));
        if (removed != null) {
            closeQuietly(removed.ctx);
        }
    }

    private void evictOldestIfFull() {
        if (sessions.size() < MAX_LIVE_SESSIONS) {
            return;
        }
        sessions.entrySet().stream()
                .min(Comparator.comparingLong(entry -> entry.getValue().touchedAt))
                .ifPresent(oldest -> {
                    closeQuietly(oldest.getValue().ctx);
                    sessions.remove(oldest.getKey());
                });
    }

    /**
     * 回收被取消或崩溃的任务留下的连接。
     *
     * <p>任务取消时引擎只是停止翻页，不会通知连接器「这一轮结束了」。没有这个清扫，
     * 那条 LDAP 连接会一直挂到进程退出。</p>
     */
    @Scheduled(fixedDelayString = "${nexusiam.identity-source.ldap.session-sweep-ms:60000}")
    public void sweepIdleSessions() {
        long deadline = System.currentTimeMillis() - SESSION_IDLE_MS;
        sessions.entrySet().removeIf(entry -> {
            if (entry.getValue().touchedAt >= deadline) {
                return false;
            }
            closeQuietly(entry.getValue().ctx);
            return true;
        });
    }

    /** 只读一页。服务端不支持分页控件时退化为一次简单搜索，那一页就是本阶段的全部。 */
    private List<SearchResult> readPage(SourceConfig cfg, PagedSession session) throws NamingException {
        if (session.simple) {
            List<SearchResult> entries = simpleSearch(cfg, session.ctx, session.baseDn,
                    session.filter, session.attributes, maxRecords(cfg));
            session.read += entries.size();
            return entries;
        }
        String oid = pagedOid(cfg);
        SearchControls controls = searchControls(session.attributes, 0);
        NamingEnumeration<SearchResult> results;
        try {
            session.ctx.setRequestControls(new Control[]{
                    LdapPagedControl.request(oid, pageSize(cfg), session.cookie)});
            results = session.ctx.search(session.baseDn, session.filter, controls);
        } catch (OperationNotSupportedException e) {
            log.info("服务端不支持分页控件 {}，回退为简单搜索", oid);
            // WHY: setRequestControls 是「上下文级」设置，写入后会附加到该 LdapContext 之后的
            // 每一次 LDAP 操作上，而不是只作用于紧随其后的那一次 search。分页控件刚被服务端
            // 拒绝，如果不清掉就调用 simpleSearch，同一个被拒绝的控件会被再发一次，回退路径
            // 必然再次抛 OperationNotSupportedException —— 而这一次没人接，整轮同步直接失败。
            // 先显式清空请求控件，让 ctx 回到「无请求控件」状态，回退搜索与后续复用才成立。
            clearRequestControls(session.ctx);
            session.simple = true;
            return readPage(cfg, session);
        }
        List<SearchResult> page = drain(results);
        session.cookie = readResponseCookie(session.ctx);
        session.read += page.size();
        if (session.read >= maxRecords(cfg)) {
            log.warn("拉取记录数达到上限 {}，提前结束（baseDn={}）", maxRecords(cfg), session.baseDn);
        } else if (page.isEmpty() && session.cookie.length > 0) {
            log.debug("分页返回空结果但仍带 cookie，终止翻页避免死循环");
        }
        return page;
    }

    private int maxRecords(SourceConfig cfg) {
        return cfg.intVal("maxRecords", DEFAULT_MAX_RECORDS);
    }

    private int stateInt(PullCursor state, String key) {
        Object value = state.getState().get(key);
        return value instanceof Number number ? number.intValue() : 0;
    }

    /**
     * 取到目前为止见过的最大水位（AD 为 uSNChanged 数值，通用 LDAP 为 modifyTimestamp）作为下一次增量的起点。
     *
     * <p>{@code previous} 是前几页累积的水位：逐页拉取时本页可能一条带时间戳的条目都没有，
     * 只看本页会把前面几页推进过的水位抹回去。</p>
     */
    private String advanceWatermark(SourceConfig cfg, List<SourceUser> users, Instant since, String previous) {
        String base = previous == null || previous.isBlank() ? cfg.getWatermark() : previous;
        if ("uSNChanged".equalsIgnoreCase(incrementalAttribute())) {
            long highest = parseLong(base);
            for (SourceUser user : users) {
                highest = Math.max(highest, parseLong(asString(lookupIgnoreCase(user.safeRawAttributes(), incrementalAttribute()))));
            }
            return highest > 0 ? String.valueOf(highest) : base;
        }
        Instant max = since;
        Instant carried = parseGeneralizedTime(base);
        if (carried != null && (max == null || carried.isAfter(max))) {
            max = carried;
        }
        for (SourceUser user : users) {
            if (user.getLastModified() != null && (max == null || user.getLastModified().isAfter(max))) {
                max = user.getLastModified();
            }
        }
        if (max == null) {
            return base;
        }
        return DateTimeFormatter.ofPattern("yyyyMMddHHmmss'Z'")
                .format(LocalDateTime.ofInstant(max, ZoneOffset.UTC));
    }

    private long parseLong(String value) {
        if (value == null || value.isBlank()) {
            return 0L;
        }
        try {
            return Long.parseLong(value.trim());
        } catch (NumberFormatException e) {
            return 0L;
        }
    }

    private List<SearchResult> simpleSearch(SourceConfig cfg, LdapContext ctx, String baseDn,
                                            String filter, String[] attributes, int maxRecords) throws NamingException {
        SearchControls controls = searchControls(attributes, maxRecords);
        return drain(ctx.search(baseDn, filter, controls));
    }

    /**
     * 清空 {@link LdapContext} 上的请求控件，使其恢复为「后续操作不带任何控件」的状态。
     *
     * <p>JNDI 的 {@code setRequestControls} 把控件挂在上下文实例上，对该 ctx 之后的
     * 每一次搜索/读取都生效，而不是只作用于下一次调用。分页控件被服务端拒绝后必须主动清空，
     * 否则回退的简单搜索会带着同一个控件再被拒绝一次；同一个 ctx 上的下一次搜索（例如
     * {@code searchOrgs} 之后紧接着的 {@code searchUsers}）也会持续受影响。</p>
     *
     * <p>清空动作本身失败（连接已被服务端关闭等）意味着这个 ctx 已经不可复用，
     * 此时按致命连接失败上抛，由调用方重建上下文，不得静默捕获后继续在失效连接上搜索。</p>
     */
    private void clearRequestControls(LdapContext ctx) {
        try {
            ctx.setRequestControls(new Control[0]);
        } catch (NamingException e) {
            throw ConnectorException.connectFailed("清除 LDAP 请求控件失败，当前连接已不可用: " + describe(e), e);
        }
    }

    private byte[] readResponseCookie(LdapContext ctx) {
        try {
            return LdapPagedControl.responseCookie(ctx.getResponseControls());
        } catch (NamingException e) {
            log.debug("读取分页响应控件失败: {}", e.getMessage());
            return new byte[0];
        }
    }

    private SearchControls searchControls(String[] attributes, int countLimit) {
        SearchControls controls = new SearchControls();
        controls.setSearchScope(SearchControls.SUBTREE_SCOPE);
        controls.setReturningObjFlag(false);
        controls.setReturningAttributes(attributes == null || attributes.length == 0 ? null : attributes);
        if (countLimit > 0) {
            controls.setCountLimit(countLimit);
        }
        controls.setDerefLinkFlag(false);
        return controls;
    }

    private List<SearchResult> drain(NamingEnumeration<SearchResult> results) {
        List<SearchResult> collected = new ArrayList<>();
        if (results == null) {
            return collected;
        }
        try {
            while (results.hasMore()) {
                collected.add(results.next());
            }
        } catch (PartialResultException e) {
            // AD 在跟随 referral 或搜索根 DN 时常抛此异常，已获取的结果依然有效
            log.debug("LDAP 搜索返回部分结果（多为 AD referral 引起），已采用 {} 条", collected.size());
        } catch (NamingException e) {
            log.warn("LDAP 结果集读取中断，已获取 {} 条: {}", collected.size(), describe(e));
        } finally {
            closeQuietly(results);
        }
        return collected;
    }

    // ============================== 条目归一化 ==============================

    protected SourceUser toSourceUser(SourceConfig cfg, SearchResult entry) throws NamingException {
        Map<String, Object> raw = readAttributes(entry.getAttributes());
        String dn = entry.getNameInNamespace();
        return SourceUser.builder()
                .externalId(resolveExternalId(cfg, raw, dn))
                .username(firstNonBlank(raw, cfg.list("usernameAttributes", DEFAULT_USERNAME_ATTRIBUTES)))
                .displayName(firstNonBlank(raw, cfg.list("displayNameAttributes", DEFAULT_DISPLAY_NAME_ATTRIBUTES)))
                .email(firstNonBlank(raw, cfg.list("emailAttributes", DEFAULT_EMAIL_ATTRIBUTES)))
                .mobile(firstNonBlank(raw, cfg.list("mobileAttributes", DEFAULT_MOBILE_ATTRIBUTES)))
                .nickname(asString(lookupIgnoreCase(raw, "givenName")))
                .realName(asString(lookupIgnoreCase(raw, "displayName")) != null
                        ? asString(lookupIgnoreCase(raw, "displayName"))
                        : asString(lookupIgnoreCase(raw, "cn")))
                .employeeNo(asString(lookupIgnoreCase(raw, "employeeNumber")))
                .jobTitle(asString(lookupIgnoreCase(raw, "title")))
                .status(resolveStatus(cfg, raw))
                .orgExternalIds(resolveOrgExternalIds(cfg, dn, raw))
                .groupExternalIds(resolveGroupExternalIds(cfg, raw))
                .rawAttributes(raw)
                .lastModified(parseGeneralizedTime(asString(lookupIgnoreCase(raw, "modifyTimestamp"))))
                .build();
    }

    protected SourceOrg toSourceOrg(SourceConfig cfg, SearchResult entry, int sortNo) throws NamingException {
        Map<String, Object> raw = readAttributes(entry.getAttributes());
        String dn = entry.getNameInNamespace();
        String name = firstNonBlank(raw, List.of("ou", "cn", "name"));
        if (name == null || name.isBlank()) {
            name = rdnValue(dn);
        }
        String parentDn = parentDn(dn);
        String baseDn = baseDn(cfg);
        boolean underBase = parentDn == null
                || (baseDn != null && parentDn.equalsIgnoreCase(baseDn));
        return SourceOrg.builder()
                .externalId(orgExternalIdOf(dn))
                .parentExternalId(underBase ? null : orgExternalIdOf(parentDn))
                .code(orgCodeOf(dn, name))
                .name(name)
                .type(cfg.str("orgType", "DEPARTMENT"))
                .sortNo(sortNo)
                .phone(asString(lookupIgnoreCase(raw, "telephoneNumber")))
                .email(asString(lookupIgnoreCase(raw, "mail")))
                .rawAttributes(raw)
                .build();
    }

    protected String resolveStatus(SourceConfig cfg, Map<String, Object> raw) {
        String statusAttribute = cfg.str("statusAttribute", "nsAccountLock");
        Object value = lookupIgnoreCase(raw, statusAttribute);
        if (value != null && "true".equalsIgnoreCase(String.valueOf(value).trim())) {
            return "SUSPENDED";
        }
        String disabledValue = cfg.str("disabledValue");
        if (disabledValue != null) {
            Object current = lookupIgnoreCase(raw, statusAttribute);
            if (current != null && disabledValue.equalsIgnoreCase(String.valueOf(current).trim())) {
                return "SUSPENDED";
            }
        }
        return "ACTIVE";
    }

    protected List<String> resolveOrgExternalIds(SourceConfig cfg, String dn, Map<String, Object> raw) {
        Set<String> orgIds = new LinkedHashSet<>();
        String configured = cfg.str("userOrgAttribute");
        if (configured != null) {
            for (String item : asStringList(lookupIgnoreCase(raw, configured))) {
                if (item.contains("=")) {
                    orgIds.add(orgExternalIdOf(item));
                }
            }
        }
        String parent = parentDn(dn);
        if (parent != null && !parent.equalsIgnoreCase(baseDn(cfg))) {
            orgIds.add(orgExternalIdOf(parent));
        }
        return new ArrayList<>(orgIds);
    }

    protected List<String> resolveGroupExternalIds(SourceConfig cfg, Map<String, Object> raw) {
        String attribute = cfg.str("groupAttribute", "memberOf");
        Object value = lookupIgnoreCase(raw, attribute);
        List<String> groups = new ArrayList<>();
        for (String dn : asStringList(value)) {
            String name = rdnValue(dn);
            groups.add(name == null || name.isBlank() ? dn : name);
        }
        return groups;
    }

    protected String resolveExternalId(SourceConfig cfg, Map<String, Object> raw, String dn) {
        String configured = cfg.str("idAttribute");
        List<String> candidates = configured == null || configured.isBlank() ? DEFAULT_ID_ATTRIBUTES : List.of(configured);
        for (String candidate : candidates) {
            Object value = lookupIgnoreCase(raw, candidate);
            String decoded = decodeIdValue(candidate, value);
            if (decoded != null && !decoded.isBlank()) {
                return decoded;
            }
        }
        return dn;
    }

    protected String decodeIdValue(String attributeName, Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof byte[] bytes) {
            return GuidCodec.normalize(attributeName, bytes);
        }
        String text = GuidCodec.normalize(attributeName, value);
        return text == null || text.isBlank() ? null : text.trim();
    }

    // ============================== DN 处理 ==============================

    /** 组织的外部 ID：DN 本身（超长时退化为 DN 摘要），保证与用户的父 DN 引用一致。 */
    protected String orgExternalIdOf(String dn) {
        if (dn == null || dn.isBlank()) {
            return null;
        }
        String normalized = dn.trim();
        return normalized.length() <= 128 ? normalized : "dn:" + CodecUtils.sha256Hex(normalized.toLowerCase(Locale.ROOT)).substring(0, 32);
    }

    /** 组织编码：可读片段 + DN 摘要，nxi_org.uk_org_code 要求租户内唯一且长度 ≤ 64。 */
    protected String orgCodeOf(String dn, String name) {
        String slug = slug(name == null || name.isBlank() ? rdnValue(dn) : name);
        String digest = CodecUtils.sha256Hex(dn == null ? "" : dn.toLowerCase(Locale.ROOT)).substring(0, 12);
        String code = slug.isEmpty() ? "ldap_" + digest : slug + "_" + digest;
        return code.length() > 64 ? code.substring(0, 64) : code;
    }

    protected String parentDn(String dn) {
        if (dn == null) {
            return null;
        }
        int index = indexOfUnescapedComma(dn);
        if (index < 0 || index == dn.length() - 1) {
            return null;
        }
        String parent = dn.substring(index + 1).trim();
        return parent.isEmpty() ? null : parent;
    }

    protected String rdnValue(String dn) {
        if (dn == null || dn.isBlank()) {
            return null;
        }
        int index = indexOfUnescapedComma(dn);
        String rdn = index < 0 ? dn : dn.substring(0, index);
        int eq = rdn.indexOf('=');
        return eq < 0 ? rdn.trim() : rdn.substring(eq + 1).replace("\\,", ",").trim();
    }

    private int indexOfUnescapedComma(String dn) {
        for (int i = 0; i < dn.length(); i++) {
            char c = dn.charAt(i);
            if (c == '\\') {
                i++;
            } else if (c == ',') {
                return i;
            }
        }
        return -1;
    }

    private String slug(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (char c : value.trim().toCharArray()) {
            if (Character.isLetterOrDigit(c) && c < 128) {
                sb.append(c);
            } else if (c == '_' || c == '-') {
                sb.append(c);
            }
            if (sb.length() >= 40) {
                break;
            }
        }
        return sb.toString();
    }

    // ============================== 过滤器与连接 ==============================

    protected String userFilter(SourceConfig cfg) {
        return cfg.str("userFilter", DEFAULT_USER_FILTER);
    }

    protected String incrementalFilter(SourceConfig cfg, Instant since) {
        if (since == null) {
            return null;
        }
        return "(" + incrementalAttribute() + ">=" + formatWatermark(cfg, since) + ")";
    }

    /** 组织通常量小，增量时不做过滤，避免漏掉父部门。 */
    protected String orgIncrementalFilter(SourceConfig cfg, Instant since) {
        return null;
    }

    protected String formatWatermark(SourceConfig cfg, Instant since) {
        return DateTimeFormatter.ofPattern("yyyyMMddHHmmss'Z'")
                .format(LocalDateTime.ofInstant(since, ZoneOffset.UTC));
    }

    protected String combine(String base, String extra) {
        if (base == null || base.isBlank()) {
            base = "(objectClass=*)";
        }
        if (extra == null || extra.isBlank()) {
            return base;
        }
        return "(&" + wrapFilter(base) + wrapFilter(extra) + ")";
    }

    private String wrapFilter(String filter) {
        String trimmed = filter.trim();
        return trimmed.startsWith("(") && trimmed.endsWith(")") ? trimmed : "(" + trimmed + ")";
    }

    protected Hashtable<String, Object> buildEnv(SourceConfig cfg) {
        Hashtable<String, Object> env = new Hashtable<>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        env.put(Context.PROVIDER_URL, providerUrl(cfg));
        String bindDn = cfg.str("bindDn", cfg.str("principal"));
        String bindPassword = cfg.str("bindPassword", cfg.str("password"));
        if (bindDn != null && !bindDn.isBlank()) {
            env.put(Context.SECURITY_AUTHENTICATION, "simple");
            env.put(Context.SECURITY_PRINCIPAL, bindDn);
            env.put(Context.SECURITY_CREDENTIALS, bindPassword == null ? "" : bindPassword);
        } else {
            env.put(Context.SECURITY_AUTHENTICATION, "none");
        }
        env.put(Context.REFERRAL, cfg.str("referral", "follow"));
        env.put("com.sun.jndi.ldap.connect.timeout", String.valueOf(cfg.intVal("connectTimeoutMs", defaultConnectTimeoutMs)));
        env.put("com.sun.jndi.ldap.read.timeout", String.valueOf(cfg.intVal("readTimeoutMs", defaultReadTimeoutMs)));
        env.put("java.naming.ldap.attributes.binary", String.join(" ", binaryAttributes(cfg)));
        env.put("com.sun.jndi.ldap.object.disableEndpointIdentification",
                String.valueOf(cfg.boolVal("disableTlsHostnameVerification", false)));
        return env;
    }

    protected Set<String> binaryAttributes(SourceConfig cfg) {
        Set<String> binary = new LinkedHashSet<>(BINARY_ATTRIBUTES);
        binary.addAll(cfg.list("binaryAttributes", List.of()));
        return binary;
    }

    protected LdapContext openContext(SourceConfig cfg) {
        String providerUrl = providerUrl(cfg);
        if (providerUrl == null || providerUrl.isBlank()) {
            throw ConnectorException.connectFailed("身份源缺少 url 配置", null);
        }
        try {
            return new InitialLdapContext(buildEnv(cfg), null);
        } catch (NamingException e) {
            throw ConnectorException.connectFailed("无法建立 LDAP 连接: " + describe(e), e);
        }
    }

    protected String providerUrl(SourceConfig cfg) {
        String url = cfg.str("url");
        if (url != null && !url.isBlank()) {
            return url.trim();
        }
        List<String> urls = cfg.list("urls", List.of());
        return urls.isEmpty() ? null : urls.get(0);
    }

    protected String baseDn(SourceConfig cfg) {
        String baseDn = cfg.str("baseDn", cfg.str("baseDN", ""));
        return baseDn == null ? "" : baseDn.trim();
    }

    protected int pageSize(SourceConfig cfg) {
        return cfg.intVal("pageSize", defaultPageSize);
    }

    protected String pagedOid(SourceConfig cfg) {
        String configured = cfg.str("pagedControlOid");
        if (configured != null && !configured.isBlank()) {
            return configured.trim();
        }
        return SyncConstants.TYPE_AD.equalsIgnoreCase(type()) ? LdapPagedControl.OID_AD : LdapPagedControl.OID_LDAPV3;
    }

    protected List<String> userAttributes(SourceConfig cfg) {
        List<String> configured = cfg.list("userAttributes", List.of());
        Set<String> attributes = new LinkedHashSet<>(configured.isEmpty() ? DEFAULT_USER_ATTRIBUTES : configured);
        attributes.add(incrementalAttribute());
        attributes.add("entryUUID");
        attributes.add("objectGUID");
        return new ArrayList<>(attributes);
    }

    // ============================== 属性读取工具 ==============================

    protected Map<String, Object> readAttributes(Attributes attributes) throws NamingException {
        Map<String, Object> raw = new LinkedHashMap<>();
        if (attributes == null) {
            return raw;
        }
        NamingEnumeration<String> ids = attributes.getIDs();
        try {
            while (ids.hasMore()) {
                String id = ids.next();
                Attribute attribute = attributes.get(id);
                if (attribute == null) {
                    continue;
                }
                raw.put(id, materialize(attribute));
            }
        } finally {
            closeQuietly(ids);
        }
        return raw;
    }

    private Object materialize(Attribute attribute) throws NamingException {
        if (attribute.size() <= 1) {
            return attribute.get();
        }
        List<Object> values = new ArrayList<>(attribute.size());
        NamingEnumeration<?> all = attribute.getAll();
        try {
            while (all.hasMore()) {
                values.add(all.next());
            }
        } finally {
            closeQuietly(all);
        }
        return values;
    }

    protected Object lookupIgnoreCase(Map<String, Object> raw, String key) {
        if (raw == null || key == null) {
            return null;
        }
        if (raw.containsKey(key)) {
            return raw.get(key);
        }
        for (Map.Entry<String, Object> entry : raw.entrySet()) {
            if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(key)) {
                return entry.getValue();
            }
        }
        return null;
    }

    protected String firstNonBlank(Map<String, Object> raw, List<String> candidates) {
        for (String candidate : candidates) {
            String value = asString(lookupIgnoreCase(raw, candidate));
            if (value != null && !value.isBlank()) {
                return value.trim();
            }
        }
        return null;
    }

    protected String asString(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof List<?> list) {
            for (Object item : list) {
                String text = asString(item);
                if (text != null && !text.isBlank()) {
                    return text;
                }
            }
            return null;
        }
        if (value instanceof byte[] bytes) {
            return new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
        }
        String text = String.valueOf(value);
        return text.isEmpty() ? null : text;
    }

    protected List<String> asStringList(Object value) {
        List<String> result = new ArrayList<>();
        if (value == null) {
            return result;
        }
        if (value instanceof List<?> list) {
            for (Object item : list) {
                String text = asString(item);
                if (text != null && !text.isBlank()) {
                    result.add(text.trim());
                }
            }
            return result;
        }
        String text = asString(value);
        if (text != null && !text.isBlank()) {
            result.add(text.trim());
        }
        return result;
    }

    protected Instant parseGeneralizedTime(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String text = value.trim();
        try {
            String body = text.endsWith("Z") ? text.substring(0, text.length() - 1) : text;
            int dot = body.indexOf('.');
            if (dot > 0) {
                body = body.substring(0, dot);
            }
            if (body.length() >= 14) {
                return LocalDateTime.parse(body.substring(0, 14), DateTimeFormatter.ofPattern("yyyyMMddHHmmss"))
                        .toInstant(ZoneOffset.UTC);
            }
            return Instant.parse(text);
        } catch (RuntimeException e) {
            log.debug("无法解析 LDAP 时间戳 {}: {}", text, e.getMessage());
            return null;
        }
    }

    protected String describe(NamingException e) {
        if (e == null) {
            return "unknown";
        }
        StringBuilder sb = new StringBuilder();
        sb.append(e.getClass().getSimpleName()).append(": ").append(e.getMessage());
        if (e.getExplanation() != null) {
            sb.append(" [").append(e.getExplanation()).append(']');
        }
        if (e instanceof javax.naming.AuthenticationException) {
            sb.append("（绑定凭据或 bindDn 有误）");
        }
        return sb.toString();
    }

    private String safeName(SearchResult entry) {
        try {
            return entry == null ? "?" : entry.getNameInNamespace();
        } catch (RuntimeException e) {
            return "?";
        }
    }

    protected void closeQuietly(AutoCloseable closeable) {
        if (closeable == null) {
            return;
        }
        try {
            closeable.close();
        } catch (Exception e) {
            log.trace("关闭资源失败: {}", e.getMessage());
        }
    }

    protected void closeQuietly(NamingEnumeration<?> enumeration) {
        if (enumeration == null) {
            return;
        }
        try {
            enumeration.close();
        } catch (NamingException e) {
            log.trace("关闭 LDAP 结果集失败: {}", e.getMessage());
        }
    }

    protected void closeQuietly(Context context) {
        if (context == null) {
            return;
        }
        try {
            context.close();
        } catch (NamingException e) {
            log.trace("关闭 LDAP 上下文失败: {}", e.getMessage());
        }
    }
}
