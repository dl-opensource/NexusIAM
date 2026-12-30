package com.nexusiam.sync.connector;

import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.outbound.OutboundObject;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 钉钉通讯录连接器。
 *
 * <p>access_token 由 appKey/appSecret 通过 {@code /gettoken} 换取，按 expires_in 提前 5 分钟
 * 过期缓存在 Redis（key: {@code nxi:sync:token:dingtalk:{sourceId}}），避免频繁刷新触发限流。</p>
 *
 * <p>部门树从根部门（dept_id=1）递归展开；用户按部门用 {@code /topapi/v2/user/list} 游标分页拉取。
 * 钉钉通讯录没有服务端增量接口，增量模式退化为全量拉取后按本地时间戳过滤。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class DingTalkConnector extends HttpConnectorSupport {

    public static final String DEFAULT_BASE_URL = "https://oapi.dingtalk.com";
    public static final long ROOT_DEPT_ID = 1L;
    private static final int MAX_DEPT_DEPTH = 20;

    private static final String STATE_DEPT_IDS = "dingtalk.deptIds";
    private static final String STATE_DEPT_INDEX = "dingtalk.deptIndex";
    private static final String STATE_DEPT_READ = "dingtalk.deptRead";
    private static final String STATE_USER_CURSOR = "dingtalk.userCursor";
    private static final String STATE_USER_SEEN = "dingtalk.userSeen";

    /** 一轮里最多发几次请求：空部门可以连着跳过，但必须给引擎留出检查取消的机会。 */
    private static final int MAX_REQUESTS_PER_ROUND = 20;

    private final StringRedisTemplate redis;

    @Override
    public String type() {
        return SyncConstants.TYPE_DINGTALK;
    }

    @Override
    public ConnectorCapabilities capabilities() {
        return new ConnectorCapabilities(true, true, true, false, true, false, true);
    }

    // ============================== 自检 ==============================

    @Override
    public void testConnection(SourceConfig cfg) {
        RestClient client = restClient(cfg, baseUrl(cfg));
        String token = accessToken(cfg, true);
        Map<String, Object> response = postJson(client,
                uri(baseUrl(cfg), "/topapi/v2/department/listsub", tokenQuery(token)),
                Map.of("dept_id", ROOT_DEPT_ID, "language", language(cfg)), null);
        requireOk(response, "钉钉部门列表");
    }

    // ============================== 拉取 ==============================

    /**
     * 一次调用只取「一个部门的一页用户」，翻页由 {@code SyncEngine} 依据 {@code hasMore} + cursor 驱动。
     *
     * <p>改造前是一次调用把全部部门的全部用户拉完：取消检查点在页边界而这里没有页，
     * 整家企业的人要同时待在内存里，任务计数在整轮结束前一直是 0。口径与
     * {@code FeishuConnector#pullFull} 一致。</p>
     *
     * <p>部门树仍只在第一轮展开（数量级与用户不是一个层级），部门 id 清单存进
     * {@link PullCursor#getState()}；之后每轮只推进一个部门的一页用户。用户行上的
     * {@code dept_id_list} 是完整的，所以跨部门的人只在他第一次出现那一轮落地一次。</p>
     */
    @Override
    public PullResult pullFull(SourceConfig cfg, PullCursor cursor) {
        PullCursor state = cursor == null ? PullCursor.first(cfg.intVal("pageSize", 100)) : cursor;
        RestClient client = restClient(cfg, baseUrl(cfg));
        String token = accessToken(cfg, false);

        List<SourceOrg> orgs = new ArrayList<>();
        List<String> deptIds;
        if (state.getState().containsKey(STATE_DEPT_IDS)) {
            deptIds = asStringList(state.getState().get(STATE_DEPT_IDS));
        } else {
            orgs = listDepartments(cfg);
            deptIds = new ArrayList<>();
            for (SourceOrg org : orgs) {
                long deptId = parseLong(org.getExternalId());
                if (deptId > 0) {
                    deptIds.add(String.valueOf(deptId));
                }
            }
            state.getState().put(STATE_DEPT_IDS, deptIds);
            state.getState().put(STATE_DEPT_INDEX, 0);
            state.getState().put(STATE_DEPT_READ, 0);
        }

        Set<String> seen = seenOf(state);
        List<SourceUser> users = new ArrayList<>();
        int index = asInt(state.getState().get(STATE_DEPT_INDEX), 0);
        int readInDept = asInt(state.getState().get(STATE_DEPT_READ), 0);
        long pageCursor = asLong(state.getState().get(STATE_USER_CURSOR), 0);
        int size = Math.min(Math.max(cfg.intVal("pageSize", 100), 1), 100);
        int maxRecords = cfg.intVal("maxRecordsPerDept", 20000);
        int requests = 0;
        boolean more = false;
        boolean truncated = false;

        while (index < deptIds.size() && requests < MAX_REQUESTS_PER_ROUND) {
            UserPage page = listUsersPage(cfg, client, token, parseLong(deptIds.get(index)), pageCursor, size);
            requests++;
            for (SourceUser user : page.users()) {
                if (user.getExternalId() != null && seen.add(user.getExternalId())) {
                    users.add(user);
                }
            }
            readInDept += page.users().size();
            // maxRecordsPerDept 是管理员给单个部门的上限：命中即停止翻该部门，但源里可能还有成员没读到
            boolean capped = maxRecords > 0 && readInDept >= maxRecords;
            if (capped && page.hasMore()) {
                truncated = true;
                log.warn("钉钉部门 {} 读取达到 maxRecordsPerDept 上限 {}，源侧仍有未读成员，已截断",
                        deptIds.get(index), maxRecords);
            }
            if (page.hasMore() && !capped) {
                pageCursor = page.nextCursor();
                more = true;
                break;
            }
            index++;
            pageCursor = 0;
            readInDept = 0;
            if (!users.isEmpty()) {
                // 本部门刚读完，下一轮从下一个部门开始 —— 给引擎一个页边界去检查取消
                more = index < deptIds.size();
                break;
            }
            // 空部门：继续看下一个，避免「一个空部门 = 一次引擎循环」；requests 封顶保证仍可被取消
        }
        if (index < deptIds.size() && requests >= MAX_REQUESTS_PER_ROUND) {
            more = true;
        }

        state.getState().put(STATE_DEPT_INDEX, index);
        state.getState().put(STATE_DEPT_READ, readInDept);
        state.getState().put(STATE_USER_CURSOR, pageCursor);
        String watermark = latestTimestamp(users, state.getWatermark());
        if (!more && watermark == null) {
            // 一个带时间戳的用户都没读到：水位推到当前时刻，与改造前一致，避免下一轮无意义地重拉
            watermark = Instant.now().toString();
        }
        state.setWatermark(watermark);
        state.setHasMore(more);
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

    @Override
    public PullResult pullIncremental(SourceConfig cfg, Instant since, PullCursor cursor) {
        PullResult full = pullFull(cfg, cursor);
        if (since == null) {
            return full;
        }
        List<SourceUser> changed = new ArrayList<>();
        for (SourceUser user : full.safeUsers()) {
            // 钉钉未返回变更时间的记录一律保留，宁多勿漏
            if (user.getLastModified() == null || !user.getLastModified().isBefore(since)) {
                changed.add(user);
            }
        }
        full.setUsers(changed);
        full.setReadCount(changed.size());
        return full;
    }

    // ============================== 反向推送 ==============================

    @Override
    public void pushUser(SourceConfig cfg, OutboundUser user) {
        RestClient client = restClient(cfg, baseUrl(cfg));
        String token = accessToken(cfg, false);
        boolean exists = user.getExternalId() != null && !user.getExternalId().isBlank();

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("userid", exists ? user.getExternalId() : user.getUsername());
        payload.put("name", user.getDisplayName() == null ? user.getUsername() : user.getDisplayName());
        putIfPresent(payload, "mobile", user.getMobile());
        putIfPresent(payload, "email", user.getEmail());
        putIfPresent(payload, "org_email", user.getEmail());
        putIfPresent(payload, "title", user.getJobTitle());
        putIfPresent(payload, "job_number", user.getEmployeeNo());
        putIfPresent(payload, "avatar", user.getAvatar());
        List<Long> deptIds = new ArrayList<>();
        for (String orgExternalId : user.safeOrgExternalIds()) {
            long deptId = parseLong(orgExternalId);
            if (deptId > 0) {
                deptIds.add(deptId);
            }
        }
        if (deptIds.isEmpty()) {
            deptIds.add(ROOT_DEPT_ID);
        }
        payload.put("dept_id_list", deptIds);

        String path = exists ? "/topapi/v2/user/update" : "/topapi/v2/user/create";
        Map<String, Object> response = postJson(client, uri(baseUrl(cfg), path, tokenQuery(token)), payload, null);
        requirePushOk(response, exists ? "钉钉用户更新" : "钉钉用户创建");
        log.debug("钉钉反向推送完成 userid={} exists={}", payload.get("userid"), exists);
    }

    // ============================== 反向推送：组织 ==============================

    /**
     * 钉钉能写出的对象：用户与组织。
     *
     * <p>用户走 {@link #pushUser}（部门归属折在用户行的 {@code dept_id_list} 里，因此不需要单独的
     * 用户组织关系出站阶段），组织走 {@link #pushObjects}。引擎会把这个集合与本轮勾选的
     * {@code data_types} 求交，也与反向推送开关求交。</p>
     */
    @Override
    public Set<String> pushableObjectTypes(SourceConfig cfg) {
        return Set.of(SyncConstants.OBJECT_USER, SyncConstants.OBJECT_ORG);
    }

    @Override
    public Map<Integer, String> pushObjects(SourceConfig cfg, String objectType, List<OutboundObject> objects) {
        if (!SyncConstants.OBJECT_ORG.equals(objectType)) {
            throw new ConnectorException(ErrorCode.UNSUPPORTED, type() + " 连接器不支持推送 " + objectType);
        }
        RestClient client = restClient(cfg, baseUrl(cfg));
        String token = accessToken(cfg, false);
        return pushOrgsInTreeOrder(objects, (org, createdIds) -> pushDepartment(client, cfg, token, org, createdIds));
    }

    /**
     * 单个部门 create / update。
     *
     * <p>有 {@code externalId} 就是钉钉侧已存在的部门（此前入站同步落过库），按 {@code deptId} 更新；
     * 没有则是 IAM 自建，走创建。父级由 {@link #resolveOrgParent} 统一解析（parentExternalId → 本批新建
     * → 回落根）：<b>创建</b>允许用回落根（IAM 根组织就是挂在钉钉根部门下），<b>更新</b>只在显式
     * 解析到父时才写 {@code parentId}——回落根不是一份父级证据，拿它去更新会把部门搬到根下，
     * 而对钉钉自己的根部门这样做会直接被接口报错。</p>
     */
    private String pushDepartment(RestClient client, SourceConfig cfg, String token,
                                  OutboundObject org, Map<String, String> createdIds) {
        String name = asString(org.value("name"));
        if (name == null) {
            throw ConnectorException.record("钉钉组织推送失败：组织名称为空", null);
        }
        long deptId = parseLong(asString(org.value("externalId")));
        OrgParent parent = resolveOrgParent(org, createdIds, String.valueOf(ROOT_DEPT_ID));

        Map<String, Object> payload = new LinkedHashMap<>();
        putIfPresent(payload, "name", name);
        if (org.value("sortNo") != null) {
            payload.put("order", asLong(org.value("sortNo"), 0));
        }
        if (deptId > 0) {
            payload.put("deptId", deptId);
            long updateParentId = parent.explicit() ? parseLong(parent.parentId()) : 0L;
            if (updateParentId > 0) {
                payload.put("parentId", updateParentId);
            }
            Map<String, Object> response = postJson(client,
                    uri(baseUrl(cfg), "/topapi/v2/department/update", tokenQuery(token)), payload, null);
            requirePushOk(response, "钉钉部门更新");
            return String.valueOf(deptId);
        }
        long createParentId = parent.found() ? parseLong(parent.parentId()) : 0L;
        if (createParentId <= 0) {
            throw ConnectorException.record("钉钉部门创建失败：上级部门尚未存在于钉钉（跨批次或上级未同步），"
                    + "请先推送上级部门", null);
        }
        payload.put("parentId", createParentId);
        Map<String, Object> response = postJson(client,
                uri(baseUrl(cfg), "/topapi/v2/department/create", tokenQuery(token)), payload, null);
        requirePushOk(response, "钉钉部门创建");
        long createdId = asLong(response.get("result"), 0);
        return createdId > 0 ? String.valueOf(createdId) : null;
    }

    // ============================== 部门 ==============================

    private List<SourceOrg> listDepartments(SourceConfig cfg) {
        RestClient client = restClient(cfg, baseUrl(cfg));
        String token = accessToken(cfg, false);
        List<SourceOrg> orgs = new ArrayList<>();
        Set<String> visited = new LinkedHashSet<>();
        String rootId = String.valueOf(ROOT_DEPT_ID);
        orgs.add(SourceOrg.builder()
                .externalId(rootId)
                .parentExternalId(null)
                .code("dingtalk_" + ROOT_DEPT_ID)
                .name(cfg.str("rootDeptName", cfg.getName() == null ? "钉钉根部门" : cfg.getName()))
                .type("COMPANY")
                .sortNo(0)
                .rawAttributes(new LinkedHashMap<>())
                .build());
        visited.add(rootId);
        expandDepartments(cfg, client, token, ROOT_DEPT_ID, rootId, 0, orgs, visited);
        return orgs;
    }

    private void expandDepartments(SourceConfig cfg, RestClient client, String token, long deptId,
                                   String parentExternalId, int depth, List<SourceOrg> sink, Set<String> visited) {
        if (depth >= MAX_DEPT_DEPTH) {
            log.warn("钉钉部门层级超过 {} 层，停止继续展开", MAX_DEPT_DEPTH);
            return;
        }
        Map<String, Object> response = postJson(client,
                uri(baseUrl(cfg), "/topapi/v2/department/listsub", tokenQuery(token)),
                Map.of("dept_id", deptId, "language", language(cfg)), null);
        requireOk(response, "钉钉子部门列表");
        int sortNo = 0;
        for (Map<String, Object> item : asMapList(response.get("result"))) {
            long childId = asLong(item.get("dept_id"), 0);
            if (childId <= 0 || !visited.add(String.valueOf(childId))) {
                continue;
            }
            String externalId = String.valueOf(childId);
            sink.add(SourceOrg.builder()
                    .externalId(externalId)
                    .parentExternalId(parentExternalId)
                    .code("dingtalk_" + childId)
                    .name(asString(item.get("name")))
                    .type("DEPARTMENT")
                    .sortNo(asInt(item.get("order"), sortNo++))
                    .rawAttributes(item)
                    .build());
            expandDepartments(cfg, client, token, childId, externalId, depth + 1, sink, visited);
        }
    }

    // ============================== 用户 ==============================

    /** 一个部门的一页用户。{@code nextCursor} 只在 {@code hasMore} 为真时有意义。 */
    private record UserPage(List<SourceUser> users, long nextCursor, boolean hasMore) {
    }

    private UserPage listUsersPage(SourceConfig cfg, RestClient client, String token,
                                   long deptId, long cursor, int size) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("dept_id", deptId);
        payload.put("cursor", cursor);
        payload.put("size", size);
        payload.put("contain_access_limit", cfg.boolVal("containAccessLimit", false));
        payload.put("language", language(cfg));
        Map<String, Object> response = postJson(client,
                uri(baseUrl(cfg), "/topapi/v2/user/list", tokenQuery(token)), payload, null);
        requireOk(response, "钉钉部门用户列表");
        Map<String, Object> result = asMap(response.get("result"));
        List<SourceUser> users = new ArrayList<>();
        for (Map<String, Object> item : asMapList(result.get("list"))) {
            users.add(toSourceUser(item));
        }
        long next = asLong(result.get("next_cursor"), 0);
        // next_cursor 与本次相同说明服务端不再推进：再发一次只会拿回同一页，永远翻不完
        boolean hasMore = asBoolean(result.get("has_more"), false) && next != cursor;
        return new UserPage(users, next, hasMore);
    }

    private SourceUser toSourceUser(Map<String, Object> item) {
        String userid = asString(item.get("userid"));
        List<String> orgIds = new ArrayList<>();
        if (item.get("dept_id_list") instanceof List<?> list) {
            for (Object dept : list) {
                String text = asString(dept);
                if (text != null) {
                    orgIds.add(text);
                }
            }
        }
        boolean inactive = item.containsKey("active") && !asBoolean(item.get("active"), true);
        return SourceUser.builder()
                .externalId(userid)
                .username(userid)
                .displayName(asString(item.get("name")))
                .realName(asString(item.get("name")))
                .nickname(asString(item.get("name")))
                .email(firstNonBlank(asString(item.get("org_email")), asString(item.get("email"))))
                .mobile(asString(item.get("mobile")))
                .jobTitle(asString(item.get("title")))
                .employeeNo(asString(item.get("job_number")))
                .avatar(asString(item.get("avatar")))
                .status(inactive ? "SUSPENDED" : "ACTIVE")
                .orgExternalIds(orgIds)
                .groupExternalIds(new ArrayList<>())
                .rawAttributes(item)
                .lastModified(millisOf(item.get("hired_date")))
                .build();
    }

    // ============================== access_token ==============================

    /** @param forceRefresh 忽略缓存强制重新换取，连通性自检时使用 */
    private String accessToken(SourceConfig cfg, boolean forceRefresh) {
        String appKey = cfg.str("appKey", cfg.str("corpId"));
        String appSecret = cfg.str("appSecret", cfg.str("corpSecret"));
        if (appKey == null || appSecret == null) {
            throw ConnectorException.connectFailed("钉钉身份源缺少 appKey / appSecret 配置", null);
        }
        String cacheKey = SyncConstants.tokenKey(type(), cfg.getSourceId());
        if (!forceRefresh) {
            try {
                String cached = redis.opsForValue().get(cacheKey);
                if (cached != null && !cached.isBlank()) {
                    return cached;
                }
            } catch (RuntimeException e) {
                log.warn("读取钉钉 access_token 缓存失败，改为实时获取: {}", e.getMessage());
            }
        }
        RestClient client = restClient(cfg, baseUrl(cfg));
        Map<String, Object> response = getJson(client,
                uri(baseUrl(cfg), "/gettoken", Map.of("appkey", appKey, "appsecret", appSecret)), null);
        requireOk(response, "钉钉获取 access_token");
        String token = asString(response.get("access_token"));
        if (token == null) {
            throw ConnectorException.connectFailed("钉钉未返回 access_token", null);
        }
        long ttl = Math.max(60, asLong(response.get("expires_in"), 7200) - 300);
        try {
            redis.opsForValue().set(cacheKey, token, Duration.ofSeconds(ttl));
        } catch (RuntimeException e) {
            log.warn("写入钉钉 access_token 缓存失败（不影响本次同步）: {}", e.getMessage());
        }
        return token;
    }

    // ============================== 公共工具 ==============================

    private Map<String, Object> tokenQuery(String token) {
        return Map.of("access_token", token);
    }

    private String baseUrl(SourceConfig cfg) {
        return cfg.str("baseUrl", cfg.str("apiUrl", DEFAULT_BASE_URL));
    }

    private String language(SourceConfig cfg) {
        return cfg.str("language", "zh_CN");
    }

    private void requireOk(Map<String, Object> response, String action) {
        int errcode = asInt(response.get("errcode"), 0);
        if (errcode == 0) {
            return;
        }
        ErrorCode errorCode = errcode == 88 || errcode == 40001 || errcode == 40014
                ? ErrorCode.ID_SOURCE_CONNECT_FAILED
                : ErrorCode.EXTERNAL_SERVICE_ERROR;
        throw new ConnectorException(errorCode,
                action + " 失败: errcode=" + errcode + ", errmsg=" + asString(response.get("errmsg")));
    }

    /**
     * 出站推送专用的响应校验，按 errcode 分档。
     *
     * <p>与入站的 {@link #requireOk} 分开是因为两者要的处理结果不同：入站一趟拉取失败就是整个任务
     * 失败，而出站是一个循环里的 N 次独立写。认证/权限类错误（令牌失效、IP 不在白名单）判 fatal，
     * 由 {@link #pushOrgsInTreeOrder} 重抛中止整轮；其余是这一条数据的业务错误（重名、字段非法、
     * 父部门不存在），判单行失败后继续推——不能让一条脏数据中止整批。</p>
     */
    private void requirePushOk(Map<String, Object> response, String action) {
        int errcode = asInt(response.get("errcode"), 0);
        if (errcode == 0) {
            return;
        }
        String message = action + " 失败: errcode=" + errcode + ", errmsg=" + asString(response.get("errmsg"));
        if (errcode == 88 || errcode == 40001 || errcode == 40014) {
            throw new ConnectorException(ErrorCode.ID_SOURCE_CONNECT_FAILED, message);
        }
        throw ConnectorException.record(message, null);
    }

    private void putIfPresent(Map<String, Object> payload, String key, String value) {
        if (value != null && !value.isBlank()) {
            payload.put(key, value);
        }
    }

    private String firstNonBlank(String first, String second) {
        return first != null && !first.isBlank() ? first : second;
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

    private Instant millisOf(Object value) {
        long millis = asLong(value, 0);
        return millis > 0 ? Instant.ofEpochMilli(millis) : null;
    }

    /** 取本轮最大的变更时间；本页都没有时保留上一轮的水位，不要把它推回 null。 */
    private String latestTimestamp(List<SourceUser> users, String previous) {
        Instant max = null;
        for (SourceUser user : users) {
            if (user.getLastModified() != null && (max == null || user.getLastModified().isAfter(max))) {
                max = user.getLastModified();
            }
        }
        if (max == null) {
            // 本页没有时间戳：保留上一轮推进到的水位，不要把它推回 null
            return previous;
        }
        Instant prior = parseInstant(previous);
        return prior != null && prior.isAfter(max) ? previous : max.toString();
    }

    private Instant parseInstant(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(value.trim());
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * 跨轮去重的已见集合。
     *
     * <p>游标经过 JSON 持久化再读回来时集合会变成数组，因此按 {@code Collection} 接收并重建；
     * 只认 {@code Set} 的话，续跑那一轮的去重集合是空的，同一个人会被重复落地。</p>
     */
    private Set<String> seenOf(PullCursor state) {
        Object value = state.getState().get(STATE_USER_SEEN);
        if (value instanceof Set<?> set) {
            @SuppressWarnings("unchecked")
            Set<String> seen = (Set<String>) set;
            return seen;
        }
        Set<String> seen = new LinkedHashSet<>();
        if (value instanceof java.util.Collection<?> collection) {
            for (Object item : collection) {
                if (item != null) {
                    seen.add(String.valueOf(item));
                }
            }
        }
        state.getState().put(STATE_USER_SEEN, seen);
        return seen;
    }
}
