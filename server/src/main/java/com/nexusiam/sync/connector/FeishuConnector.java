package com.nexusiam.sync.connector;

import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.outbound.OutboundObject;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 飞书（Lark）通讯录连接器。
 *
 * <p>tenant_access_token 由 {@code /open-apis/auth/v3/tenant_access_token/internal} 用
 * app_id/app_secret 换取并按 expire 缓存在 Redis；部门用 {@code /contact/v3/departments}
 * （fetch_child=true）一次拉全，用户用 {@code /contact/v3/users/find_by_department} 按
 * page_token 翻页。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class FeishuConnector extends HttpConnectorSupport {

    public static final String DEFAULT_BASE_URL = "https://open.feishu.cn/open-apis";
    public static final String ROOT_DEPARTMENT_ID = "0";
    private static final int MAX_PAGE_ITERATIONS = 2000;

    /** 部门清单：只在第一轮拉一次，之后随游标复用。 */
    private static final String STATE_DEPT_IDS = "feishu.deptIds";
    /** 当前推进到第几个部门。 */
    private static final String STATE_DEPT_INDEX = "feishu.deptIndex";
    /** 当前部门的 {@code page_token}。 */
    private static final String STATE_USER_TOKEN = "feishu.userToken";
    /** 当前部门已读条数，用于 {@code maxRecordsPerDept} 封顶。 */
    private static final String STATE_DEPT_READ = "feishu.deptRead";
    /** 已落地的用户外部 ID，跨轮去重（一个人可能挂在多个部门下）。 */
    private static final String STATE_USER_SEEN = "feishu.userSeen";
    /**
     * 单轮最多发出的 HTTP 请求数。
     *
     * <p>连续的空部门会把「跳过空部门」变成一个没有上界的循环，而取消检查点在引擎那一侧的页边界：
     * 一轮里请求太多，取消就又要等很久。封顶之后最差也只是多几次引擎循环（每次多 1 个轻量请求）。</p>
     */
    private static final int MAX_REQUESTS_PER_ROUND = 20;

    private final StringRedisTemplate redis;

    @Override
    public String type() {
        return SyncConstants.TYPE_FEISHU;
    }

    @Override
    public ConnectorCapabilities capabilities() {
        return new ConnectorCapabilities(true, true, true, false, true, false, true);
    }

    // ============================== 自检 ==============================

    @Override
    public void testConnection(SourceConfig cfg) {
        RestClient client = restClient(cfg, baseUrl(cfg));
        Map<String, Object> token = postJson(client,
                uri(baseUrl(cfg), "/auth/v3/tenant_access_token/internal", null),
                Map.of("app_id", requireAppId(cfg), "app_secret", requireAppSecret(cfg)), null);
        requireOk(token, "飞书获取 tenant_access_token");
        Map<String, Object> probe = getJson(client,
                uri(baseUrl(cfg), "/contact/v3/departments", Map.of(
                        "parent_department_id", ROOT_DEPARTMENT_ID,
                        "department_id_type", departmentIdType(cfg),
                        "fetch_child", "false",
                        "page_size", 1)),
                bearer(token));
        requireOk(probe, "飞书部门列表");
    }

    // ============================== 拉取 ==============================

    /**
     * 一次调用只取「一个部门的一页用户」，翻页由 {@code SyncEngine} 依据 {@code hasMore} + cursor 驱动。
     *
     * <p>一次调用拉完全部部门与全部用户时：部门接口最多 2000 页，每个部门再最多 2000 页用户，
     * 全部串行发在同一个调用里，产生三个后果：
     * <ul>
     *   <li><b>无法取消</b> —— 引擎的取消检查点在页边界，而该形态下不存在页；</li>
     *   <li><b>内存无界</b> —— 一个中型企业的全部用户需同时驻留内存；</li>
     *   <li><b>进度不可见</b> —— 任务计数在整轮结束前恒为 0，外部无法判断任务是否仍在执行。</li>
     * </ul>
     *
     * <p>部门清单仍只在第一轮拉取（数量级与用户不在同一层级），存进 {@link PullCursor#getState()}；
     * 之后每轮只推进一个部门的一页用户。用户行上的 {@code department_ids} 是完整的，
     * 因此一个人跨多个部门时，只需在他第一次出现那一轮落地一次（{@code seen} 集合跨轮保留）。</p>
     */
    @Override
    public PullResult pullFull(SourceConfig cfg, PullCursor cursor) {
        PullCursor state = cursor == null ? PullCursor.first(cfg.intVal("pageSize", 50)) : cursor;
        RestClient client = restClient(cfg, baseUrl(cfg));
        Map<String, String> headers = bearer(cfg);

        List<SourceOrg> orgs = new ArrayList<>();
        List<String> deptIds;
        if (state.getState().containsKey(STATE_DEPT_IDS)) {
            deptIds = asStringList(state.getState().get(STATE_DEPT_IDS));
        } else {
            orgs = listDepartments(cfg, client, headers);
            deptIds = new ArrayList<>();
            for (SourceOrg org : orgs) {
                if (org.getExternalId() != null && !org.getExternalId().isBlank()) {
                    deptIds.add(org.getExternalId());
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
        String pageToken = asString(state.getState().get(STATE_USER_TOKEN));
        int maxRecords = cfg.intVal("maxRecordsPerDept", 20000);
        int requests = 0;
        boolean more = false;
        boolean truncated = false;

        while (index < deptIds.size() && requests < MAX_REQUESTS_PER_ROUND) {
            UserPage page = listUsersPage(cfg, client, headers, deptIds.get(index), pageToken);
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
                log.warn("飞书部门 {} 读取达到 maxRecordsPerDept 上限 {}，源侧仍有未读成员，已截断",
                        deptIds.get(index), maxRecords);
            }
            if (page.hasMore() && !capped) {
                pageToken = page.nextToken();
                more = true;
                break;
            }
            index++;
            pageToken = null;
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
        state.getState().put(STATE_USER_TOKEN, pageToken);
        String watermark = latestTimestamp(users, state.getWatermark());
        if (!more && watermark == null) {
            // 一个带时间戳的用户都没读到：水位推到当前时刻，与改造前一致，避免下一轮无意义地重拉
            watermark = Instant.now().toString();
        }
        state.setWatermark(watermark);
        state.setHasMore(more);
        return PullResult.builder()
                .users(users).orgs(orgs).cursor(state).hasMore(more).truncated(truncated)
                .readCount(users.size() + orgs.size()).watermark(watermark).build();
    }

    /**
     * 增量拉取。
     *
     * <p>飞书的通讯录接口没有「按修改时间过滤」的能力（{@code find_by_department} 只按部门 + 分页），
     * 所以采用「拉取 + 本地按 {@code update_time} 过滤」，且过滤粒度是每页一次，
     * 内存占用与取消延迟都跟着页走，不必先把整家企业读进内存。</p>
     */
    @Override
    public PullResult pullIncremental(SourceConfig cfg, Instant since, PullCursor cursor) {
        PullResult page = pullFull(cfg, cursor);
        if (since == null) {
            return page;
        }
        List<SourceUser> changed = new ArrayList<>();
        for (SourceUser user : page.safeUsers()) {
            if (user.getLastModified() == null || !user.getLastModified().isBefore(since)) {
                changed.add(user);
            }
        }
        page.setUsers(changed);
        page.setReadCount(changed.size() + page.safeOrgs().size());
        return page;
    }

    // ============================== 反向推送 ==============================

    @Override
    public void pushUser(SourceConfig cfg, OutboundUser user) {
        RestClient client = restClient(cfg, baseUrl(cfg));
        Map<String, String> headers = bearer(cfg);
        boolean exists = user.getExternalId() != null && !user.getExternalId().isBlank();
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("name", user.getDisplayName() == null ? user.getUsername() : user.getDisplayName());
        putIfPresent(payload, "en_name", user.getUsername());
        putIfPresent(payload, "email", user.getEmail());
        putIfPresent(payload, "enterprise_email", user.getEmail());
        putIfPresent(payload, "mobile", user.getMobile());
        putIfPresent(payload, "employee_no", user.getEmployeeNo());
        if (user.getJobTitle() != null && !user.getJobTitle().isBlank()) {
            payload.put("job_info", Map.of("job_title", user.getJobTitle()));
        }
        List<String> departmentIds = new ArrayList<>(user.safeOrgExternalIds());
        if (departmentIds.isEmpty()) {
            departmentIds.add(ROOT_DEPARTMENT_ID);
        }
        payload.put("department_ids", departmentIds);
        if (!exists) {
            payload.put("user_id", user.getUsername());
        }

        Map<String, Object> query = new LinkedHashMap<>();
        query.put("department_id_type", departmentIdType(cfg));
        query.put("user_id_type", userIdType(cfg));
        URI target = exists
                ? uri(baseUrl(cfg), "/contact/v3/users/" + encodePath(user.getExternalId()), query)
                : uri(baseUrl(cfg), "/contact/v3/users", query);
        Map<String, Object> response = exists
                ? sendJson(client, HttpMethod.PATCH, target, payload, headers)
                : postJson(client, target, payload, headers);
        requirePushOk(response, exists ? "飞书用户更新" : "飞书用户创建");
        log.debug("飞书反向推送完成 userId={} exists={}", user.getExternalId(), exists);
    }

    // ============================== 反向推送：组织 ==============================

    /** 飞书能写出的对象：用户与组织（部门归属折在用户行的 {@code department_ids} 里）。 */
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
        Map<String, String> headers = bearer(cfg);
        return pushOrgsInTreeOrder(objects, (org, createdIds) -> pushDepartment(client, cfg, headers, org, createdIds));
    }

    /**
     * 单个部门 create / update。飞书部门接口用 {@code open_department_id}，根部门 id="0"，PATCH 更新。
     *
     * <p>口径同钉钉：父级由 {@link #resolveOrgParent} 统一解析，创建允许回落到根部门 {@code "0"}，
     * 更新只在显式解析到父时才写 {@code parent_department_id}。{@code "0"} 是合法的根部门标识，
     * 与「解析不出」靠 {@code null} 区分。</p>
     */
    private String pushDepartment(RestClient client, SourceConfig cfg, Map<String, String> headers,
                                  OutboundObject org, Map<String, String> createdIds) {
        String name = asString(org.value("name"));
        if (name == null) {
            throw ConnectorException.record("飞书组织推送失败：部门名称为空", null);
        }
        String deptId = asString(org.value("externalId"));
        OrgParent parent = resolveOrgParent(org, createdIds, ROOT_DEPARTMENT_ID);

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("name", name);
        if (deptId == null || deptId.isBlank()) {
            if (!parent.found()) {
                throw ConnectorException.record("飞书部门创建失败：上级部门尚未存在于飞书（跨批次或上级未同步），"
                        + "请先推送上级部门", null);
            }
            payload.put("parent_department_id", parent.parentId());
            if (org.value("sortNo") != null) {
                payload.put("order", String.valueOf(asLong(org.value("sortNo"), 0)));
            }
            Map<String, Object> query = Map.of("department_id_type", departmentIdType(cfg));
            Map<String, Object> response = postJson(client,
                    uri(baseUrl(cfg), "/contact/v3/departments", query), payload, headers);
            requirePushOk(response, "飞书部门创建");
            return newDepartmentId(cfg, response);
        }
        if (parent.explicit() && parent.found()) {
            payload.put("parent_department_id", parent.parentId());
        }
        if (org.value("sortNo") != null) {
            payload.put("order", String.valueOf(asLong(org.value("sortNo"), 0)));
        }
        Map<String, Object> query = Map.of("department_id_type", departmentIdType(cfg));
        URI target = uri(baseUrl(cfg), "/contact/v3/departments/" + encodePath(deptId), query);
        Map<String, Object> response = sendJson(client, HttpMethod.PATCH, target, payload, headers);
        requirePushOk(response, "飞书部门更新");
        return deptId;
    }

    /** 新建部门在飞书侧的标识，按配置的 {@code departmentIdType} 取回对应字段。 */
    private String newDepartmentId(SourceConfig cfg, Map<String, Object> response) {
        Map<String, Object> department = asMap(path(response, "data.department"));
        String id = "open_department_id".equals(departmentIdType(cfg))
                ? asString(department.get("open_department_id"))
                : asString(department.get("department_id"));
        return firstNonBlank(id, asString(department.get("open_department_id")),
                asString(department.get("department_id")));
    }

    // ============================== 部门 ==============================

    private List<SourceOrg> listDepartments(SourceConfig cfg, RestClient client, Map<String, String> headers) {
        int pageSize = clamp(cfg.intVal("pageSize", 50), 1, 50);
        List<SourceOrg> orgs = new ArrayList<>();
        Set<String> visited = new LinkedHashSet<>();
        String pageToken = null;
        for (int page = 0; page < MAX_PAGE_ITERATIONS; page++) {
            Map<String, Object> query = new LinkedHashMap<>();
            query.put("parent_department_id", ROOT_DEPARTMENT_ID);
            query.put("fetch_child", "true");
            query.put("department_id_type", departmentIdType(cfg));
            query.put("page_size", pageSize);
            query.put("page_token", pageToken);
            Map<String, Object> response = getJson(client, uri(baseUrl(cfg), "/contact/v3/departments", query), headers);
            requireOk(response, "飞书部门列表");
            Map<String, Object> data = asMap(response.get("data"));
            int sortNo = orgs.size();
            for (Map<String, Object> item : asMapList(data.get("items"))) {
                SourceOrg org = toSourceOrg(cfg, item, sortNo++);
                if (org.getExternalId() != null && visited.add(org.getExternalId())) {
                    orgs.add(org);
                }
            }
            pageToken = asString(data.get("page_token"));
            if (!asBoolean(data.get("has_more"), false) || pageToken == null) {
                break;
            }
        }
        return orgs;
    }

    private SourceOrg toSourceOrg(SourceConfig cfg, Map<String, Object> item, int sortNo) {
        String externalId = firstNonBlank(
                "open_department_id".equals(departmentIdType(cfg))
                        ? asString(item.get("open_department_id"))
                        : asString(item.get("department_id")),
                asString(item.get("open_department_id")),
                asString(item.get("department_id")));
        String parentId = asString(item.get("parent_department_id"));
        boolean root = parentId == null || ROOT_DEPARTMENT_ID.equals(parentId);
        return SourceOrg.builder()
                .externalId(externalId)
                .parentExternalId(root ? null : parentId)
                .code("feishu_" + slug(externalId))
                .name(asString(item.get("name")))
                .type("DEPARTMENT")
                .sortNo(asInt(item.get("order"), sortNo))
                .rawAttributes(item)
                .build();
    }

    // ============================== 用户 ==============================

    /** 一个部门用户页的结果：本页用户 + 下一页令牌 + 是否还有下一页。 */
    private record UserPage(List<SourceUser> users, String nextToken, boolean hasMore) {
    }

    /**
     * 拉一个部门的一页用户。
     *
     * <p>{@code has_more=true} 但 {@code page_token} 为空时不认为还有下一页 —— 没有令牌的「还有更多」
     * 只会让调用方原地打转（同一个 page_token=null 反复请求同一页）。</p>
     */
    private UserPage listUsersPage(SourceConfig cfg, RestClient client, Map<String, String> headers,
                                   String departmentId, String pageToken) {
        if (departmentId == null || departmentId.isBlank()) {
            return new UserPage(new ArrayList<>(), null, false);
        }
        Map<String, Object> query = new LinkedHashMap<>();
        query.put("department_id", departmentId);
        query.put("user_id_type", userIdType(cfg));
        query.put("department_id_type", departmentIdType(cfg));
        query.put("page_size", clamp(cfg.intVal("pageSize", 50), 1, 50));
        query.put("page_token", pageToken);
        Map<String, Object> response = getJson(client,
                uri(baseUrl(cfg), "/contact/v3/users/find_by_department", query), headers);
        requireOk(response, "飞书部门用户列表");
        Map<String, Object> data = asMap(response.get("data"));
        List<SourceUser> users = new ArrayList<>();
        for (Map<String, Object> item : asMapList(data.get("items"))) {
            users.add(toSourceUser(cfg, item));
        }
        String next = asString(data.get("page_token"));
        boolean hasMore = asBoolean(data.get("has_more"), false) && next != null && !next.isBlank();
        return new UserPage(users, next, hasMore);
    }

    private SourceUser toSourceUser(SourceConfig cfg, Map<String, Object> item) {
        String userId = firstNonBlank(
                asString(item.get(userIdType(cfg))),
                asString(item.get("user_id")),
                asString(item.get("open_id")),
                asString(item.get("union_id")));
        Map<String, Object> status = asMap(item.get("status"));
        boolean frozen = asBoolean(status.get("is_frozen"), false);
        boolean resigned = asBoolean(status.get("is_resigned"), false);
        List<String> orgIds = new ArrayList<>();
        if (item.get("department_ids") instanceof List<?> list) {
            for (Object dept : list) {
                String text = asString(dept);
                if (text != null) {
                    orgIds.add(text);
                }
            }
        }
        Map<String, Object> raw = new LinkedHashMap<>(item);
        return SourceUser.builder()
                .externalId(userId)
                .username(firstNonBlank(asString(item.get("email")), userId))
                .displayName(asString(item.get("name")))
                .realName(asString(item.get("name")))
                .nickname(asString(item.get("nickname")))
                .email(firstNonBlank(asString(item.get("enterprise_email")), asString(item.get("email"))))
                .mobile(asString(item.get("mobile")))
                .jobTitle(asString(path(item, "job_info.job_title")))
                .employeeNo(asString(item.get("employee_no")))
                .avatar(asString(path(item, "avatar.avatar_origin")))
                .status(frozen || resigned ? "SUSPENDED" : "ACTIVE")
                .orgExternalIds(orgIds)
                .groupExternalIds(new ArrayList<>())
                .rawAttributes(raw)
                .lastModified(millisOf(firstNonNull(item.get("update_time"), item.get("create_time"))))
                .build();
    }

    // ============================== tenant_access_token ==============================

    private Map<String, String> bearer(SourceConfig cfg) {
        return bearer(fetchToken(cfg, false));
    }

    private Map<String, String> bearer(Map<String, Object> tokenResponse) {
        String token = firstNonBlank(
                asString(tokenResponse.get("tenant_access_token")),
                asString(tokenResponse.get("app_access_token")));
        if (token == null) {
            throw ConnectorException.connectFailed("飞书未返回 tenant_access_token", null);
        }
        return Map.of("Authorization", "Bearer " + token);
    }

    private Map<String, Object> fetchToken(SourceConfig cfg, boolean forceRefresh) {
        String cacheKey = SyncConstants.tokenKey(type(), cfg.getSourceId());
        if (!forceRefresh) {
            try {
                String cached = redis.opsForValue().get(cacheKey);
                if (cached != null && !cached.isBlank()) {
                    Map<String, Object> wrapped = new LinkedHashMap<>();
                    wrapped.put("tenant_access_token", cached);
                    return wrapped;
                }
            } catch (RuntimeException e) {
                log.warn("读取飞书 token 缓存失败，改为实时获取: {}", e.getMessage());
            }
        }
        RestClient client = restClient(cfg, baseUrl(cfg));
        Map<String, Object> response = postJson(client,
                uri(baseUrl(cfg), "/auth/v3/tenant_access_token/internal", null),
                Map.of("app_id", requireAppId(cfg), "app_secret", requireAppSecret(cfg)), null);
        requireOk(response, "飞书获取 tenant_access_token");
        String token = firstNonBlank(asString(response.get("tenant_access_token")),
                asString(response.get("app_access_token")));
        if (token == null) {
            throw ConnectorException.connectFailed("飞书未返回 tenant_access_token", null);
        }
        long ttl = Math.max(60, asLong(response.get("expire"), 7200) - 300);
        try {
            redis.opsForValue().set(cacheKey, token, Duration.ofSeconds(ttl));
        } catch (RuntimeException e) {
            log.warn("写入飞书 token 缓存失败（不影响本次同步）: {}", e.getMessage());
        }
        return response;
    }

    // ============================== 公共工具 ==============================

    private String baseUrl(SourceConfig cfg) {
        return cfg.str("baseUrl", cfg.str("apiUrl", DEFAULT_BASE_URL));
    }

    private String departmentIdType(SourceConfig cfg) {
        return cfg.str("departmentIdType", "open_department_id");
    }

    private String userIdType(SourceConfig cfg) {
        return cfg.str("userIdType", "user_id");
    }

    private String requireAppId(SourceConfig cfg) {
        String appId = cfg.str("appId", cfg.str("app_id"));
        if (appId == null) {
            throw ConnectorException.connectFailed("飞书身份源缺少 appId 配置", null);
        }
        return appId;
    }

    private String requireAppSecret(SourceConfig cfg) {
        String secret = cfg.str("appSecret", cfg.str("secret"));
        if (secret == null) {
            throw ConnectorException.connectFailed("飞书身份源缺少 appSecret 配置", null);
        }
        return secret;
    }

    private void requireOk(Map<String, Object> response, String action) {
        int code = asInt(response.get("code"), 0);
        if (code == 0) {
            return;
        }
        ErrorCode errorCode = code == 99991661 || code == 99991663 || code == 99991668
                ? ErrorCode.ID_SOURCE_CONNECT_FAILED
                : ErrorCode.EXTERNAL_SERVICE_ERROR;
        throw new ConnectorException(errorCode,
                action + " 失败: code=" + code + ", msg=" + asString(response.get("msg")));
    }

    /**
     * 出站推送专用的响应校验，按 code 分档。
     *
     * <p>认证/权限类（tenant_access_token 失效、无通讯录写权限）判 fatal，由
     * {@link #pushOrgsInTreeOrder} 重抛中止整轮；其余是单行业务错误（部门重名、字段非法），
     * 判失败后继续推。</p>
     */
    private void requirePushOk(Map<String, Object> response, String action) {
        int code = asInt(response.get("code"), 0);
        if (code == 0) {
            return;
        }
        String message = action + " 失败: code=" + code + ", msg=" + asString(response.get("msg"));
        if (code == 99991661 || code == 99991663 || code == 99991668) {
            throw new ConnectorException(ErrorCode.ID_SOURCE_CONNECT_FAILED, message);
        }
        throw ConnectorException.record(message, null);
    }

    private String encodePath(String value) {
        return java.net.URLEncoder.encode(value, java.nio.charset.StandardCharsets.UTF_8);
    }

    private String slug(String value) {
        if (value == null) {
            return "unknown";
        }
        StringBuilder sb = new StringBuilder();
        for (char c : value.toCharArray()) {
            if (Character.isLetterOrDigit(c) && c < 128) {
                sb.append(c);
            } else {
                sb.append('_');
            }
            if (sb.length() >= 48) {
                break;
            }
        }
        return sb.length() == 0 ? "unknown" : sb.toString();
    }

    private int clamp(int value, int min, int max) {
        return Math.min(Math.max(value, min), max);
    }

    private void putIfPresent(Map<String, Object> payload, String key, String value) {
        if (value != null && !value.isBlank()) {
            payload.put(key, value);
        }
    }

    private String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }

    private Object firstNonNull(Object first, Object second) {
        return first != null ? first : second;
    }

    private Instant millisOf(Object value) {
        long millis = asLong(value, 0);
        return millis > 0 ? Instant.ofEpochMilli(millis) : null;
    }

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
     * 跨轮去重的已见集合。首次调用时创建并挂到游标上，后续轮次直接复用同一个实例。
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
