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
 * 企业微信（WeCom）通讯录连接器。
 *
 * <p>access_token 由 {@code /cgi-bin/gettoken} 用 corpId + 通讯录同步 secret 换取并缓存在 Redis；
 * 部门用 {@code /department/list} 一次拉全，用户默认用 {@code /user/list}（简单成员列表），
 * 配置 {@code useListIdApi=true} 时切换到新版 {@code /user/list_id} + {@code /user/get} 组合。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class WeComConnector extends HttpConnectorSupport {

    public static final String DEFAULT_BASE_URL = "https://qyapi.weixin.qq.com/cgi-bin";
    public static final long ROOT_DEPT_ID = 1L;

    private static final String STATE_DEPT_IDS = "wecom.deptIds";
    private static final String STATE_DEPT_INDEX = "wecom.deptIndex";
    private static final String STATE_USER_SEEN = "wecom.userSeen";
    private static final String STATE_ID_CURSOR = "wecom.idCursor";
    private static final String STATE_ID_LIST = "wecom.idList";
    private static final String STATE_ID_INDEX = "wecom.idIndex";
    private static final String STATE_ID_DEPT = "wecom.idDept";

    /**
     * 一轮里最多发几次请求。
     *
     * <p>简单成员列表一个部门一次请求；新版 {@code list_id} 每个 id 还要再取一次详情，
     * 一页 id 上限是 10000，不设预算的话一轮能发出上万次串行请求，取消与进度都会失去意义。</p>
     */
    private static final int MAX_REQUESTS_PER_ROUND = 20;

    private final StringRedisTemplate redis;

    @Override
    public String type() {
        return SyncConstants.TYPE_WECOM;
    }

    @Override
    public ConnectorCapabilities capabilities() {
        return new ConnectorCapabilities(true, true, true, false, true, true, true);
    }

    // ============================== 自检 ==============================

    @Override
    public void testConnection(SourceConfig cfg) {
        RestClient client = restClient(cfg, baseUrl(cfg));
        String token = accessToken(cfg, true);
        Map<String, Object> response = getJson(client,
                uri(baseUrl(cfg), "/department/list", tokenQuery(token, Map.of("id", ROOT_DEPT_ID))), null);
        requireOk(response, "企业微信部门列表");
    }

    // ============================== 拉取 ==============================

    /**
     * 一次调用只推进一页，翻页由 {@code SyncEngine} 依据 {@code hasMore} + cursor 驱动。
     *
     * <p>两种 API 的「一页」含义不同：简单成员列表（{@code /user/list}）没有分页参数，
     * 一页就是<b>一个部门</b>；新版 {@code /user/list_id} 一页是<b>一批 id</b>，
     * 详情按请求预算在本轮内取，取不完的 id 与 next_cursor 留在游标里下一轮接着取。</p>
     *
     * <p>改造前两种模式都在一次调用里拉完整家企业：取消检查点在页边界而这里没有页，
     * 内存要装下全部成员，任务计数在整轮结束前一直是 0。</p>
     */
    @Override
    public PullResult pullFull(SourceConfig cfg, PullCursor cursor) {
        PullCursor state = cursor == null ? PullCursor.first(cfg.intVal("pageSize", 100)) : cursor;
        RestClient client = restClient(cfg, baseUrl(cfg));
        String token = accessToken(cfg, false);
        List<SourceOrg> orgs = new ArrayList<>();
        if (!state.getState().containsKey(STATE_DEPT_IDS)) {
            orgs = listDepartments(cfg, client, token);
            List<String> deptIds = new ArrayList<>();
            for (SourceOrg org : orgs) {
                long deptId = parseLong(org.getExternalId());
                if (deptId > 0) {
                    deptIds.add(String.valueOf(deptId));
                }
            }
            state.getState().put(STATE_DEPT_IDS, deptIds);
            state.getState().put(STATE_DEPT_INDEX, 0);
        }

        List<SourceUser> users = cfg.boolVal("useListIdApi", false)
                ? pageUsersByIdApi(cfg, client, token, state)
                : pageUsersBySimpleApi(cfg, client, token, state);
        boolean more = state.isHasMore();
        String watermark = latestTimestamp(users, state.getWatermark());
        if (!more && watermark == null) {
            watermark = Instant.now().toString();
        }
        state.setWatermark(watermark);
        return PullResult.builder()
                .users(users).orgs(orgs).cursor(state).hasMore(more)
                .readCount(users.size() + orgs.size()).watermark(watermark).build();
    }

    @Override
    public PullResult pullIncremental(SourceConfig cfg, Instant since, PullCursor cursor) {
        PullResult full = pullFull(cfg, cursor);
        if (since == null) {
            return full;
        }
        List<SourceUser> changed = new ArrayList<>();
        for (SourceUser user : full.safeUsers()) {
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
        putIfPresent(payload, "biz_mail", user.getEmail());
        putIfPresent(payload, "position", user.getJobTitle());
        putIfPresent(payload, "alias", user.getUsername());
        List<Long> deptIds = new ArrayList<>();
        List<Integer> orders = new ArrayList<>();
        for (String orgExternalId : user.safeOrgExternalIds()) {
            long deptId = parseLong(orgExternalId);
            if (deptId > 0) {
                deptIds.add(deptId);
                orders.add(deptIds.size());
            }
        }
        if (deptIds.isEmpty()) {
            deptIds.add(ROOT_DEPT_ID);
            orders.add(1);
        }
        payload.put("department", deptIds);
        payload.put("order", orders);

        String path = exists ? "/user/update" : "/user/create";
        Map<String, Object> response = postJson(client, uri(baseUrl(cfg), path, tokenQuery(token, null)), payload, null);
        requirePushOk(response, exists ? "企业微信成员更新" : "企业微信成员创建");
        log.debug("企业微信反向推送完成 userid={} exists={}", payload.get("userid"), exists);
    }

    @Override
    public void deleteRemoteUser(SourceConfig cfg, String externalId) {
        if (externalId == null || externalId.isBlank()) {
            return;
        }
        RestClient client = restClient(cfg, baseUrl(cfg));
        String token = accessToken(cfg, false);
        Map<String, Object> response = getJson(client,
                uri(baseUrl(cfg), "/user/delete", tokenQuery(token, Map.of("userid", externalId))), null);
        requireOk(response, "企业微信成员删除");
    }

    // ============================== 反向推送：组织 ==============================

    /** 企业微信能写出的对象：用户与组织（部门归属折在用户行的 {@code department} 里）。 */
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
     * 单个部门 create / update。企业微信部门接口用 {@code parentid} / {@code id}，根部门 id=1。
     *
     * <p>口径同钉钉：父级由 {@link #resolveOrgParent} 统一解析，创建允许回落到配置的根部门，
     * 更新只在显式解析到父时才写 {@code parentid}，否则不移动部门。</p>
     */
    private String pushDepartment(RestClient client, SourceConfig cfg, String token,
                                  OutboundObject org, Map<String, String> createdIds) {
        String name = asString(org.value("name"));
        if (name == null) {
            throw ConnectorException.record("企业微信组织推送失败：部门名称为空", null);
        }
        long deptId = parseLong(asString(org.value("externalId")));
        OrgParent parent = resolveOrgParent(org, createdIds,
                String.valueOf(cfg.longVal("rootDeptId", ROOT_DEPT_ID)));

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("name", name);
        if (org.value("sortNo") != null) {
            payload.put("order", asLong(org.value("sortNo"), 0));
        }
        if (deptId > 0) {
            payload.put("id", deptId);
            long updateParentId = parent.explicit() ? parseLong(parent.parentId()) : 0L;
            if (updateParentId > 0) {
                payload.put("parentid", updateParentId);
            }
            Map<String, Object> response = postJson(client,
                    uri(baseUrl(cfg), "/department/update", tokenQuery(token, null)), payload, null);
            requirePushOk(response, "企业微信部门更新");
            return String.valueOf(deptId);
        }
        long createParentId = parent.found() ? parseLong(parent.parentId()) : 0L;
        if (createParentId <= 0) {
            throw ConnectorException.record("企业微信部门创建失败：上级部门尚未存在于企业微信（跨批次或上级未同步），"
                    + "请先推送上级部门", null);
        }
        payload.put("parentid", createParentId);
        Map<String, Object> response = postJson(client,
                uri(baseUrl(cfg), "/department/create", tokenQuery(token, null)), payload, null);
        requirePushOk(response, "企业微信部门创建");
        long createdId = asLong(response.get("id"), 0);
        return createdId > 0 ? String.valueOf(createdId) : null;
    }

    // ============================== 部门 ==============================

    private List<SourceOrg> listDepartments(SourceConfig cfg, RestClient client, String token) {
        Map<String, Object> query = tokenQuery(token, null);
        if (cfg.longVal("rootDeptId", ROOT_DEPT_ID) != ROOT_DEPT_ID) {
            query.put("id", cfg.longVal("rootDeptId", ROOT_DEPT_ID));
        }
        Map<String, Object> response = getJson(client, uri(baseUrl(cfg), "/department/list", query), null);
        requireOk(response, "企业微信部门列表");
        List<Map<String, Object>> items = asMapList(response.get("department"));
        List<SourceOrg> orgs = new ArrayList<>(items.size());
        Set<String> known = new LinkedHashSet<>();
        for (Map<String, Object> item : items) {
            long id = asLong(item.get("id"), 0);
            if (id > 0) {
                known.add(String.valueOf(id));
            }
        }
        long rootId = cfg.longVal("rootDeptId", ROOT_DEPT_ID);
        boolean rootSeen = false;
        int sortNo = 0;
        for (Map<String, Object> item : items) {
            long id = asLong(item.get("id"), 0);
            if (id <= 0) {
                continue;
            }
            long parentId = asLong(item.get("parentid"), 0);
            boolean isRoot = id == rootId || parentId <= 0 || !known.contains(String.valueOf(parentId));
            if (id == rootId) {
                rootSeen = true;
            }
            orgs.add(SourceOrg.builder()
                    .externalId(String.valueOf(id))
                    .parentExternalId(isRoot ? null : String.valueOf(parentId))
                    .code("wecom_" + id)
                    .name(firstNonBlank(asString(item.get("name")), asString(item.get("name_en"))))
                    .type(isRoot ? "COMPANY" : "DEPARTMENT")
                    .sortNo(asInt(item.get("order"), sortNo++))
                    .rawAttributes(item)
                    .build());
        }
        if (!rootSeen && orgs.isEmpty()) {
            orgs.add(SourceOrg.builder()
                    .externalId(String.valueOf(rootId))
                    .parentExternalId(null)
                    .code("wecom_" + rootId)
                    .name(cfg.str("rootDeptName", cfg.getName() == null ? "企业微信根部门" : cfg.getName()))
                    .type("COMPANY")
                    .sortNo(0)
                    .rawAttributes(new LinkedHashMap<>())
                    .build());
        }
        return orgs;
    }

    // ============================== 用户：简单成员列表 ==============================

    /** 一轮推进一个部门；空部门连着跳过，请求数封顶保证仍可被取消。 */
    private List<SourceUser> pageUsersBySimpleApi(SourceConfig cfg, RestClient client, String token,
                                                  PullCursor state) {
        List<String> deptIds = asStringList(state.getState().get(STATE_DEPT_IDS));
        Set<String> seen = seenOf(state);
        List<SourceUser> users = new ArrayList<>();
        int index = asInt(state.getState().get(STATE_DEPT_INDEX), 0);
        int requests = 0;
        while (index < deptIds.size() && requests < MAX_REQUESTS_PER_ROUND) {
            Map<String, Object> query = tokenQuery(token, Map.of(
                    "department_id", parseLong(deptIds.get(index)),
                    "fetch_child", cfg.boolVal("fetchChild", false) ? 1 : 0));
            Map<String, Object> response = getJson(client, uri(baseUrl(cfg), "/user/list", query), null);
            requireOk(response, "企业微信部门成员列表");
            requests++;
            index++;
            for (Map<String, Object> item : asMapList(response.get("userlist"))) {
                SourceUser user = toSourceUser(cfg, item);
                if (user.getExternalId() != null && seen.add(user.getExternalId())) {
                    users.add(user);
                }
            }
            if (!users.isEmpty()) {
                break;
            }
        }
        state.getState().put(STATE_DEPT_INDEX, index);
        state.setHasMore(index < deptIds.size());
        return users;
    }

    // ============================== 用户：新版 list_id + get ==============================

    /** {@code /user/list_id} 的一页 id，以及每个 id 的首个部门（详情里没有部门时用它兜底）。 */
    private record IdPage(List<String> userids, Map<String, String> deptOfUser, String nextCursor) {
    }

    private IdPage listIdPage(SourceConfig cfg, RestClient client, String token, String cursor, int limit) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("limit", limit);
        if (cursor != null && !cursor.isBlank()) {
            payload.put("cursor", cursor);
        }
        Map<String, Object> response = postJson(client,
                uri(baseUrl(cfg), "/user/list_id", tokenQuery(token, null)), payload, null);
        requireOk(response, "企业微信成员 ID 列表");
        Map<String, Object> result = asMap(response.get("result"));
        List<String> userids = new ArrayList<>();
        Map<String, String> deptOfUser = new LinkedHashMap<>();
        for (Map<String, Object> item : asMapList(result.get("userid_list"))) {
            String userid = asString(item.get("userid"));
            if (userid == null) {
                continue;
            }
            userids.add(userid);
            if (item.get("department") instanceof List<?> list && !list.isEmpty()) {
                String first = asString(list.get(0));
                if (first != null) {
                    deptOfUser.put(userid, first);
                }
            }
        }
        return new IdPage(userids, deptOfUser, asString(result.get("next_cursor")));
    }

    /**
     * 一轮取一页 id，并在请求预算内取这些 id 的详情。
     *
     * <p>id 清单、已取到第几个、next_cursor 与「id→首个部门」全部留在游标里：
     * 详情取到一半被取消或进程重启，下一轮接着取剩下的，不必重新拉 id。</p>
     */
    private List<SourceUser> pageUsersByIdApi(SourceConfig cfg, RestClient client, String token, PullCursor state) {
        int limit = clamp(cfg.intVal("pageSize", 100), 1, 10000);
        List<String> ids = asStringList(state.getState().get(STATE_ID_LIST));
        int index = asInt(state.getState().get(STATE_ID_INDEX), 0);
        String cursor = asString(state.getState().get(STATE_ID_CURSOR));
        Map<String, String> deptOfUser = asStringMap(state.getState().get(STATE_ID_DEPT));
        int budget = MAX_REQUESTS_PER_ROUND;

        boolean pageExhausted = index >= ids.size();
        boolean cursorExhausted = state.getState().containsKey(STATE_ID_CURSOR)
                && (cursor == null || cursor.isBlank());
        if (pageExhausted && !cursorExhausted && budget > 0) {
            IdPage page = listIdPage(cfg, client, token, cursor, limit);
            ids = page.userids();
            index = 0;
            deptOfUser = page.deptOfUser();
            cursor = page.nextCursor();
            budget--;
        }

        Set<String> seen = seenOf(state);
        List<SourceUser> users = new ArrayList<>();
        while (index < ids.size() && budget > 0) {
            String userid = ids.get(index);
            index++;
            budget--;
            Map<String, Object> response = getJson(client,
                    uri(baseUrl(cfg), "/user/get", tokenQuery(token, Map.of("userid", userid))), null);
            requireOk(response, "企业微信成员详情");
            Map<String, Object> detail = new LinkedHashMap<>(response);
            detail.remove("errcode");
            detail.remove("errmsg");
            SourceUser user = toSourceUser(cfg, detail);
            if (user.getExternalId() == null) {
                user.setExternalId(userid);
                user.setUsername(userid);
            }
            if (user.safeOrgExternalIds().isEmpty() && deptOfUser.containsKey(userid)) {
                List<String> orgIds = new ArrayList<>();
                orgIds.add(deptOfUser.get(userid));
                user.setOrgExternalIds(orgIds);
            }
            if (seen.add(user.getExternalId())) {
                users.add(user);
            }
        }

        state.getState().put(STATE_ID_LIST, ids);
        state.getState().put(STATE_ID_INDEX, index);
        state.getState().put(STATE_ID_CURSOR, cursor);
        state.getState().put(STATE_ID_DEPT, deptOfUser);
        state.setHasMore(index < ids.size() || (cursor != null && !cursor.isBlank()));
        return users;
    }

    @SuppressWarnings("unchecked")
    private Map<String, String> asStringMap(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, String> result = new LinkedHashMap<>();
            map.forEach((key, item) -> {
                if (key != null && item != null) {
                    result.put(String.valueOf(key), String.valueOf(item));
                }
            });
            return result;
        }
        return new LinkedHashMap<>();
    }

    /**
     * 跨轮去重的已见集合。游标经 JSON 持久化再读回来时集合会变成数组，
     * 因此按 {@code Collection} 接收并重建，否则续跑那一轮会重复落地同一个人。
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

    private SourceUser toSourceUser(SourceConfig cfg, Map<String, Object> item) {
        String userid = firstNonBlank(asString(item.get("userid")), asString(item.get("open_userid")));
        List<String> orgIds = new ArrayList<>();
        if (item.get("department") instanceof List<?> list) {
            for (Object dept : list) {
                String text = asString(dept);
                if (text != null) {
                    orgIds.add(text);
                }
            }
        }
        // status: 1=已激活 2=已禁用 4=未激活 5=退出企业
        int status = asInt(item.get("status"), 1);
        return SourceUser.builder()
                .externalId(userid)
                .username(userid)
                .displayName(asString(item.get("name")))
                .realName(asString(item.get("name")))
                .nickname(asString(item.get("alias")))
                .email(firstNonBlank(asString(item.get("biz_mail")), asString(item.get("email"))))
                .mobile(asString(item.get("mobile")))
                .jobTitle(asString(item.get("position")))
                .avatar(asString(item.get("avatar")))
                .status(status == 2 || status == 5 ? "SUSPENDED" : (status == 1 ? "ACTIVE" : "PENDING_ACTIVATION"))
                .orgExternalIds(orgIds)
                .groupExternalIds(new ArrayList<>())
                .rawAttributes(item)
                .lastModified(millisOf(item.get("update_time")))
                .build();
    }

    // ============================== access_token ==============================

    private String accessToken(SourceConfig cfg, boolean forceRefresh) {
        String corpId = cfg.str("corpId");
        String corpSecret = cfg.str("corpSecret", cfg.str("secret"));
        if (corpId == null || corpSecret == null) {
            throw ConnectorException.connectFailed("企业微信身份源缺少 corpId / corpSecret 配置", null);
        }
        String cacheKey = SyncConstants.tokenKey(type(), cfg.getSourceId());
        if (!forceRefresh) {
            try {
                String cached = redis.opsForValue().get(cacheKey);
                if (cached != null && !cached.isBlank()) {
                    return cached;
                }
            } catch (RuntimeException e) {
                log.warn("读取企业微信 access_token 缓存失败，改为实时获取: {}", e.getMessage());
            }
        }
        RestClient client = restClient(cfg, baseUrl(cfg));
        Map<String, Object> response = getJson(client,
                uri(baseUrl(cfg), "/gettoken", Map.of("corpid", corpId, "corpsecret", corpSecret)), null);
        requireOk(response, "企业微信获取 access_token");
        String token = asString(response.get("access_token"));
        if (token == null) {
            throw ConnectorException.connectFailed("企业微信未返回 access_token", null);
        }
        long ttl = Math.max(60, asLong(response.get("expires_in"), 7200) - 300);
        try {
            redis.opsForValue().set(cacheKey, token, Duration.ofSeconds(ttl));
        } catch (RuntimeException e) {
            log.warn("写入企业微信 access_token 缓存失败（不影响本次同步）: {}", e.getMessage());
        }
        return token;
    }

    // ============================== 公共工具 ==============================

    private Map<String, Object> tokenQuery(String token, Map<String, Object> extra) {
        Map<String, Object> query = new LinkedHashMap<>();
        query.put("access_token", token);
        if (extra != null) {
            query.putAll(extra);
        }
        return query;
    }

    private String baseUrl(SourceConfig cfg) {
        return cfg.str("baseUrl", cfg.str("apiUrl", DEFAULT_BASE_URL));
    }

    private void requireOk(Map<String, Object> response, String action) {
        int errcode = asInt(response.get("errcode"), 0);
        if (errcode == 0) {
            return;
        }
        ErrorCode errorCode = errcode == 40001 || errcode == 40013 || errcode == 41001 || errcode == 42001
                ? ErrorCode.ID_SOURCE_CONNECT_FAILED
                : ErrorCode.EXTERNAL_SERVICE_ERROR;
        throw new ConnectorException(errorCode,
                action + " 失败: errcode=" + errcode + ", errmsg=" + asString(response.get("errmsg")));
    }

    /**
     * 出站推送专用的响应校验，按 errcode 分档。
     *
     * <p>认证/权限类（令牌失效、令牌超时、无权限）判 fatal，由 {@link #pushOrgsInTreeOrder} 重抛
     * 中止整轮；其余是单行业务错误（成员重复、部门名重复、字段非法），判失败后继续推。</p>
     */
    private void requirePushOk(Map<String, Object> response, String action) {
        int errcode = asInt(response.get("errcode"), 0);
        if (errcode == 0) {
            return;
        }
        String message = action + " 失败: errcode=" + errcode + ", errmsg=" + asString(response.get("errmsg"));
        if (errcode == 40001 || errcode == 40013 || errcode == 41001 || errcode == 42001) {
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

    private int clamp(int value, int min, int max) {
        return Math.min(Math.max(value, min), max);
    }

    private Instant millisOf(Object value) {
        long millis = asLong(value, 0);
        return millis > 0 ? Instant.ofEpochMilli(millis) : null;
    }

    /** 逐页拉取时本页可能没有时间戳，此时沿用上一页的水位，不能就地取 now 把中间页的时间抹平。 */
    private String latestTimestamp(List<SourceUser> users, String previous) {
        Instant max = null;
        for (SourceUser user : users) {
            if (user.getLastModified() != null && (max == null || user.getLastModified().isAfter(max))) {
                max = user.getLastModified();
            }
        }
        if (max == null) {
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
}
