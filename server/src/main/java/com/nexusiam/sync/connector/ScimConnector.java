package com.nexusiam.sync.connector;

import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sync.SyncConstants;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * SCIM 2.0 客户端连接器（RFC 7644）。
 *
 * <p>拉取：{@code GET {baseUrl}{usersPath}?startIndex=1&count=100}，{@code Accept: application/scim+json}，
 * Bearer（或 HTTP Basic）鉴权，按 {@code totalResults}/{@code itemsPerPage}/{@code startIndex} 翻页；
 * 增量通过 {@code filter=meta.lastModified gt "…"} 下推到服务端，服务端不支持过滤时退化为客户端过滤。
 * 组（{@code /Groups}）可选映射为组织。</p>
 *
 * <p>推送：新建 {@code POST}，更新 {@code PUT} 全量或 {@code PATCH} PatchOp；删除 {@code DELETE}，
 * 远端已不存在（404）视为成功以保证幂等。</p>
 */
@Slf4j
@Component
public class ScimConnector extends HttpConnectorSupport {

    public static final String SCIM_JSON = "application/scim+json";
    public static final String DEFAULT_USERS_PATH = "/Users";
    public static final String DEFAULT_GROUPS_PATH = "/Groups";
    public static final String DEFAULT_PAGE_SIZE = "100";

    private static final String SCHEMA_PATCH_OP = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
    private static final String STATE_GROUPS_DONE = "groupsDone";
    private static final String STATE_NEXT_START = "nextStartIndex";
    private static final int MAX_PAGE_ITERATIONS = 2000;

    @Override
    public String type() {
        return SyncConstants.TYPE_SCIM;
    }

    @Override
    public ConnectorCapabilities capabilities() {
        return new ConnectorCapabilities(true, true, true, false, true, true, true);
    }

    // ============================== 自检 ==============================

    @Override
    public void testConnection(SourceConfig cfg) {
        RestClient client = restClient(cfg, baseUrl(cfg));
        Map<String, Object> query = new LinkedHashMap<>();
        query.put("startIndex", 1);
        query.put("count", 1);
        Map<String, Object> response = getJson(client, uri(baseUrl(cfg), usersPath(cfg), query), readHeaders(cfg));
        ScimResponseParser.Page page = ScimResponseParser.parsePage(response);
        log.debug("SCIM 连接自检成功 totalResults={} 本页={}", page.totalResults(), page.size());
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
        return pull(cfg, cursor, cfg.boolVal("supportsFilter", true) ? since : null);
    }

    /**
     * 一次调用只取一页，翻页由 SyncEngine 依据 {@code hasMore} + cursor 驱动；
     * Groups 只在第一页取一次（状态位 {@value #STATE_GROUPS_DONE}）。
     */
    private PullResult pull(SourceConfig cfg, PullCursor cursor, Instant since) {
        int pageSize = pageSize(cfg);
        PullCursor state = cursor == null ? PullCursor.first(pageSize) : cursor;
        if (state.getPageSize() <= 0) {
            state.setPageSize(pageSize);
        }
        RestClient client = restClient(cfg, baseUrl(cfg));
        Map<String, String> headers = readHeaders(cfg);
        ScimResponseParser.Options options = options(cfg);

        List<SourceOrg> orgs = new ArrayList<>();
        if (!Boolean.TRUE.equals(state.getState().get(STATE_GROUPS_DONE))) {
            orgs = listGroups(cfg, client, headers, options);
            state.getState().put(STATE_GROUPS_DONE, Boolean.TRUE);
        }

        int startIndex = startIndex(state);
        Map<String, Object> query = new LinkedHashMap<>();
        query.put("startIndex", startIndex);
        query.put("count", state.getPageSize());
        List<String> attributes = cfg.list("attributes", new ArrayList<>());
        if (!attributes.isEmpty()) {
            query.put("attributes", String.join(",", attributes));
        }
        if (since != null) {
            query.put("filter", "meta.lastModified gt \"" + ScimResponseParser.formatFilterValue(since) + "\"");
        }

        Map<String, Object> response = getJson(client, uri(baseUrl(cfg), usersPath(cfg), query), headers);
        ScimResponseParser.Page page = ScimResponseParser.parsePage(response);

        int maxRecords = cfg.intVal("maxRecords", 200000);
        List<SourceUser> users = new ArrayList<>();
        String watermark = state.getWatermark();
        int skipped = 0;
        for (Map<String, Object> item : page.resources()) {
            SourceUser user = ScimResponseParser.toUser(item, options);
            if (user.getExternalId() == null) {
                skipped++;
                continue;
            }
            if (since != null && !cfg.boolVal("supportsFilter", true)
                    && user.getLastModified() != null && user.getLastModified().isBefore(since)) {
                continue;
            }
            users.add(user);
            watermark = advanceWatermark(watermark, user.getLastModified());
        }
        if (skipped > 0) {
            log.warn("SCIM 有 {} 条用户记录缺少 id/externalId，已跳过 sourceId={}", skipped, cfg.getSourceId());
        }

        int alreadyRead = (int) Math.max(0, state.getPageNum() - 1) * state.getPageSize();
        boolean serverHasMore = page.hasMore(state.getPageSize());
        boolean more = serverHasMore && (alreadyRead + page.size()) < maxRecords;
        // 服务端还有下一页、却已读满 maxRecords：本轮被截断，源侧未枚举完，引擎据此拒绝删除检测
        boolean truncated = serverHasMore && (alreadyRead + page.size()) >= maxRecords;
        if (truncated) {
            log.warn("SCIM 身份源读取达到 maxRecords 上限 {}，源侧仍有未读记录，已截断 sourceId={}",
                    maxRecords, cfg.getSourceId());
        }
        state.getState().put(STATE_NEXT_START, page.nextStartIndex());
        state.setPageNum(state.getPageNum() + 1);
        state.setWatermark(watermark);
        state.setHasMore(more);

        return PullResult.builder()
                .users(users)
                .orgs(orgs)
                .cursor(state)
                .hasMore(more)
                .truncated(truncated)
                .readCount(page.size() + orgs.size())
                .watermark(watermark == null ? advanceWatermark(null, since) : watermark)
                .build();
    }

    private List<SourceOrg> listGroups(SourceConfig cfg, RestClient client,
                                       Map<String, String> headers, ScimResponseParser.Options options) {
        if (!cfg.boolVal("syncGroups", options.groupsAsOrgs())) {
            return new ArrayList<>();
        }
        String root = cfg.str("rootGroupExternalId");
        List<SourceOrg> orgs = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        int pageSize = clamp(cfg.intVal("groupPageSize", pageSize(cfg)), 1, 1000);
        int startIndex = 1;
        for (int page = 0; page < MAX_PAGE_ITERATIONS; page++) {
            Map<String, Object> query = new LinkedHashMap<>();
            query.put("startIndex", startIndex);
            query.put("count", pageSize);
            Map<String, Object> response = getJson(client, uri(baseUrl(cfg), groupsPath(cfg), query), headers);
            ScimResponseParser.Page result = ScimResponseParser.parsePage(response);
            for (Map<String, Object> item : result.resources()) {
                SourceOrg org = ScimResponseParser.toOrg(item, options, root);
                if (org.getExternalId() != null && seen.add(org.getExternalId())) {
                    orgs.add(org);
                }
            }
            if (!result.hasMore(pageSize)) {
                break;
            }
            startIndex = result.nextStartIndex();
        }
        return orgs;
    }

    private int startIndex(PullCursor state) {
        Object next = state.getState().get(STATE_NEXT_START);
        if (next instanceof Number number) {
            return Math.max(1, number.intValue());
        }
        String text = next == null ? null : String.valueOf(next).trim();
        if (text == null || text.isEmpty()) {
            return 1;
        }
        try {
            return Math.max(1, Integer.parseInt(text));
        } catch (NumberFormatException e) {
            return 1;
        }
    }

    private String advanceWatermark(String current, Instant candidate) {
        if (candidate == null) {
            return current;
        }
        Instant existing = ScimResponseParser.parseInstant(current);
        if (existing == null || candidate.isAfter(existing)) {
            return ScimResponseParser.formatFilterValue(candidate);
        }
        return current;
    }

    // ============================== 反向推送 ==============================

    @Override
    public void pushUser(SourceConfig cfg, OutboundUser user) {
        RestClient client = restClient(cfg, baseUrl(cfg));
        Map<String, String> headers = writeHeaders(cfg);
        ScimResponseParser.Options options = options(cfg);
        Map<String, Object> payload = toScimUser(cfg, user, options);

        String remoteId = user.getExternalId() == null || user.getExternalId().isBlank()
                ? null
                : resolveResourceId(cfg, client, headers, user.getExternalId());
        if (remoteId == null) {
            Map<String, Object> response = postJson(client, uri(baseUrl(cfg), usersPath(cfg), null), payload, headers);
            log.debug("SCIM 反向推送新建用户完成 id={}", ScimResponseParser.identifier(response, options));
            return;
        }
        URI target = uri(baseUrl(cfg), usersPath(cfg) + "/" + encodePath(remoteId), null);
        if ("PATCH".equalsIgnoreCase(cfg.str("pushMethod", "PUT"))) {
            Map<String, Object> patch = toPatchOp(user, options);
            sendJson(client, HttpMethod.PATCH, target, patch, headers);
        } else {
            payload.put("id", remoteId);
            sendJson(client, HttpMethod.PUT, target, payload, headers);
        }
        log.debug("SCIM 反向推送更新用户完成 id={}", remoteId);
    }

    @Override
    public void deleteRemoteUser(SourceConfig cfg, String externalId) {
        if (externalId == null || externalId.isBlank()) {
            return;
        }
        RestClient client = restClient(cfg, baseUrl(cfg));
        Map<String, String> headers = writeHeaders(cfg);
        String remoteId = resolveResourceId(cfg, client, headers, externalId);
        if (remoteId == null) {
            log.debug("SCIM 远端不存在该用户，跳过删除 externalId={}", externalId);
            return;
        }
        try {
            sendNoContent(client, HttpMethod.DELETE,
                    uri(baseUrl(cfg), usersPath(cfg) + "/" + encodePath(remoteId), null), headers);
        } catch (ConnectorException e) {
            if (isNotFound(e)) {
                log.debug("SCIM 远端用户已被删除 externalId={}", externalId);
                return;
            }
            throw e;
        }
        log.debug("SCIM 反向删除用户完成 id={}", remoteId);
    }

    /**
     * 把 IAM 侧记录的 externalId 换成 SCIM 服务器内部 id。
     * 当 {@code idAttribute=id} 时两者相同；否则用 {@code filter=externalId eq "…"} 查询。
     */
    private String resolveResourceId(SourceConfig cfg, RestClient client,
                                     Map<String, String> headers, String externalId) {
        if ("id".equalsIgnoreCase(cfg.str("idAttribute", "externalId"))) {
            return externalId;
        }
        Map<String, Object> query = new LinkedHashMap<>();
        query.put("filter", "externalId eq \"" + escapeFilterValue(externalId) + "\"");
        query.put("startIndex", 1);
        query.put("count", 1);
        Map<String, Object> response = getJson(client, uri(baseUrl(cfg), usersPath(cfg), query), readHeaders(cfg));
        ScimResponseParser.Page page = ScimResponseParser.parsePage(response);
        if (page.isEmpty()) {
            return null;
        }
        return ScimResponseParser.str(page.resources().get(0).get("id"));
    }

    private Map<String, Object> toScimUser(SourceConfig cfg, OutboundUser user, ScimResponseParser.Options options) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("schemas", new ArrayList<>(List.of(ScimResponseParser.SCHEMA_USER)));
        String externalId = user.getExternalId();
        if (externalId == null || externalId.isBlank()) {
            externalId = user.getUserId() == null ? user.getUsername() : String.valueOf(user.getUserId());
        }
        payload.put("externalId", externalId);
        if ("id".equalsIgnoreCase(options.idAttribute())) {
            payload.put("id", externalId);
        }
        payload.put("userName", ScimResponseParser.firstNonBlank(user.getUsername(), user.getEmail(), externalId));
        if (user.getDisplayName() != null && !user.getDisplayName().isBlank()) {
            payload.put("displayName", user.getDisplayName());
            payload.put("name", Map.of("formatted", user.getDisplayName()));
        }
        payload.put("active", isActive(user.getStatus()));
        if (user.getEmail() != null && !user.getEmail().isBlank()) {
            payload.put("emails", List.of(multiValue(user.getEmail(), options.emailType())));
        }
        if (user.getMobile() != null && !user.getMobile().isBlank()) {
            payload.put("phoneNumbers", List.of(multiValue(user.getMobile(), options.phoneType())));
        }
        putIfPresent(payload, "title", user.getJobTitle());
        putIfPresent(payload, "employeeNumber", user.getEmployeeNo());
        String nickNameAttribute = cfg.str("outboundNickNameAttribute");
        putIfPresent(payload, "nickName", nickNameAttribute == null
                ? null
                : ScimResponseParser.str(user.safeAttributes().get(nickNameAttribute)));
        if (options.groupsAsOrgs() && !user.safeOrgExternalIds().isEmpty()) {
            List<Map<String, Object>> groups = new ArrayList<>();
            for (String orgExternalId : user.safeOrgExternalIds()) {
                groups.add(Map.of("value", orgExternalId));
            }
            payload.put("groups", groups);
        }
        payload.put("meta", Map.of("resourceType", "User"));
        return payload;
    }

    /** SCIM PATCH：用 replace 操作覆盖已知字段，避免 PUT 清除服务器侧的只读属性。 */
    private Map<String, Object> toPatchOp(OutboundUser user, ScimResponseParser.Options options) {
        List<Map<String, Object>> operations = new ArrayList<>();
        Map<String, Object> value = new LinkedHashMap<>();
        if (user.getUsername() != null && !user.getUsername().isBlank()) {
            value.put("userName", user.getUsername());
        }
        if (user.getDisplayName() != null && !user.getDisplayName().isBlank()) {
            value.put("displayName", user.getDisplayName());
            value.put("name", Map.of("formatted", user.getDisplayName()));
        }
        value.put("active", isActive(user.getStatus()));
        if (user.getEmail() != null && !user.getEmail().isBlank()) {
            value.put("emails", List.of(multiValue(user.getEmail(), options.emailType())));
        }
        if (user.getMobile() != null && !user.getMobile().isBlank()) {
            value.put("phoneNumbers", List.of(multiValue(user.getMobile(), options.phoneType())));
        }
        if (user.getJobTitle() != null && !user.getJobTitle().isBlank()) {
            value.put("title", user.getJobTitle());
        }
        if (user.getEmployeeNo() != null && !user.getEmployeeNo().isBlank()) {
            value.put("employeeNumber", user.getEmployeeNo());
        }
        if (options.groupsAsOrgs() && !user.safeOrgExternalIds().isEmpty()) {
            List<Map<String, Object>> groups = new ArrayList<>();
            for (String orgExternalId : user.safeOrgExternalIds()) {
                groups.add(Map.of("value", orgExternalId));
            }
            value.put("groups", groups);
        }
        operations.add(Map.of("op", "replace", "value", value));

        Map<String, Object> patch = new LinkedHashMap<>();
        patch.put("schemas", new ArrayList<>(List.of(SCHEMA_PATCH_OP)));
        patch.put("Operations", operations);
        return patch;
    }

    private Map<String, Object> multiValue(String value, String type) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("value", value);
        item.put("type", type == null || type.isBlank() ? "work" : type);
        item.put("primary", true);
        return item;
    }

    private boolean isActive(String status) {
        return !"SUSPENDED".equalsIgnoreCase(status)
                && !"OFFBOARDED".equalsIgnoreCase(status)
                && !"LOCKED".equalsIgnoreCase(status);
    }

    // ============================== 鉴权头 ==============================

    private Map<String, String> readHeaders(SourceConfig cfg) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Accept", SCIM_JSON);
        applyAuth(cfg, headers);
        return headers;
    }

    private Map<String, String> writeHeaders(SourceConfig cfg) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Accept", SCIM_JSON);
        headers.put("Content-Type", SCIM_JSON);
        applyAuth(cfg, headers);
        return headers;
    }

    /** Bearer 令牌（已由 DataCryptoService 解密）优先，其次 HTTP Basic。凭据只进请求头，不落日志。 */
    private void applyAuth(SourceConfig cfg, Map<String, String> headers) {
        String token = cfg.str("bearerToken", cfg.str("accessToken", cfg.str("token")));
        if (token != null) {
            headers.put("Authorization", "Bearer " + token);
            return;
        }
        String username = cfg.str("username", cfg.str("user"));
        String password = cfg.str("password", cfg.str("bindPassword"));
        if (username != null && password != null) {
            String credential = username + ":" + password;
            headers.put("Authorization",
                    "Basic " + CodecUtils.base64Encode(credential.getBytes(StandardCharsets.UTF_8)));
            return;
        }
        throw ConnectorException.connectFailed("SCIM 身份源缺少 bearerToken（或 username/password）配置", null);
    }

    // ============================== 异常翻译 ==============================

    @Override
    protected ConnectorException translate(RestClientException e) {
        if (e instanceof RestClientResponseException response) {
            int status = response.getStatusCode().value();
            String detail = errorDetail(response.getResponseBodyAsString());
            String message = "SCIM 服务返回 " + status + (detail == null ? "" : ": " + detail);
            if (status == 401 || status == 403 || status == 404) {
                return ConnectorException.connectFailed(message, e);
            }
            return new ConnectorException(ErrorCode.EXTERNAL_SERVICE_ERROR, message, e);
        }
        return super.translate(e);
    }

    private String errorDetail(String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        try {
            Map<String, Object> parsed = JsonUtils.toMap(body);
            return ScimResponseParser.errorMessage(parsed);
        } catch (RuntimeException e) {
            return body.length() > 200 ? body.substring(0, 200) : body;
        }
    }

    private boolean isNotFound(ConnectorException e) {
        return e.getCause() instanceof RestClientResponseException response
                && response.getStatusCode().value() == 404;
    }

    // ============================== 公共工具 ==============================

    private String baseUrl(SourceConfig cfg) {
        String value = cfg.str("baseUrl", cfg.str("endpoint", cfg.str("apiUrl")));
        if (value == null) {
            throw ConnectorException.connectFailed("SCIM 身份源缺少 baseUrl 配置", null);
        }
        return value;
    }

    private String usersPath(SourceConfig cfg) {
        return normalizePath(cfg.str("usersPath", cfg.str("userPath", DEFAULT_USERS_PATH)), DEFAULT_USERS_PATH);
    }

    private String groupsPath(SourceConfig cfg) {
        return normalizePath(cfg.str("groupsPath", cfg.str("groupPath", DEFAULT_GROUPS_PATH)), DEFAULT_GROUPS_PATH);
    }

    private String normalizePath(String value, String defaultValue) {
        if (value == null || value.isBlank()) {
            return defaultValue;
        }
        String path = value.trim();
        if (!path.startsWith("/")) {
            path = "/" + path;
        }
        return trimTrailingSlash(path);
    }

    private int pageSize(SourceConfig cfg) {
        return clamp(cfg.intVal("pageSize", cfg.intVal("count", Integer.parseInt(DEFAULT_PAGE_SIZE))), 1, 1000);
    }

    private ScimResponseParser.Options options(SourceConfig cfg) {
        return new ScimResponseParser.Options(
                cfg.str("idAttribute", "externalId"),
                cfg.str("emailType", "work"),
                cfg.str("phoneType", "mobile"),
                cfg.boolVal("groupsAsOrgs", true));
    }

    private String escapeFilterValue(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private String encodePath(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private void putIfPresent(Map<String, Object> payload, String key, String value) {
        if (value != null && !value.isBlank()) {
            payload.put(key, value);
        }
    }

    private int clamp(int value, int min, int max) {
        return Math.min(Math.max(value, min), max);
    }
}
