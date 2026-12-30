package com.nexusiam.sync.scim;

import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * SCIM 2.0 服务端点（RFC 7644），基础路径 {@code /scim/v2}。
 *
 * <p>与项目其余接口不同，这里<b>不返回 {@code R<T>} 信封</b>：响应体是原生 SCIM JSON，并携带真实
 * HTTP 状态码（创建 201、读取/更新 200、删除 204、错误 4xx/5xx + {@code Error} 文档）。调用方是
 * 第三方 IdP 的预配客户端，它们不认识 200 上的业务信封。</p>
 *
 * <p>{@code /scim/v2/**} 落在 {@code SecurityConfig.MACHINE_PATHS} 的无状态机器链上，已由
 * {@code X-Api-Key} / {@code Bearer} 完成认证且豁免 CSRF。认证只回答「凭证有效」，不回答
 * 「这把凭证能做什么」，所以每个资源端点还要过两道闸：租户解析
 * （{@link ScimGuard#requireTenantId()}）与按操作的权限校验
 * （{@link ScimGuard#requirePermission(String)}，复用 {@code BuiltInCatalog} 已有的
 * {@code user:*} / {@code group:*} 权限点，可用 {@code nexusiam.scim.enforce-permissions} 关闭）。
 * 服务发现端点（{@code /Schemas}、{@code /Schemas/{id}}、{@code /ResourceTypes}、
 * {@code /ResourceTypes/{id}}、{@code /ServiceProviderConfig}）
 * 只要求认证：RFC 7644 的能力协商不划分权限，客户端配置向导先探测再读写，
 * 锁上发现端点会让客户端无法判断该发什么报文。所有写入都下沉到
 * {@link ScimUserService} / {@link ScimGroupService}，经既有身份服务落库以保留审计与事件。</p>
 *
 * <p>唯一的例外是 {@code POST /Bulk}：一条 HTTP 请求里包着 N 条写入，所以不能因为「整批只有一次请求」
 * 就只做一次权限判定。{@link ScimBulkService} 先把批内出现过的操作类型汇总成权限集合，
 * 在执行任何写入之前逐项 {@code requirePermission}；缺一项就整批 403，而不是让那一条自己失败，
 * 否则越权凭证仍能完成其余写入。</p>
 */
@Slf4j
@RestController
@RequestMapping(ScimConstants.BASE_PATH)
@RequiredArgsConstructor
public class ScimRestController {

    private static final MediaType SCIM_JSON = MediaType.valueOf(ScimConstants.CONTENT_TYPE_SCIM);

    private final ScimUserService userService;
    private final ScimGroupService groupService;
    private final ScimBulkService bulkService;
    private final ScimGuard guard;

    // ============================== /Users ==============================

    @GetMapping("/Users")
    public ResponseEntity<Map<String, Object>> listUsers(
            @RequestParam(required = false) String filter,
            @RequestParam(required = false) String startIndex,
            @RequestParam(required = false) String count,
            @RequestParam(required = false) String attributes,
            @RequestParam(required = false) String excludedAttributes,
            @RequestParam(required = false) String sortBy,
            @RequestParam(required = false) String sortOrder,
            HttpServletRequest request) {
        long tenantId = guard.requireTenantId();
        guard.requirePermission(ScimConstants.PERM_USER_READ);
        ScimFilter parsed = ScimFilterParser.parseFilter(filter);
        ScimProjection.Options options = ScimProjection.parse(attributes, excludedAttributes);
        Map<String, Object> body = userService.list(tenantId, parsed, parseStartIndex(startIndex), parseCount(count),
                sortBy, sortOrder, options, locationBase(request));
        return ok(body);
    }

    @PostMapping("/Users")
    public ResponseEntity<Map<String, Object>> createUser(@RequestBody(required = false) Map<String, Object> payload,
                                                          HttpServletRequest request) {
        long tenantId = guard.requireTenantId();
        guard.requirePermission(ScimConstants.PERM_USER_WRITE);
        Map<String, Object> body = userService.create(tenantId, requireBody(payload), guard.actorName(),
                locationBase(request));
        return created(body);
    }

    @GetMapping("/Users/{id}")
    public ResponseEntity<Map<String, Object>> getUser(@PathVariable String id,
                                                       @RequestParam(required = false) String attributes,
                                                       @RequestParam(required = false) String excludedAttributes,
                                                       HttpServletRequest request) {
        long tenantId = guard.requireTenantId();
        guard.requirePermission(ScimConstants.PERM_USER_READ);
        long userId = guard.parseId(id, ScimConstants.RESOURCE_TYPE_USER);
        ScimProjection.Options options = ScimProjection.parse(attributes, excludedAttributes);
        return ok(userService.get(tenantId, userId, options, locationBase(request)));
    }

    @PutMapping("/Users/{id}")
    public ResponseEntity<Map<String, Object>> replaceUser(@PathVariable String id,
                                                           @RequestBody(required = false) Map<String, Object> payload,
                                                           HttpServletRequest request) {
        long tenantId = guard.requireTenantId();
        guard.requirePermission(ScimConstants.PERM_USER_WRITE);
        long userId = guard.parseId(id, ScimConstants.RESOURCE_TYPE_USER);
        return ok(userService.put(tenantId, userId, requireBody(payload), guard.actorName(), locationBase(request)));
    }

    @PatchMapping("/Users/{id}")
    public ResponseEntity<Map<String, Object>> patchUser(@PathVariable String id,
                                                         @RequestBody(required = false) Map<String, Object> payload,
                                                         HttpServletRequest request) {
        long tenantId = guard.requireTenantId();
        guard.requirePermission(ScimConstants.PERM_USER_WRITE);
        long userId = guard.parseId(id, ScimConstants.RESOURCE_TYPE_USER);
        return ok(userService.patch(tenantId, userId, operations(payload), guard.actorName(), locationBase(request)));
    }

    @DeleteMapping("/Users/{id}")
    public ResponseEntity<Void> deleteUser(@PathVariable String id) {
        long tenantId = guard.requireTenantId();
        guard.requirePermission(ScimConstants.PERM_USER_DELETE);
        long userId = guard.parseId(id, ScimConstants.RESOURCE_TYPE_USER);
        userService.delete(tenantId, userId, guard.actorName());
        return noContent();
    }

    // ============================== /Groups ==============================

    @GetMapping("/Groups")
    public ResponseEntity<Map<String, Object>> listGroups(
            @RequestParam(required = false) String filter,
            @RequestParam(required = false) String startIndex,
            @RequestParam(required = false) String count,
            @RequestParam(required = false) String attributes,
            @RequestParam(required = false) String excludedAttributes,
            @RequestParam(required = false) String sortBy,
            @RequestParam(required = false) String sortOrder,
            HttpServletRequest request) {
        long tenantId = guard.requireTenantId();
        guard.requirePermission(ScimConstants.PERM_GROUP_READ);
        ScimFilter parsed = ScimFilterParser.parseFilter(filter);
        ScimProjection.Options options = ScimProjection.parse(attributes, excludedAttributes);
        return ok(groupService.list(tenantId, parsed, parseStartIndex(startIndex), parseCount(count),
                sortBy, sortOrder, options, locationBase(request)));
    }

    @PostMapping("/Groups")
    public ResponseEntity<Map<String, Object>> createGroup(@RequestBody(required = false) Map<String, Object> payload,
                                                           HttpServletRequest request) {
        long tenantId = guard.requireTenantId();
        guard.requirePermission(ScimConstants.PERM_GROUP_WRITE);
        return created(groupService.create(tenantId, requireBody(payload), locationBase(request)));
    }

    @GetMapping("/Groups/{id}")
    public ResponseEntity<Map<String, Object>> getGroup(@PathVariable String id,
                                                        @RequestParam(required = false) String attributes,
                                                        @RequestParam(required = false) String excludedAttributes,
                                                        HttpServletRequest request) {
        long tenantId = guard.requireTenantId();
        guard.requirePermission(ScimConstants.PERM_GROUP_READ);
        long groupId = guard.parseId(id, ScimConstants.RESOURCE_TYPE_GROUP);
        ScimProjection.Options options = ScimProjection.parse(attributes, excludedAttributes);
        return ok(groupService.get(tenantId, groupId, options, locationBase(request)));
    }

    @PutMapping("/Groups/{id}")
    public ResponseEntity<Map<String, Object>> replaceGroup(@PathVariable String id,
                                                            @RequestBody(required = false) Map<String, Object> payload,
                                                            HttpServletRequest request) {
        long tenantId = guard.requireTenantId();
        guard.requirePermission(ScimConstants.PERM_GROUP_WRITE);
        long groupId = guard.parseId(id, ScimConstants.RESOURCE_TYPE_GROUP);
        return ok(groupService.put(tenantId, groupId, requireBody(payload), locationBase(request)));
    }

    @PatchMapping("/Groups/{id}")
    public ResponseEntity<Map<String, Object>> patchGroup(@PathVariable String id,
                                                          @RequestBody(required = false) Map<String, Object> payload,
                                                          HttpServletRequest request) {
        long tenantId = guard.requireTenantId();
        guard.requirePermission(ScimConstants.PERM_GROUP_WRITE);
        long groupId = guard.parseId(id, ScimConstants.RESOURCE_TYPE_GROUP);
        return ok(groupService.patch(tenantId, groupId, operations(payload), locationBase(request)));
    }

    @DeleteMapping("/Groups/{id}")
    public ResponseEntity<Void> deleteGroup(@PathVariable String id) {
        long tenantId = guard.requireTenantId();
        guard.requirePermission(ScimConstants.PERM_GROUP_DELETE);
        long groupId = guard.parseId(id, ScimConstants.RESOURCE_TYPE_GROUP);
        groupService.delete(tenantId, groupId);
        return noContent();
    }

    // ============================== /Bulk ==============================

    /**
     * 批量端点（RFC 7644 §3.7）。租户只在这里解析一次，批内每条子操作共用同一个
     * {@code tenantId}；权限与超限的判定在 {@link ScimBulkService} 里于任何写入发生之前整体完成。
     *
     * <p>响应恒为 200（除整批被拒），逐条结果同时包含成功与失败条目，这是批量协议的定义，
     * 不表示错误被忽略。</p>
     */
    @PostMapping("/Bulk")
    public ResponseEntity<Map<String, Object>> bulk(@RequestBody(required = false) Map<String, Object> payload,
                                                   HttpServletRequest request) {
        long tenantId = guard.requireTenantId();
        Map<String, Object> body = bulkService.bulk(tenantId, requireBody(payload), guard.actorName(),
                locationBase(request), request.getContentLengthLong());
        return ok(body);
    }

    // ============================== 服务发现 ==============================
    // 只要求机器凭证有效，不叠加 requirePermission：能力协商是客户端配置向导的第一步，
    // 锁上它会让客户端连该发什么报文都判断不了（详见类注释）。

    @GetMapping("/Schemas")
    public ResponseEntity<Map<String, Object>> schemas() {
        guard.requireTenantId();
        return ok(ScimDiscovery.schemas());
    }

    /**
     * 单个 Schema（RFC 7644 §4.2）。{@code /Schemas} 列表里每条记录的 {@code meta.location}
     * 就指向这里，按规范实现的客户端会照着链接来取；缺这个端点时广告出去的地址
     * 会落到 {@code /**} 兜底变成 404。
     */
    @GetMapping("/Schemas/{id}")
    public ResponseEntity<Map<String, Object>> schema(@PathVariable String id) {
        guard.requireTenantId();
        Map<String, Object> schema = ScimDiscovery.schema(id);
        if (schema == null) {
            // RFC 7644 §3.12 没有为 404 定义 scimType，ScimResponses 在 scimType 为空时不输出该键
            throw ScimException.notFound("Schema " + id + " not found");
        }
        return ok(schema);
    }

    @GetMapping("/ResourceTypes")
    public ResponseEntity<Map<String, Object>> resourceTypes() {
        guard.requireTenantId();
        return ok(ScimDiscovery.resourceTypes());
    }

    /** 单个 ResourceType（RFC 7644 §4.3），同样由列表响应的 {@code meta.location} 广告。 */
    @GetMapping("/ResourceTypes/{id}")
    public ResponseEntity<Map<String, Object>> resourceType(@PathVariable String id) {
        guard.requireTenantId();
        Map<String, Object> resourceType = ScimDiscovery.resourceType(id);
        if (resourceType == null) {
            throw ScimException.notFound("ResourceType " + id + " not found");
        }
        return ok(resourceType);
    }

    @GetMapping("/ServiceProviderConfig")
    public ResponseEntity<Map<String, Object>> serviceProviderConfig() {
        guard.requireTenantId();
        return ok(ScimDiscovery.serviceProviderConfig());
    }

    // ============================== 兜底 ==============================

    /**
     * {@code /scim/v2} 下没有匹配到任何端点时的兜底。
     *
     * <p>不加这个的话，打错的 SCIM URL 会落到 {@code GlobalExceptionHandler} 的
     * {@code NoResourceFoundException} 分支：按项目约定输出 {@code R<T>} 信封、HTTP 状态是 200。
     * 对 SCIM 客户端来说「资源不存在却回 200」等同于操作成功，预配日志会记成已完成且不再重试，
     * 数据静默丢失。这里按 RFC 7644 §3.12 回真正的 404 与 Error 文档。</p>
     *
     * <p>{@code /**} 不会抢掉上面的端点：Spring 的 pattern comparator 按特异性排序，
     * 字面量与 {@code {id}} 模板都优先于纯通配。</p>
     */
    @RequestMapping("/**")
    public ResponseEntity<Map<String, Object>> unmatched(HttpServletRequest request) {
        log.debug("SCIM 路径未匹配: {} {}", request.getMethod(), request.getRequestURI());
        throw ScimException.notFound("No SCIM endpoint matches " + request.getMethod()
                + " " + request.getRequestURI());
    }

    // ============================== 报文与参数小工具 ==============================

    private ResponseEntity<Map<String, Object>> ok(Map<String, Object> body) {
        return ResponseEntity.ok().contentType(SCIM_JSON).body(body);
    }

    private ResponseEntity<Map<String, Object>> created(Map<String, Object> body) {
        ResponseEntity.BodyBuilder builder = ResponseEntity.status(HttpStatus.CREATED).contentType(SCIM_JSON);
        String location = locationOf(body);
        if (location != null) {
            builder.header(HttpHeaders.LOCATION, location);
        }
        return builder.body(body);
    }

    private ResponseEntity<Void> noContent() {
        return ResponseEntity.noContent().build();
    }

    private static String locationOf(Map<String, Object> body) {
        Map<String, Object> meta = ScimGuard.asMap(body.get("meta"));
        return meta == null ? null : ScimGuard.asString(meta.get("location"));
    }

    private static Map<String, Object> requireBody(Map<String, Object> payload) {
        if (payload == null) {
            throw ScimException.badRequest("A JSON request body is required");
        }
        return payload;
    }

    /** PATCH 报文的 {@code Operations} 数组，兼容个别客户端的小写写法。 */
    private static List<Object> operations(Map<String, Object> payload) {
        if (payload == null) {
            throw ScimException.badRequest("A PatchOp request must carry a body");
        }
        Object raw = payload.containsKey("Operations") ? payload.get("Operations") : payload.get("operations");
        List<Object> list = ScimGuard.asList(raw);
        if (list == null) {
            throw ScimException.badRequest("'Operations' must be a JSON array");
        }
        return list;
    }

    private static int parseStartIndex(String raw) {
        if (raw == null || raw.isBlank()) {
            return 1;
        }
        try {
            return Math.max(1, Integer.parseInt(raw.trim()));
        } catch (NumberFormatException e) {
            throw ScimException.invalidValue("startIndex must be a positive integer, got: " + raw);
        }
    }

    /** {@code count} 超过服务端上限时按上限截断（RFC 7644 §3.4.2.4），响应里的 itemsPerPage 反映真实条数。 */
    private int parseCount(String raw) {
        int max = guard.maxResults();
        if (raw == null || raw.isBlank()) {
            return Math.min(ScimConstants.DEFAULT_PAGE_SIZE, max);
        }
        try {
            int value = Integer.parseInt(raw.trim());
            if (value < 0) {
                return 0;
            }
            return Math.min(value, max);
        } catch (NumberFormatException e) {
            throw ScimException.invalidValue("count must be a non-negative integer, got: " + raw);
        }
    }

    /** 组装 {@code meta.location} 与 {@code $ref} 的绝对前缀；无请求上下文时退回相对路径。 */
    private static String locationBase(HttpServletRequest request) {
        if (request == null) {
            return null;
        }
        String scheme = request.getScheme();
        int port = request.getServerPort();
        boolean defaultPort = ("http".equals(scheme) && port == 80) || ("https".equals(scheme) && port == 443);
        StringBuilder base = new StringBuilder(scheme).append("://").append(request.getServerName());
        if (!defaultPort) {
            base.append(':').append(port);
        }
        base.append(request.getContextPath());
        return base.toString();
    }

    // ============================== 错误渲染 ==============================

    /** SCIM 异常直接按协议状态码与 {@code scimType} 渲染成 {@code Error} 文档。 */
    @ExceptionHandler(ScimException.class)
    public ResponseEntity<Map<String, Object>> handleScim(ScimException e) {
        return error(e.getStatus(), e.getScimType(), e.getMessage());
    }

    /** 请求体不是合法 JSON：属于客户端语法错误，回 400 invalidSyntax 而不是 500。 */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> handleUnreadable(HttpMessageNotReadableException e) {
        log.debug("SCIM 请求体解析失败: {}", e.getMessage());
        return error(400, ScimConstants.TYPE_INVALID_SYNTAX, "The request body could not be parsed as JSON");
    }

    /** 其余异常（含身份层 {@code BizException}）统一经 {@link ScimGuard#translate} 翻译成 SCIM 错误。 */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> handleOther(Exception e) {
        ScimException translated = ScimGuard.translate(e);
        return error(translated.getStatus(), translated.getScimType(), translated.getMessage());
    }

    private static ResponseEntity<Map<String, Object>> error(int status, String scimType, String detail) {
        HttpStatus resolved = HttpStatus.resolve(status);
        HttpStatus httpStatus = resolved == null ? HttpStatus.INTERNAL_SERVER_ERROR : resolved;
        return ResponseEntity.status(httpStatus)
                .contentType(SCIM_JSON)
                .body(ScimResponses.error(httpStatus.value(), scimType, detail));
    }
}
