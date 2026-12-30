package com.nexusiam.sync.scim;

import com.nexusiam.common.util.JsonUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * SCIM 批量端点 {@code POST /scim/v2/Bulk}（RFC 7644 §3.7）。
 *
 * <p><b>逐条执行、不原子</b>：本类刻意不加 {@code @Transactional}。每条子操作直接调用
 * {@link ScimUserService} / {@link ScimGroupService} 上原本就带 {@code @Transactional} 的方法，
 * 因此一条一个事务。规范明确要求批量结果里同时给出成功与失败（§3.7.2「operation-level errors」），
 * 若整批套一个事务，第一条失败会把已经写好的其余条一起回滚，客户端拿到的
 * {@code succeeded}/{@code failed} 即与实际不符。要回滚的是「一条」，不是「一批」。</p>
 *
 * <p><b>整体前置判定只有两类</b>，都在执行任何写入之前完成：</p>
 * <ol>
 *   <li>超限（条数 &gt; {@link ScimConstants#MAX_BULK_OPERATIONS} 或字节 &gt;
 *       {@link ScimConstants#MAX_BULK_PAYLOAD_BYTES}）→ 整批 413，绝不截断后继续。
 *       字节数取「声明的 Content-Length」与「实际序列化长度」中的较大者，
 *       因为前者由客户端自己写。</li>
 *   <li>权限（把批内出现过的操作类型汇总成权限集合）→ 缺一项就整批 403。
 *       一条越权的子操作不能只让它自己失败，否则该凭证可以先完成其余写入再收到权限拒绝。
 *       判定仍然复用 {@link ScimGuard#requirePermission(String)}，
 *       与单条端点共用同一道闸和同一个 {@code enforce-permissions} 开关。</li>
 * </ol>
 * 业务级失败（重名、目标不存在、报文值非法）才按条记进结果数组。</p>
 *
 * <p><b>租户同源</b>：整批只解析一次 {@code tenantId}（来自机器凭证本身），并把它原样传给每条子操作。
 * 批内不存在任何「按子操作切换租户」的入口，{@code bulkId} 的解析表也只在本次请求内存活，
 * 因此跨租户引用在结构上无法成立——被引用的 id 只可能来自同一租户同一批 newly created 的资源。</p>
 *
 * <p><b>{@code bulkId} 引用</b>：同批内 POST 创建出来的资源可被后续子操作引用，接受三种写法
 * （优先级从高到低）：{@code {token}} 占位符、{@code bulkId:token} 前缀、以及无前缀 token。
 * 无前缀 token 只在其值<b>不是</b>正整数时才生效——真实 id 全是正整数，
 * 否则 {@code "bulkId": "123"} 会把一条指向既有用户 123 的引用误改写。
 * 引用的目标创建失败时，引用它的子操作记为失败，绝不退回成「恰好存在的另一个 id」。</p>
 *
 * <p><b>{@code fail}</b>：规范允许客户端声明「一旦前序操作失败就不要继续」。
 * 这里如实执行：置为 true 后首个失败之后的子操作都不再执行，并各自记一条 400 错误说明未执行原因。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ScimBulkService {

    private static final String METHOD_GET = "GET";
    private static final String METHOD_POST = "POST";
    private static final String METHOD_PUT = "PUT";
    private static final String METHOD_PATCH = "PATCH";
    private static final String METHOD_DELETE = "DELETE";

    private static final Set<String> METHODS =
            Set.of(METHOD_GET, METHOD_POST, METHOD_PUT, METHOD_PATCH, METHOD_DELETE);

    /** {@link ScimGuard#parseId} 明确拒绝的前缀，这里当作显式引用语法先一步解开。 */
    private static final String BULK_ID_PREFIX = "bulkId:";
    private static final Pattern PLACEHOLDER = Pattern.compile("\\{([A-Za-z0-9._-]{1,128})}");
    /** 递归改写引用时的最大嵌套深度，防御恶意深层嵌套报文导致栈溢出。 */
    private static final int MAX_DEPTH = 32;

    private final ScimUserService userService;
    private final ScimGroupService groupService;
    private final ScimGuard guard;

    // ============================== 入口 ==============================

    /**
     * @param contentLength 请求体字节数，取自 servlet；分块传输时为 -1，此时改用序列化长度兜底
     */
    public Map<String, Object> bulk(long tenantId, Map<String, Object> payload, String operator,
                                    String locationBase, long contentLength) {
        List<Object> rawOperations = requireOperations(payload);
        requireWithinLimits(rawOperations.size(), contentLength, payload);

        List<BulkOperation> operations = new ArrayList<>(rawOperations.size());
        for (Object raw : rawOperations) {
            operations.add(parse(raw));
        }
        requirePermissions(operations);
        boolean failFast = Boolean.TRUE.equals(ScimGuard.asBoolean(payload.get("fail")));

        Map<String, Ref> created = new LinkedHashMap<>();
        Set<String> broken = new LinkedHashSet<>();
        List<Object> results = new ArrayList<>(operations.size());
        boolean halted = false;
        for (BulkOperation operation : operations) {
            if (halted) {
                results.add(errorEntry(operation, ScimException.badRequest(
                        "Not executed: an earlier bulk operation failed and \"fail\" was set")));
                continue;
            }
            try {
                resolveReferences(operation, created, broken);
                Outcome outcome = execute(tenantId, operation, operator, locationBase);
                if (operation.bulkId != null && outcome.id() != null) {
                    created.put(operation.bulkId, new Ref(plural(operation.resourceType), outcome.id()));
                }
                results.add(successEntry(operation, outcome, locationBase));
            } catch (ScimException e) {
                registerFailure(operation, broken);
                results.add(errorEntry(operation, e));
                halted = failFast;
            } catch (RuntimeException e) {
                log.warn("SCIM 批量子操作异常 [{} {} bulkId={}]", operation.method, operation.target(),
                        operation.bulkId, e);
                registerFailure(operation, broken);
                results.add(errorEntry(operation, ScimGuard.translate(e)));
                halted = failFast;
            }
        }

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("schemas", List.of(ScimConstants.MSG_BULK_RESPONSE));
        response.put("Operations", results);
        return response;
    }

    // ============================== 请求级校验 ==============================

    private static List<Object> requireOperations(Map<String, Object> payload) {
        Object raw = payload.containsKey("Operations") ? payload.get("Operations") : payload.get("operations");
        List<Object> list = ScimGuard.asList(raw);
        if (list == null) {
            throw ScimException.invalidSyntax("A BulkRequest must carry an \"Operations\" JSON array");
        }
        if (list.isEmpty()) {
            throw ScimException.invalidValue("A BulkRequest must contain at least one operation");
        }
        return list;
    }

    /** 超限整批拒绝：让客户端拆批重试，不静默丢弃超出部分。 */
    private static void requireWithinLimits(int count, long contentLength, Map<String, Object> payload) {
        if (count > ScimConstants.MAX_BULK_OPERATIONS) {
            throw ScimException.tooMany("This bulk request carries " + count + " operations, the limit is "
                    + ScimConstants.MAX_BULK_OPERATIONS);
        }
        /*
         * Content-Length 由客户端声明，只能当下界：伪造的头即可绕过字节上限。
         * 序列化长度才是实际要写进库的数据大小，两者取大者；相比 100 次数据库写入，
         * 多一次序列化的开销可忽略。
         */
        long serialized = JsonUtils.toJson(payload).getBytes(StandardCharsets.UTF_8).length;
        long size = Math.max(contentLength, serialized);
        if (size > ScimConstants.MAX_BULK_PAYLOAD_BYTES) {
            throw ScimException.tooMany("This bulk request is " + size + " bytes, the limit is "
                    + ScimConstants.MAX_BULK_PAYLOAD_BYTES);
        }
    }

    /** 批内出现过的权限点全部要求一遍；缺项即 403，此时还没有任何写入发生。 */
    private void requirePermissions(List<BulkOperation> operations) {
        Set<String> required = new LinkedHashSet<>();
        for (BulkOperation operation : operations) {
            required.add(permissionFor(operation));
        }
        for (String code : required) {
            guard.requirePermission(code);
        }
    }

    private static String permissionFor(BulkOperation operation) {
        boolean user = ScimConstants.RESOURCE_TYPE_USER.equals(operation.resourceType);
        return switch (operation.method) {
            case METHOD_GET -> user ? ScimConstants.PERM_USER_READ : ScimConstants.PERM_GROUP_READ;
            case METHOD_DELETE -> user ? ScimConstants.PERM_USER_DELETE : ScimConstants.PERM_GROUP_DELETE;
            default -> user ? ScimConstants.PERM_USER_WRITE : ScimConstants.PERM_GROUP_WRITE;
        };
    }

    // ============================== 单子操作解析 ==============================

    private BulkOperation parse(Object raw) {
        Map<String, Object> node = ScimGuard.asMap(raw);
        if (node == null) {
            throw ScimException.invalidSyntax("Each bulk operation must be a JSON object");
        }
        BulkOperation operation = new BulkOperation();
        operation.bulkId = ScimGuard.asString(node.get("bulkId"));
        String methodText = ScimGuard.asString(node.get("method"));
        if (methodText == null) {
            throw ScimException.invalidSyntax("Each bulk operation must carry a \"method\"");
        }
        operation.method = methodText.toUpperCase(Locale.ROOT);
        if (!METHODS.contains(operation.method)) {
            throw ScimException.invalidSyntax("Unsupported bulk method '" + methodText
                    + "', expected GET, POST, PUT, PATCH or DELETE");
        }
        operation.href = ScimGuard.asString(node.get("href"));
        operation.path = ScimGuard.asString(node.get("path"));
        operation.data = ScimGuard.asMap(node.get("data"));
        applyTarget(operation);
        return operation;
    }

    /** 把 {@code path} / {@code href} 拆成「资源类型 + id 文本」；无法解析属于报文语法错，整批返回 400。 */
    private static void applyTarget(BulkOperation operation) {
        String target = operation.href != null ? operation.href : operation.path;
        if (target == null) {
            throw ScimException.invalidPath("A bulk operation must carry a \"path\" or an \"href\"");
        }
        List<String> segments = segments(target);
        if (segments.isEmpty()) {
            throw ScimException.invalidPath("Cannot resolve a SCIM resource path from: " + target);
        }
        operation.resourceType = resourceType(segments.get(0), target);
        operation.idText = segments.size() > 1 ? segments.get(1) : null;
        if (segments.size() > 2) {
            throw ScimException.invalidPath("Bulk only addresses " + plural(operation.resourceType)
                    + " resources, not a sub-path: " + target);
        }
        if (METHOD_POST.equals(operation.method) && operation.idText != null) {
            throw ScimException.invalidPath("A bulk POST must target a collection, got: " + target);
        }
        if (!METHOD_POST.equals(operation.method) && operation.idText == null) {
            throw ScimException.invalidPath("A bulk " + operation.method + " must target one resource, got: " + target);
        }
    }

    /** 去掉绝对 URL 的前缀与查询串，只留路径段。 */
    private static List<String> segments(String target) {
        String value = target.trim();
        int base = value.indexOf(ScimConstants.BASE_PATH);
        if (base >= 0) {
            value = value.substring(base + ScimConstants.BASE_PATH.length());
        }
        for (String separator : new String[]{"?", "#"}) {
            int cut = value.indexOf(separator);
            if (cut >= 0) {
                value = value.substring(0, cut);
            }
        }
        List<String> segments = new ArrayList<>();
        for (String segment : value.split("/")) {
            if (!segment.isBlank()) {
                segments.add(segment.trim());
            }
        }
        return segments;
    }

    /** 容忍单复数与大小写（{@code /Users}、{@code /User} 都认），其他一律视为不支持的路径。 */
    private static String resourceType(String segment, String target) {
        String value = segment.toLowerCase(Locale.ROOT);
        if (value.startsWith("user")) {
            return ScimConstants.RESOURCE_TYPE_USER;
        }
        if (value.startsWith("group")) {
            return ScimConstants.RESOURCE_TYPE_GROUP;
        }
        throw ScimException.invalidPath("Bulk provisioning only addresses /Users and /Groups, got: " + target);
    }

    private static String plural(String resourceType) {
        return ScimConstants.RESOURCE_TYPE_GROUP.equals(resourceType) ? "Groups" : "Users";
    }

    // ============================== bulkId 引用解析 ==============================

    private void resolveReferences(BulkOperation operation, Map<String, Ref> created, Set<String> broken) {
        operation.data = castMap(substitute(operation.data, "", created, broken, 0));
        if (operation.idText != null) {
            // id 槽位：解出来的必须是纯主键，不能是 /scim/v2/Users/1 这种路径
            operation.idText = resolveToken(operation.idText, "id", created, broken);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> castMap(Object node) {
        return node == null ? null : (Map<String, Object>) node;
    }

    private Object substitute(Object node, String path, Map<String, Ref> created, Set<String> broken, int depth) {
        if (depth > MAX_DEPTH) {
            throw ScimException.invalidValue("The bulk request nests deeper than " + MAX_DEPTH + " levels");
        }
        Map<String, Object> map = ScimGuard.asMap(node);
        if (map != null) {
            Map<String, Object> copy = new LinkedHashMap<>(map.size());
            map.forEach((key, value) -> copy.put(key,
                    substitute(value, path.isEmpty() ? key : path + "." + key, created, broken, depth + 1)));
            return copy;
        }
        List<Object> list = ScimGuard.asList(node);
        if (list != null) {
            List<Object> copy = new ArrayList<>(list.size());
            for (Object item : list) {
                copy.add(substitute(item, path + "[]", created, broken, depth + 1));
            }
            return copy;
        }
        if (node instanceof String text) {
            return resolveToken(text, normalise(path), created, broken);
        }
        return node;
    }

    /** 值路径去掉下标并小写，用来判断当前字符串是否处在「引用型」槽位上。 */
    private static String normalise(String path) {
        return path.replace("[]", "").toLowerCase(Locale.ROOT);
    }

    /**
     * 引用型槽位：主键位、{@code href}/{@code path}，以及任何名为 {@code value} / {@code $ref} 的叶子。
     * 剩下的属性（{@code userName}、{@code externalId}、{@code displayName}……）即使字面量和某个
     * bulkId 一样也保持原值，不然客户端的普通数据会被误改写。
     */
    private static boolean isReferenceSlot(String normalisedPath) {
        // id 槽位同样是引用型槽位：部分客户端在 href 里直接写无前缀 bulkId
        return "id".equals(normalisedPath)
                || normalisedPath.endsWith("href") || normalisedPath.endsWith("path")
                || normalisedPath.endsWith(".value") || normalisedPath.endsWith(".$ref");
    }

    /**
     * 解开一个字符串里的 bulkId 引用。三种写法：{@code {token}} 占位符（可嵌在 URL 中间）、
     * {@code bulkId:token} 前缀、以及无前缀 token。无前缀 token 只在「不是正整数」时生效，
     * 因为正整数在本模型里必然是真实主键。
     *
     * @param normalisedPath 归一化后的属性路径；{@code id} 槽位返回主键，{@code $ref} / {@code href}
     *                       槽位返回完整的规范内路径
     */
    private static String resolveToken(String value, String normalisedPath, Map<String, Ref> created,
                                       Set<String> broken) {
        String text = value;
        Matcher matcher = PLACEHOLDER.matcher(text);
        if (matcher.find()) {
            StringBuilder builder = new StringBuilder();
            matcher.reset();
            while (matcher.find()) {
                String token = matcher.group(1);
                Ref ref = created.get(token);
                if (ref == null) {
                    throw unresolved(token, broken);
                }
                matcher.appendReplacement(builder, Matcher.quoteReplacement(ref.id()));
            }
            matcher.appendTail(builder);
            text = builder.toString();
        }
        if (text.startsWith(BULK_ID_PREFIX)) {
            String token = text.substring(BULK_ID_PREFIX.length());
            Ref ref = created.get(token);
            if (ref == null) {
                throw unresolved(token, broken);
            }
            return asRefOrId(ref, normalisedPath);
        }
        if (isReferenceSlot(normalisedPath) && !isPositiveNumber(text)) {
            Ref ref = created.get(text);
            if (ref != null) {
                return asRefOrId(ref, normalisedPath);
            }
            if (broken.contains(text)) {
                throw unresolved(text, broken);
            }
        }
        return text;
    }

    /** id 槽位要的是主键本身，引用型槽位（{@code $ref} / {@code href} / {@code path}）要的是规范内路径。 */
    private static String asRefOrId(Ref ref, String normalisedPath) {
        return "id".equals(normalisedPath) || normalisedPath.endsWith(".value")
                ? ref.id() : ScimConstants.BASE_PATH + "/" + ref.plural() + "/" + ref.id();
    }

    private static ScimException unresolved(String token, Set<String> broken) {
        String reason = broken.contains(token)
                ? "the referenced operation failed within this bulk request"
                : "no earlier operation in this request created that bulkId";
        return ScimException.invalidValue("Unresolved bulkId reference '" + token + "': " + reason);
    }

    private static boolean isPositiveNumber(String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        try {
            return Long.parseLong(value) > 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    // ============================== 单子操作执行 ==============================

    private Outcome execute(long tenantId, BulkOperation operation, String operator, String locationBase) {
        boolean user = ScimConstants.RESOURCE_TYPE_USER.equals(operation.resourceType);
        switch (operation.method) {
            case METHOD_POST -> {
                Map<String, Object> data = requireData(operation);
                Map<String, Object> body = user
                        ? userService.create(tenantId, data, operator, locationBase)
                        : groupService.create(tenantId, data, locationBase);
                return new Outcome(201, ScimGuard.asString(body.get("id")), operation.resourceType, body);
            }
            case METHOD_PUT -> {
                Map<String, Object> data = requireData(operation);
                long id = guard.parseId(operation.idText, operation.resourceType);
                Map<String, Object> body = user
                        ? userService.put(tenantId, id, data, operator, locationBase)
                        : groupService.put(tenantId, id, data, locationBase);
                return new Outcome(200, String.valueOf(id), operation.resourceType, body);
            }
            case METHOD_PATCH -> {
                List<Object> patchOperations = requirePatchOperations(operation);
                long id = guard.parseId(operation.idText, operation.resourceType);
                Map<String, Object> body = user
                        ? userService.patch(tenantId, id, patchOperations, operator, locationBase)
                        : groupService.patch(tenantId, id, patchOperations, locationBase);
                return new Outcome(200, String.valueOf(id), operation.resourceType, body);
            }
            case METHOD_DELETE -> {
                long id = guard.parseId(operation.idText, operation.resourceType);
                if (user) {
                    userService.delete(tenantId, id, operator);
                } else {
                    groupService.delete(tenantId, id);
                }
                return new Outcome(204, String.valueOf(id), operation.resourceType, null);
            }
            default -> {
                long id = guard.parseId(operation.idText, operation.resourceType);
                Map<String, Object> body = user
                        ? userService.get(tenantId, id, ScimProjection.none(), locationBase)
                        : groupService.get(tenantId, id, ScimProjection.none(), locationBase);
                return new Outcome(200, String.valueOf(id), operation.resourceType, body);
            }
        }
    }

    private static Map<String, Object> requireData(BulkOperation operation) {
        if (operation.data == null) {
            throw ScimException.invalidValue("A bulk " + operation.method + " must carry a \"data\" object");
        }
        return operation.data;
    }

    /** PATCH 的 {@code data} 是一条完整的 PatchOp 报文，取其 {@code Operations} 数组。 */
    private static List<Object> requirePatchOperations(BulkOperation operation) {
        if (operation.data == null) {
            throw ScimException.invalidValue("A bulk PATCH must carry a PatchOp \"data\" object");
        }
        Object raw = operation.data.containsKey("Operations")
                ? operation.data.get("Operations") : operation.data.get("operations");
        List<Object> list = ScimGuard.asList(raw);
        if (list == null) {
            throw ScimException.invalidSyntax("A bulk PATCH \"data\" must carry an \"Operations\" JSON array");
        }
        return list;
    }

    // ============================== 结果条目 ==============================

    private static Map<String, Object> successEntry(BulkOperation operation, Outcome outcome, String locationBase) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("method", operation.method);
        if (operation.bulkId != null) {
            entry.put("bulkId", operation.bulkId);
        }
        echoTarget(operation, entry);
        entry.put("status", String.valueOf(outcome.status()));
        String location = locationOf(outcome.response(), outcome, locationBase);
        if (location != null) {
            entry.put("location", location);
        }
        // id 只在创建时有意义：客户端要靠它把 bulkId 换成真实主键（RFC 7644 §3.7 表 7）
        if (METHOD_POST.equals(operation.method) && outcome.id() != null) {
            entry.put("id", outcome.id());
        }
        if (outcome.response() != null) {
            entry.put("response", outcome.response());
        }
        return entry;
    }

    private static Map<String, Object> errorEntry(BulkOperation operation, ScimException e) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("method", operation.method);
        if (operation.bulkId != null) {
            entry.put("bulkId", operation.bulkId);
        }
        echoTarget(operation, entry);
        entry.put("status", String.valueOf(e.getStatus()));
        entry.put("response", ScimResponses.error(e.getStatus(), e.getScimType(), e.getMessage()));
        return entry;
    }

    /** 原样回显客户端发来的定位字段，便于客户端把结果条目对回自己的请求。 */
    private static void echoTarget(BulkOperation operation, Map<String, Object> entry) {
        if (operation.href != null) {
            entry.put("href", operation.href);
        } else if (operation.path != null) {
            entry.put("path", operation.path);
        }
    }

    /** 优先用资源文档里的 {@code meta.location}（服务层已按 locationBase 拼好），没有再自己拼。 */
    private static String locationOf(Map<String, Object> body, Outcome outcome, String locationBase) {
        Map<String, Object> meta = ScimGuard.asMap(body == null ? null : body.get("meta"));
        String advertised = meta == null ? null : ScimGuard.asString(meta.get("location"));
        if (advertised != null) {
            return advertised;
        }
        if (outcome.id() == null) {
            return null;
        }
        String suffix = ScimConstants.BASE_PATH + "/" + plural(outcome.resourceType()) + "/" + outcome.id();
        return locationBase == null || locationBase.isBlank() ? suffix : locationBase + suffix;
    }

    private static void registerFailure(BulkOperation operation, Set<String> broken) {
        if (operation.bulkId != null) {
            broken.add(operation.bulkId);
        }
    }

    // ============================== 值对象 ==============================

    /** 一条已解析的批量子操作；{@code data} 与 {@code idText} 会在执行前被引用解析改写。 */
    private static final class BulkOperation {
        private String method;
        private String bulkId;
        private String path;
        private String href;
        private String resourceType;
        private String idText;
        private Map<String, Object> data;

        /** 仅供日志使用的定位文本。 */
        private String target() {
            String located = href != null ? href : path;
            return located == null ? "(no target)" : located;
        }
    }

    /** 本次请求内创建出来的资源，供后续子操作引用。 */
    private record Ref(String plural, String id) {
    }

    private record Outcome(int status, String id, String resourceType, Map<String, Object> response) {
    }
}
