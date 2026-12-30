package com.nexusiam.sync.connector;

import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.security.NoRedirectClientHttpRequestFactory;
import com.nexusiam.sync.outbound.OutboundObject;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * HTTP 类连接器的公共基座：RestClient 构建、JSON 读写、统一异常包装。
 *
 * <p>钉钉 / 企业微信把 access_token 放在 query 上，异常消息里会带上完整 URL，
 * 因此所有对外暴露的错误文本都经过 {@link #safeMessage} 脱敏。</p>
 *
 * <p>每一个 {@link #restClient} 都先过 {@link SyncEndpointGuard}：{@code baseUrl} 是租户管理员填的，
 * 服务端随后就拿着它主动出站，不拦一下就是一个 SSRF 原语。内置厂商的固定域名（钉钉/飞书/企微
 * 不填时的默认值）按主机名免检，所以这道闸不影响正常的厂商侧同步。</p>
 *
 * <p>闸门管的不止入口那一个 URL：传输层换成 {@link OutboundRedirectRequestFactory}，
 * 由本类跟随重定向并且<b>每一跳重跑一次守卫</b>。留着 JDK 的自动跳转时，一个配成公网地址的
 * {@code baseUrl} 只要被对方 302 到 {@code 169.254.169.254}，前面那道闸就不生效。</p>
 */
@Slf4j
public abstract class HttpConnectorSupport implements IdentitySourceConnector {

    protected static final ParameterizedTypeReference<Map<String, Object>> MAP_TYPE =
            new ParameterizedTypeReference<>() {
            };

    private static final Pattern TOKEN_IN_URL = Pattern.compile(
            "(?i)(access_token|token|appsecret|corpsecret|secret|app_secret|api[_-]?key|authorization)=[^&\\s]*");

    /**
     * 出站目标是否允许落在私网（{@code nexusiam.identity-source.allow-private-endpoints}，默认 true）。
     *
     * <p>字段初始值不是多余的：单测里直接 {@code new} 连接器时 Spring 不会注入，
     * 而 {@code boolean} 的语言默认值恰好是 {@code false}（最严那一档），
     * 于是测试环境里的连接器会无明确原因地拒绝内网目标 —— 一个只靠反射赋值生效的字段不该承担默认值。</p>
     */
    @Value("${nexusiam.identity-source.allow-private-endpoints:true}")
    private boolean allowPrivateEndpoints = true;

    protected RestClient restClient(SourceConfig cfg, String baseUrl) {
        return restClient(cfg, baseUrl, "baseUrl");
    }

    /**
     * 构建一次调用用的客户端。
     *
     * @param label 出现在拒绝理由里的字段名：SCIM/厂商代理是 {@code baseUrl}，
     *              CSV 的下载走 {@code fileUrl}——两个都是租户管理员能填的输入，
     *              只是配置项的名字不同，报错里必须点出正确的那个
     */
    protected RestClient restClient(SourceConfig cfg, String baseUrl, String label) {
        guardEndpoint(baseUrl, label);
        NoRedirectClientHttpRequestFactory factory = new NoRedirectClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofMillis(Math.min(cfg.intVal("connectTimeoutMs", 10000), 30000)));
        factory.setReadTimeout(Duration.ofMillis(Math.min(cfg.intVal("readTimeoutMs", 30000), 300000)));
        // 请求体必须先缓冲住，重定向时才能原样重放到下一跳（307/308 要求带着同一个 body）
        factory.setOutputStreaming(false);
        ClientHttpRequestFactory transport = new OutboundRedirectRequestFactory(factory,
                url -> guardEndpoint(url, label));
        RestClient.Builder builder = RestClient.builder().requestFactory(transport);
        if (baseUrl != null && !baseUrl.isBlank()) {
            builder.baseUrl(trimTrailingSlash(baseUrl.trim()));
        }
        return builder.build();
    }

    protected URI uri(String baseUrl, String path, Map<String, Object> query) {
        String root = baseUrl == null || baseUrl.isBlank() ? "" : trimTrailingSlash(baseUrl.trim());
        UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(root + (path == null ? "" : path));
        if (query != null) {
            query.forEach((key, value) -> {
                if (value != null && !String.valueOf(value).isBlank()) {
                    builder.queryParam(key, value);
                }
            });
        }
        return builder.build().encode().toUri();
    }

    protected Map<String, Object> getJson(RestClient client, URI target, Map<String, String> headers) {
        try {
            Map<String, Object> body = client.get()
                    .uri(target)
                    .accept(MediaType.APPLICATION_JSON)
                    .headers(h -> applyHeaders(h, headers))
                    .retrieve()
                    .body(MAP_TYPE);
            return body == null ? new LinkedHashMap<>() : body;
        } catch (RestClientException e) {
            throw translate(e);
        }
    }

    protected Map<String, Object> postJson(RestClient client, URI target, Object payload, Map<String, String> headers) {
        try {
            Map<String, Object> body = client.post()
                    .uri(target)
                    .contentType(MediaType.APPLICATION_JSON)
                    .accept(MediaType.APPLICATION_JSON)
                    .headers(h -> applyHeaders(h, headers))
                    .body(payload == null ? Map.of() : payload)
                    .retrieve()
                    .body(MAP_TYPE);
            return body == null ? new LinkedHashMap<>() : body;
        } catch (RestClientException e) {
            throw translate(e);
        }
    }

    protected Map<String, Object> sendJson(RestClient client, HttpMethod method,
                                           URI target, Object payload, Map<String, String> headers) {
        try {
            RestClient.RequestBodySpec spec = client.method(method)
                    .uri(target)
                    .contentType(MediaType.APPLICATION_JSON)
                    .accept(MediaType.APPLICATION_JSON)
                    .headers(h -> applyHeaders(h, headers));
            RestClient.RequestHeadersSpec<?> ready = payload == null ? spec : spec.body(payload);
            Map<String, Object> body = ready.retrieve().body(MAP_TYPE);
            return body == null ? new LinkedHashMap<>() : body;
        } catch (RestClientException e) {
            throw translate(e);
        }
    }

    protected void sendNoContent(RestClient client, HttpMethod method, URI target, Map<String, String> headers) {
        try {
            client.method(method)
                    .uri(target)
                    .headers(h -> applyHeaders(h, headers))
                    .retrieve()
                    .toBodilessEntity();
        } catch (RestClientException e) {
            throw translate(e);
        }
    }

    private void applyHeaders(HttpHeaders target, Map<String, String> headers) {
        if (headers == null) {
            return;
        }
        headers.forEach((key, value) -> {
            if (key != null && value != null) {
                target.set(key, value);
            }
        });
    }

    /**
     * 出站地址闸：不允许时抛 {@link ConnectorException}（fatal，整轮同步中止）。
     *
     * <p>放在建客户端时而不是发请求时，是为了让拒绝原因比异常更明确：
     * 「解析到环回地址」比「无法访问外部服务」更能直接表明配置的目标地址有误。</p>
     *
     * <p>同一个方法也被 {@link OutboundRedirectRequestFactory} 当成每一跳的回调：入口与跳转目标
     * 过的是同一道闸，不存在「只校验第一个 URL」这种判定。</p>
     */
    protected void guardEndpoint(String url, String label) {
        SyncEndpointGuard.assertAllowed(url, allowPrivateEndpoints, label);
    }

    protected ConnectorException translate(RestClientException e) {
        if (e instanceof ResourceAccessException) {
            return ConnectorException.connectFailed("无法访问外部服务: " + safeMessage(e), e);
        }
        if (e instanceof RestClientResponseException response) {
            return new ConnectorException(ErrorCode.EXTERNAL_SERVICE_ERROR,
                    "外部服务返回 " + response.getStatusCode().value() + ": " + safeMessage(e), e);
        }
        return new ConnectorException(ErrorCode.EXTERNAL_SERVICE_ERROR, "外部服务调用失败: " + safeMessage(e), e);
    }

    /** 移除异常文本里可能出现的令牌 / 密钥 query 参数。 */
    public static String safeMessage(Throwable throwable) {
        if (throwable == null) {
            return "unknown";
        }
        String message = throwable.getMessage() == null
                ? throwable.getClass().getSimpleName()
                : throwable.getMessage();
        return TOKEN_IN_URL.matcher(message).replaceAll("$1=***");
    }

    // ============================== 组织出站推送编排 ==============================

    /**
     * 一条组织在目标系统里的下发动作，由 {@link #pushOrgsInTreeOrder} 按父先子后的顺序逐条回调。
     */
    protected interface OrgPushAction {
        /**
         * @param org        装配好的组织载荷（字段名取自 {@code OutboundFields.ORG} 词表）
         * @param createdIds 本批次内已经落地过的组织：{@code code -> 目标系统部门标识}。
         *                   同批次新建的父部门在这里能被子部门查到，跨批次则查不到（见 {@link #pushOrgsInTreeOrder}）。
         * @return 本条组织在目标系统里的部门标识，用于给同批次的子部门当父部门；无标识可返回时给 {@code null}
         */
        String push(OutboundObject org, Map<String, String> createdIds);
    }

    /**
     * 组织出站推送的通用编排：按层级<b>父先子后</b>逐条下发，失败按<b>原始下标</b>回收。
     *
     * <p>装配器给出的顺序是 {@code nxi_org.id} 升序，不保证父组织排在子组织之前，而钉钉 / 飞书 /
     * 企微的部门创建接口都要求 {@code parent_id} 已存在。这里先按 {@code level} 升序重排再下发，
     * 于是「同一批次内新建的父部门」天然先于其子部门落地，子部门能从 {@code createdIds} 里取到
     * 刚建出来的父标识。重排只影响下发次序，返回的失败键仍是入参 {@code objects} 的原始下标——
     * 引擎按下标回查原对象写明细，SPI 明确要求连接器不得改动这层对应关系。</p>
     *
     * <p>跨批次的父子（父在上一批、子是 IAM 自建因而没有 externalId）解析不出来，
     * {@link OrgPushAction} 会把这一条判为失败并回一个可读原因，而不是把它错挂到根部门下：
     * 挂错父级是不报错的组织树损坏。</p>
     *
     * <p>{@link ConnectorException#isFatal()} 为真的异常（连不上源、凭证失效）直接重抛而不是
     * 回收成单行失败：否则一个失效的 token 会对着剩下的 N-1 个组织继续请求，任务最终显示成
     * PARTIAL 而掩盖「根因是认证失败」。单行业务错误（重名、字段非法）仍按原样逐条回收。</p>
     */
    protected final Map<Integer, String> pushOrgsInTreeOrder(List<OutboundObject> objects, OrgPushAction action) {
        Map<Integer, String> failures = new LinkedHashMap<>();
        if (objects == null || objects.isEmpty()) {
            return failures;
        }
        Integer[] order = new Integer[objects.size()];
        for (int i = 0; i < order.length; i++) {
            order[i] = i;
        }
        Arrays.sort(order, (a, b) -> Integer.compare(orgLevel(objects.get(a)), orgLevel(objects.get(b))));
        Map<String, String> createdIds = new LinkedHashMap<>();
        for (int index : order) {
            OutboundObject org = objects.get(index);
            try {
                String created = action.push(org, createdIds);
                String code = asString(org.value("code"));
                if (created != null && code != null && !code.isBlank()) {
                    createdIds.put(code, created);
                }
            } catch (ConnectorException e) {
                if (e.isFatal()) {
                    throw e;
                }
                failures.put(index, safeMessage(e));
            } catch (RuntimeException e) {
                failures.put(index, safeMessage(e));
            }
        }
        return failures;
    }
    
    /**
     * 组织出站推送的父级解析结果。
     *
     * @param parentId 目标系统里的父部门标识；解析不出来时为 {@code null}
     * @param explicit 该父标识是否来自「确实存在一个父组织」：{@code parentExternalId} 或本批新建的父
     *                 为真；{@code false} 表示这个组织本身就是根组织、因而不存在父，
     *                 此时只能回落到目标根部门。更新分支不得拿回落根当父级写回请求：
     *                 把部门移到根下是破坏性的，而「没解出父」与「本就是根」在装配字段上长得一样，
     *                 误判就是组织树损坏
     */
    protected record OrgParent(String parentId, boolean explicit) {

        /** 父组织确实存在，但这一批里落不出来（跨批次，或父自身推送失败）。 */
        static OrgParent unresolved() {
            return new OrgParent(null, true);
        }

        /** 拿到了可用的父标识（包括回落根）。 */
        boolean found() {
            return parentId != null && !parentId.isBlank();
        }
    }

    /**
     * 父部门标识的统一解析口径：{@code parentExternalId} → 本批新建 → 回落根。
     *
     * <p>三个厂商连接器此前各自复制了一份同构逻辑，回落根的判定分散在三处，
     * 任何口径修正都要改三个地方，因此下沉到这里。</p>
     *
     * @param rootId 目标系统的根部门标识，仅在「本组织就是根组织」时作为回落值返回
     */
    protected OrgParent resolveOrgParent(OutboundObject org, Map<String, String> createdIds, String rootId) {
        String parentExternalId = asString(org.value("parentExternalId"));
        if (parentExternalId != null) {
            return new OrgParent(parentExternalId, true);
        }
        String parentCode = asString(org.value("parentCode"));
        if (parentCode == null) {
            return new OrgParent(rootId, false);
        }
        String created = createdIds == null ? null : asString(createdIds.get(parentCode));
        return created == null ? OrgParent.unresolved() : new OrgParent(created, true);
    }

    /** 组织层级，装配字段 {@code level}；缺失或非法时排到最后，让它在父之后解析失败，不静默错挂。 */
    private static int orgLevel(OutboundObject org) {
        Object value = org == null ? null : org.value("level");
        if (value instanceof Number number) {
            return number.intValue();
        }
        String text = value == null ? null : String.valueOf(value).trim();
        if (text != null && !text.isEmpty()) {
            try {
                return Integer.parseInt(text);
            } catch (NumberFormatException ignored) {
                return Integer.MAX_VALUE;
            }
        }
        return Integer.MAX_VALUE;
    }

    protected String trimTrailingSlash(String value) {
        if (value == null) {
            return "";
        }
        String trimmed = value.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    // ============================== JSON 取值工具 ==============================

    @SuppressWarnings("unchecked")
    protected Map<String, Object> asMap(Object value) {
        if (value instanceof Map<?, ?> map) {
            return (Map<String, Object>) map;
        }
        return new LinkedHashMap<>();
    }

    protected List<Map<String, Object>> asMapList(Object value) {
        List<Map<String, Object>> result = new ArrayList<>();
        if (value instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?>) {
                    result.add(asMap(item));
                }
            }
        }
        return result;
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
        if (value instanceof Map<?, ?>) {
            return null;
        }
        String text = String.valueOf(value).trim();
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
                if (text != null) {
                    result.add(text);
                }
            }
            return result;
        }
        String text = asString(value);
        if (text != null) {
            result.add(text);
        }
        return result;
    }

    protected long asLong(Object value, long defaultValue) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        String text = asString(value);
        if (text == null) {
            return defaultValue;
        }
        try {
            return Long.parseLong(text);
        } catch (NumberFormatException e) {
            try {
                return (long) Double.parseDouble(text);
            } catch (NumberFormatException ignored) {
                return defaultValue;
            }
        }
    }

    protected int asInt(Object value, int defaultValue) {
        return (int) asLong(value, defaultValue);
    }

    protected boolean asBoolean(Object value, boolean defaultValue) {
        if (value instanceof Boolean flag) {
            return flag;
        }
        String text = asString(value);
        if (text == null) {
            return defaultValue;
        }
        return "true".equalsIgnoreCase(text) || "1".equals(text);
    }

    /** 按点号路径深入取值，例如 {@code name.formatted}、{@code status.is_frozen}。 */
    protected Object path(Map<String, Object> root, String dotted) {
        if (root == null || dotted == null || dotted.isBlank()) {
            return null;
        }
        Object current = root;
        for (String segment : dotted.split("\\.")) {
            if (!(current instanceof Map<?, ?>)) {
                return null;
            }
            current = asMap(current).get(segment);
            if (current == null) {
                return null;
            }
        }
        return current;
    }
}
