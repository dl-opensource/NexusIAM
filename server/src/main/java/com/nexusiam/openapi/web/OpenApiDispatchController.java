package com.nexusiam.openapi.web;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.openapi.catalog.FactoryApiCatalog;
import com.nexusiam.openapi.entity.OpenApiCustomEntity;
import com.nexusiam.openapi.service.OpenApiCustomService;
import com.nexusiam.openapi.service.OpenApiGrantService;
import com.nexusiam.openapi.support.OpenApiContactMasker;
import com.nexusiam.openapi.support.OpenApiInvocation;
import com.nexusiam.openapi.support.OpenApiOperation;
import com.nexusiam.openapi.support.OpenApiPrincipal;
import com.nexusiam.openapi.support.TenantCodeStamper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validator;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpMethod;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * 开放 API 的统一入口：{@code /open/v1/**} 只由这一个控制器接管。
 *
 * <p>不为每个接口写一个 {@code @PostMapping}，因为出厂操作目录同时驱动文档与自定义接口绑定；
 * 另散落一份 URL 映射会形成两套不一致的定义。代价是参数解析需自行实现，因此此处将
 * 取参数 → 转换 DTO → Bean Validation 收敛为一条路径，出厂接口与自定义接口共用，
 * 避免自定义接口路径遗漏校验。</p>
 *
 * <p>异常不在此处转换：业务异常交由全局处理器保持与平台一致的 {@code {code,message,traceId}} 信封，
 * 认证与授权失败已由 {@link OpenApiAuthFilter} 以 401/403 返回，两类语义互不混淆。</p>
 */
@RestController
@RequiredArgsConstructor
@RequestMapping("/open/v1")
public class OpenApiDispatchController {

    private static final String CUSTOM_PREFIX = "/custom/";

    private final FactoryApiCatalog catalog;
    private final OpenApiGrantService grantService;
    private final OpenApiCustomService customService;
    private final TenantCodeStamper tenantCodeStamper;
    private final OpenApiContactMasker contactMasker;
    private final ObjectMapper objectMapper;
    private final Validator validator;

    /** DTO 字段名缓存：反射结果在类加载后不再变化，逐请求重算浪费 CPU。 */
    private final Map<Class<?>, Set<String>> fieldNames = new ConcurrentHashMap<>();

    /** 令牌自检之外的另一项能力：返回本应用实际获得的权限码，便于定位 403。 */
    @GetMapping("/me/grants")
    public R<Map<String, Object>> grants(HttpServletRequest request) {
        OpenApiPrincipal principal = principalOf(request);
        Set<String> codes = grantService.codesOf(principal.tenantId(), principal.appId());
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("tenantId", principal.tenantId());
        data.put("tenantCode", principal.tenantCode());
        data.put("appCode", principal.appCode());
        data.put("clientId", principal.clientId());
        data.put("permissions", List.copyOf(codes));
        return R.ok(data);
    }

    @RequestMapping(value = "/{*path}",
            method = {RequestMethod.GET, RequestMethod.POST, RequestMethod.PUT,
                    RequestMethod.PATCH, RequestMethod.DELETE})
    public R<Object> dispatch(@PathVariable("path") String rawPath, HttpServletRequest request) {
        OpenApiPrincipal principal = principalOf(request);
        HttpMethod method = resolveMethod(request.getMethod());
        String path = normalize(rawPath);
        Set<String> grants = grantService.codesOf(principal.tenantId(), principal.appId());
        Map<String, Object> query = queryParamsOf(request);
        Map<String, Object> body = jsonBodyOf(request);

        Object result = path.startsWith(CUSTOM_PREFIX)
                ? dispatchCustom(principal, method, path.substring(CUSTOM_PREFIX.length()), grants, query, body)
                : dispatchFactory(principal, method, path, grants, query, body);
        // 出口处只做两件事：联系方式强制脱敏（不论请求参数如何），再回填 tenantCode。
        // 顺序不可调换：脱敏只处理对象自身的字段，而 tenantCode 需覆盖未被脱敏修改的行。
        return R.ok(tenantCodeStamper.stamp(contactMasker.mask(result), principal));
    }

    // ============================== 出厂接口 ==============================

    private Object dispatchFactory(OpenApiPrincipal principal, HttpMethod method, String path,
                                   Set<String> grants, Map<String, Object> query, Map<String, Object> body) {
        FactoryApiCatalog.Match match = catalog.match(method, path).orElseThrow(() ->
                new BizException(ErrorCode.NOT_FOUND, "接口不存在: " + method.name() + " " + path));
        OpenApiOperation operation = match.operation();
        grantService.requireGranted(grants, operation.permission());

        Map<String, Object> pathVariables = new LinkedHashMap<>();
        pathVariables.putAll(match.variables());
        Map<String, Object> parameters = new LinkedHashMap<>(query);
        if (body != null) {
            parameters.putAll(body);
        }
        // 请求体只在声明了 bodyType 的操作上解析：对只有查询参数的接口传入请求体时，
        // 静默忽略会使调用方误认为参数已生效，因此返回 400
        Object bodyValue = operation.bodyType() == null || body == null
                ? null : convert(body, operation.bodyType());
        OpenApiInvocation invocation = new OpenApiInvocation(principal, pathVariables, parameters,
                convert(query, operation.queryType()), bodyValue, grants);
        return operation.handler().handle(invocation);
    }

    // ============================== 自定义接口 ==============================

    private Object dispatchCustom(OpenApiPrincipal principal, HttpMethod method, String code,
                                  Set<String> grants, Map<String, Object> query, Map<String, Object> body) {
        if (code.isBlank() || code.contains("/")) {
            throw new BizException(ErrorCode.NOT_FOUND, "接口不存在: " + method.name() + CUSTOM_PREFIX + code);
        }
        OpenApiCustomEntity custom = customService.findByCode(principal.tenantId(), code.trim());
        if (!customService.enabled(custom)) {
            // 停用与不存在对外表现一致：调用方只需知道该路径当前不可用
            throw new BizException(ErrorCode.NOT_FOUND, "接口不存在或已停用: " + code);
        }
        if (!custom.getMethod().equalsIgnoreCase(method.name())) {
            throw new BizException(ErrorCode.NOT_FOUND,
                    "接口方法不匹配，/custom/" + code + " 只接受 " + custom.getMethod());
        }
        OpenApiOperation operation = catalog.requireByCode(custom.getOperationCode());
        // 出厂操作自身的权限码仍然必须满足，自定义的附加权限码只是再收紧一层，不能替代
        grantService.requireGranted(grants, operation.permission());
        grantService.requireGranted(grants, custom.getPermissionCode());

        Map<String, Object> merged = new LinkedHashMap<>(JsonUtils.toMap(custom.getPresetParams()));
        merged.putAll(query);
        if (body != null) {
            merged.putAll(body);
        }
        Map<String, Object> pathVariables = new LinkedHashMap<>();
        for (String name : operation.pathVariables()) {
            Object value = merged.get(name);
            if (value != null && !String.valueOf(value).isBlank()) {
                pathVariables.put(name, String.valueOf(value));
            }
        }
        OpenApiInvocation invocation = new OpenApiInvocation(principal, pathVariables, merged,
                convert(merged, operation.queryType()), convert(merged, operation.bodyType()), grants);
        return operation.handler().handle(invocation);
    }

    // ============================== 参数解析 ==============================

    private OpenApiPrincipal principalOf(HttpServletRequest request) {
        Object principal = request.getAttribute(OpenApiAuthFilter.PRINCIPAL_ATTRIBUTE);
        if (principal instanceof OpenApiPrincipal openApiPrincipal) {
            return openApiPrincipal;
        }
        // 仅在安全链被误配置时进入此分支：拒绝请求，不以空主体查库
        throw new BizException(ErrorCode.UNAUTHENTICATED, "缺少应用身份，请检查 /open/v1 安全链配置");
    }

    private HttpMethod resolveMethod(String raw) {
        try {
            return HttpMethod.valueOf(raw == null ? "" : raw.toUpperCase());
        } catch (IllegalArgumentException e) {
            throw new BizException(ErrorCode.UNSUPPORTED, "不支持的 HTTP 方法: " + raw);
        }
    }

    private String normalize(String rawPath) {
        String path = rawPath == null ? "" : rawPath.trim();
        if (path.isEmpty()) {
            return "/";
        }
        return path.startsWith("/") ? path : "/" + path;
    }

    private Map<String, Object> queryParamsOf(HttpServletRequest request) {
        Map<String, Object> query = new LinkedHashMap<>();
        request.getParameterMap().forEach((name, values) -> {
            if (values == null || values.length == 0) {
                return;
            }
            // 单值映射为标量、多值映射为数组：重复参数（如 ids=1&ids=2）交由 Jackson 映射为 List
            query.put(name, values.length == 1 ? values[0] : List.of(values));
        });
        return query;
    }

    private Map<String, Object> jsonBodyOf(HttpServletRequest request) {
        String contentType = request.getContentType();
        if (contentType == null || !contentType.toLowerCase().contains("json")) {
            return null;
        }
        try (InputStream input = request.getInputStream()) {
            byte[] bytes = input.readAllBytes();
            if (bytes.length == 0) {
                return null;
            }
            return objectMapper.readValue(bytes, new TypeReference<Map<String, Object>>() {
            });
        } catch (IOException e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "请求体不是合法的 JSON 对象");
        }
    }

    /**
     * 将扁平参数表转换为入参 DTO 并执行 Bean Validation。
     *
     * <p>仅保留 DTO 上真实存在的字段：请求中多余的键（例如客户端统一附加的追踪参数）
     * 不使整次调用失败，拼错的键也不会被静默写入对象。</p>
     */
    private Object convert(Map<String, Object> source, Class<?> type) {
        if (type == null) {
            return null;
        }
        Set<String> allowed = namesOf(type);
        Map<String, Object> filtered = new LinkedHashMap<>();
        source.forEach((name, value) -> {
            if (allowed.contains(name)) {
                filtered.put(name, value);
            }
        });
        Object value;
        try {
            value = objectMapper.convertValue(filtered, type);
        } catch (IllegalArgumentException e) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "参数格式不正确: " + rootMessage(e));
        }
        validate(value);
        return value;
    }

    private void validate(Object value) {
        if (value == null) {
            return;
        }
        Set<ConstraintViolation<Object>> violations = validator.validate(value);
        if (violations.isEmpty()) {
            return;
        }
        String message = violations.stream()
                .map(violation -> violation.getPropertyPath() + " " + violation.getMessage())
                .collect(Collectors.joining("；"));
        throw new BizException(ErrorCode.VALIDATION_FAILED, message);
    }

    private Set<String> namesOf(Class<?> type) {
        return fieldNames.computeIfAbsent(type, key -> {
            Set<String> names = new LinkedHashSet<>();
            for (Class<?> current = key; current != null && current != Object.class;
                 current = current.getSuperclass()) {
                for (Field field : current.getDeclaredFields()) {
                    if (!Modifier.isStatic(field.getModifiers()) && !field.isSynthetic()) {
                        names.add(field.getName());
                    }
                }
            }
            return names;
        });
    }

    private String rootMessage(Throwable error) {
        Throwable current = error;
        while (current.getCause() != null && current.getCause() != current) {
            current = current.getCause();
        }
        String message = current.getMessage();
        if (message == null || message.isBlank()) {
            return "无法解析请求参数";
        }
        // Jackson 的异常文本包含完整字段路径，此处只回显第一行，避免将内部类名返回调用方
        int newline = message.indexOf('\n');
        return newline > 0 ? message.substring(0, newline) : message;
    }
}
