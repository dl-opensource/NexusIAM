package com.nexusiam.openapi.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.openapi.catalog.FactoryApiCatalog;
import com.nexusiam.openapi.entity.OpenApiCustomEntity;
import com.nexusiam.openapi.mapper.OpenApiCustomMapper;
import com.nexusiam.openapi.support.OpenApiErrorPolicy;
import com.nexusiam.openapi.support.OpenApiOperation;
import com.nexusiam.openapi.vo.OpenApiDocVO;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 由出厂操作目录生成开放 API 文档。
 *
 * <p>参数说明来自入参 DTO 上的 {@code @Schema}，必填来自 Bean Validation 注解，示例值来自类型，
 * 因此 DTO 变更后文档随之更新。不另行维护 markdown 副本，独立副本会与代码产生不一致。</p>
 */
@Component
@RequiredArgsConstructor
public class OpenApiDocBuilder {

    private static final int MAX_SAMPLE_DEPTH = 2;

    private final FactoryApiCatalog catalog;
    private final OpenApiCustomMapper customMapper;
    private final ObjectMapper objectMapper;

    @Value("${nexusiam.issuer:}")
    private String configuredIssuer;

    @Value("${nexusiam.base-url:http://localhost:8080}")
    private String baseUrl;

    public OpenApiDocVO build(long tenantId) {
        OpenApiDocVO doc = new OpenApiDocVO();
        doc.setDescription("本平台的出厂开放接口。除「目录同步」分组外，所有接口以调用方应用所属租户为隔离边界："
                + "租户由令牌反查确定，请求方无法通过参数或请求头切换租户。"
                + "「目录同步」为唯一例外：跨租户一次性返回全量，不分页。每个数据集对应一个权限码"
                + "（directory:user:read、directory:permission:read 等），按所需数据集逐项授权。"
                + "平台租户（tenant_id = 0）的应用默认可用；其他应用须由平台管理员在「开放 API 授权」中逐项授予，"
                + "通配 * 不涵盖这些权限码，租户管理员无权授予。");
        doc.setTokenEndpoint(issuer() + "/oauth2/token");
        doc.setAuthSteps(List.of(
                "在「应用管理」中新建一个协议为 API（或 OIDC / OAUTH2_PROXY）的应用，记下 client_id 与 client_secret；"
                        + "API 协议默认只启用 client_credentials 授权类型",
                "在「平台设置 → 开放 API 授权」中为这个应用勾选需要的权限码，未授权的接口一律返回 403",
                "POST " + issuer() + "/oauth2/token，"
                        + "Authorization: Basic base64(client_id:client_secret)，"
                        + "grant_type=client_credentials&scope=openid 换取 access_token；"
                        + "scope 必须显式传入且为本应用已登记的值。它是令牌中 scope 声明的唯一来源；"
                        + "未传入时签发的令牌不含 scope 声明，调用开放 API 将被判定为 id_token 并拒绝",
                "调用 " + doc.getBasePath() + "/** 时携带 Authorization: Bearer <access_token>；"
                        + "X-Tenant-Code 可选，填写时必须与应用所属租户一致，否则返回 403",
                "业务错误沿用平台统一信封 {code,message,traceId}，HTTP 状态码为 200；"
                        + "认证与授权失败由安全链返回 401/403"));
        doc.setTokenRequestExample(tokenSample(doc.getBasePath()));
        doc.setErrorGuides(errorGuides());

        Map<String, OpenApiDocVO.GroupVO> groups = new LinkedHashMap<>();
        for (OpenApiOperation operation : catalog.operations()) {
            OpenApiDocVO.GroupVO group = groups.computeIfAbsent(operation.group(), name -> {
                OpenApiDocVO.GroupVO created = new OpenApiDocVO.GroupVO();
                created.setName(name);
                return created;
            });
            group.getOperations().add(toVO(operation));
        }
        doc.setGroups(new ArrayList<>(groups.values()));
        doc.setCustoms(customsOf(tenantId));
        return doc;
    }

    /**
     * 换令牌与自检的可复制样例。
     *
     * <p>样例使用 {@code curl -u} 而非手写 {@code Authorization: Basic base64(...)}：调用方最常见的失败
     * 是 base64 计算错误（多一个换行、未使用 UTF-8），而这类错误仅返回 {@code invalid_client}，
     * 不含指向编码问题的线索。</p>
     */
    private String tokenSample(String basePath) {
        String issuer = issuer();
        return String.join("\n",
                "# 1) 换访问令牌：client_id / client_secret 来自「应用与单点登录 → 应用」，secret 只在创建时显示一次；"
                        + "scope 必须显式传，取值必须是本应用登记过的",
                "ACCESS_TOKEN=$(curl -s -X POST '" + issuer + "/oauth2/token' \\",
                "  -H 'Content-Type: application/x-www-form-urlencoded' \\",
                "  -u '<client_id>:<client_secret>' \\",
                "  -d 'grant_type=client_credentials' \\",
                "  -d 'scope=openid' \\",
                "  | sed -n 's/.*\"access_token\":\"\\([^\"]*\\)\".*/\\1/p')",
                "",
                "# 2) 自检：确认令牌有效并查看本应用实际获得的权限码。返回 403 时优先核对该结果",
                "curl -s '" + issuer + basePath + "/me/grants' \\",
                "  -H \"Authorization: Bearer $ACCESS_TOKEN\"");
    }

    /** 错误表与 {@code OpenApiAuthFilter} 使用同一份状态策略，状态列不在文档中另行维护。 */
    private List<OpenApiDocVO.ErrorGuideVO> errorGuides() {
        List<OpenApiDocVO.ErrorGuideVO> guides = new ArrayList<>();
        for (OpenApiErrorPolicy.Guide guide : OpenApiErrorPolicy.guides()) {
            OpenApiDocVO.ErrorGuideVO vo = new OpenApiDocVO.ErrorGuideVO();
            vo.setStatus(guide.status());
            vo.setCodes(guide.codes());
            vo.setMeaning(guide.meaning());
            vo.setAction(guide.action());
            guides.add(vo);
        }
        return guides;
    }

    private OpenApiDocVO.OperationVO toVO(OpenApiOperation operation) {
        OpenApiDocVO.OperationVO vo = new OpenApiDocVO.OperationVO();
        vo.setCode(operation.code());
        vo.setName(operation.name());
        vo.setDescription(operation.description());
        vo.setMethod(operation.method().name());
        vo.setPath(operation.fullPath());
        vo.setPermission(operation.permission());
        for (String variable : operation.pathVariables()) {
            OpenApiDocVO.ParamVO param = new OpenApiDocVO.ParamVO();
            param.setName(variable);
            param.setType("integer");
            param.setRequired(true);
            param.setDescription("路径参数：资源 ID");
            param.setExample("1");
            vo.getPathVariables().add(param);
        }
        vo.setParameters(paramsOf(operation.queryType()));
        vo.setBody(paramsOf(operation.bodyType()));
        vo.setBodyExample(sampleOf(operation.bodyType()));
        return vo;
    }

    private List<OpenApiDocVO.CustomVO> customsOf(long tenantId) {
        List<OpenApiCustomEntity> entities = customMapper.selectList(
                new LambdaQueryWrapper<OpenApiCustomEntity>()
                        .eq(OpenApiCustomEntity::getTenantId, tenantId)
                        .orderByAsc(OpenApiCustomEntity::getSortNo)
                        .orderByAsc(OpenApiCustomEntity::getId));
        List<OpenApiDocVO.CustomVO> customs = new ArrayList<>();
        for (OpenApiCustomEntity entity : entities) {
            OpenApiDocVO.CustomVO vo = new OpenApiDocVO.CustomVO();
            vo.setId(entity.getId());
            vo.setCode(entity.getCode());
            vo.setName(entity.getName());
            vo.setDescription(entity.getDescription());
            vo.setMethod(entity.getMethod());
            vo.setPath("/open/v1/custom/" + entity.getCode());
            vo.setOperationCode(entity.getOperationCode());
            vo.setOperationName(catalog.findByCode(entity.getOperationCode())
                    .map(OpenApiOperation::name).orElse("（已下线）"));
            vo.setPermissionCode(entity.getPermissionCode());
            vo.setStatus(entity.getStatus());
            vo.setPresetParams(presetParamsOf(entity.getPresetParams()));
            customs.add(vo);
        }
        return customs;
    }

    private List<OpenApiDocVO.ParamVO> presetParamsOf(String json) {
        List<OpenApiDocVO.ParamVO> params = new ArrayList<>();
        if (json == null || json.isBlank()) {
            return params;
        }
        Map<?, ?> values;
        try {
            values = objectMapper.readValue(json, Map.class);
        } catch (JsonProcessingException e) {
            // 存入的一定是合法 JSON（保存时已校验）；此处解析失败说明数据库被手工修改
            return params;
        }
        values.forEach((key, value) -> {
            OpenApiDocVO.ParamVO param = new OpenApiDocVO.ParamVO();
            param.setName(String.valueOf(key));
            param.setType(value == null ? "object" : jsonType(value.getClass()));
            param.setRequired(false);
            param.setDescription("预置值，调用时可被同名请求参数覆盖");
            param.setExample(value == null ? null : String.valueOf(value));
            params.add(param);
        });
        return params;
    }

    // ============================== DTO 反射 ==============================

    private List<OpenApiDocVO.ParamVO> paramsOf(Class<?> type) {
        List<OpenApiDocVO.ParamVO> params = new ArrayList<>();
        if (type == null || type == Object.class) {
            return params;
        }
        for (Field field : fieldsOf(type)) {
            Schema schema = field.getAnnotation(Schema.class);
            OpenApiDocVO.ParamVO param = new OpenApiDocVO.ParamVO();
            param.setName(field.getName());
            param.setType(jsonType(field));
            param.setRequired(required(field, schema));
            param.setDescription(schema == null || schema.description().isBlank()
                    ? "" : schema.description());
            param.setExample(exampleOf(schema));
            params.add(param);
        }
        return params;
    }

    /**
     * 逐层向上收集字段：{@code PageQuery} 的 pageNum/pageSize 属于业务契约的一部分，
     * 仅反射 {@code getDeclaredFields()} 会使每个分页接口的文档缺失这两个参数。
     */
    private List<Field> fieldsOf(Class<?> type) {
        List<Class<?>> hierarchy = new ArrayList<>();
        for (Class<?> current = type; current != null && current != Object.class; current = current.getSuperclass()) {
            hierarchy.add(0, current);
        }
        List<Field> fields = new ArrayList<>();
        for (Class<?> current : hierarchy) {
            for (Field field : current.getDeclaredFields()) {
                if (Modifier.isStatic(field.getModifiers()) || field.isSynthetic()) {
                    continue;
                }
                if (field.isAnnotationPresent(JsonIgnore.class)) {
                    continue;
                }
                fields.add(field);
            }
        }
        return fields;
    }

    private boolean required(Field field, Schema schema) {
        if (field.isAnnotationPresent(NotNull.class)
                || field.isAnnotationPresent(NotBlank.class)
                || field.isAnnotationPresent(NotEmpty.class)) {
            return true;
        }
        return schema != null && schema.requiredMode() == Schema.RequiredMode.REQUIRED;
    }

    private String exampleOf(Schema schema) {
        if (schema == null) {
            return null;
        }
        if (!schema.example().isBlank()) {
            return schema.example();
        }
        return schema.defaultValue().isBlank() ? null : schema.defaultValue();
    }

    private String jsonType(Field field) {
        Class<?> type = field.getType();
        if (Collection.class.isAssignableFrom(type)) {
            Type generic = field.getGenericType();
            if (generic instanceof ParameterizedType parameterized
                    && parameterized.getActualTypeArguments().length == 1
                    && parameterized.getActualTypeArguments()[0] instanceof Class<?> item) {
                return jsonType(item) + "[]";
            }
            return "array";
        }
        return jsonType(type);
    }

    private String jsonType(Class<?> type) {
        if (type == null) {
            return "object";
        }
        if (type == String.class || CharSequence.class.isAssignableFrom(type) || type == Character.class) {
            return "string";
        }
        if (type == Boolean.class || type == boolean.class) {
            return "boolean";
        }
        if (type == Long.class || type == long.class || type == Integer.class || type == int.class
                || type == Short.class || type == short.class || type == Byte.class || type == byte.class
                || type == BigInteger.class) {
            return "integer";
        }
        if (type == Double.class || type == double.class || type == Float.class || type == float.class
                || type == BigDecimal.class) {
            return "number";
        }
        if (type == LocalDate.class) {
            return "string(date)";
        }
        if (type == LocalDateTime.class) {
            return "string(date-time)";
        }
        if (type == LocalTime.class) {
            return "string(time)";
        }
        if (type.isEnum()) {
            return "string(enum)";
        }
        if (Collection.class.isAssignableFrom(type)) {
            return "array";
        }
        if (Map.class.isAssignableFrom(type)) {
            return "object";
        }
        return "object";
    }

    private String sampleOf(Class<?> type) {
        if (type == null || type == Object.class) {
            return null;
        }
        try {
            return objectMapper.writerWithDefaultPrettyPrinter().writeValueAsString(sampleObject(type, 0));
        } catch (JsonProcessingException e) {
            return null;
        }
    }

    private Map<String, Object> sampleObject(Class<?> type, int depth) {
        Map<String, Object> sample = new LinkedHashMap<>();
        for (Field field : fieldsOf(type)) {
            // 仅必填字段与常用业务字段给值：将 30 个可空字段全部填上占位值，
            // 调用方复制后会被校验拒绝
            Object value = sampleValue(field, depth);
            if (value == null) {
                continue;
            }
            sample.put(field.getName(), value);
        }
        return sample;
    }

    /**
     * 仅给必填字段填占位值：将 30 个可空字段全部填上占位值，调用方复制后会被校验拒绝；
     * 只带必填项的请求体即最小可用请求。
     */
    private Object sampleValue(Field field, int depth) {
        Class<?> type = field.getType();
        Schema schema = field.getAnnotation(Schema.class);
        String example = exampleOf(schema);
        if (example != null) {
            return example;
        }
        boolean required = required(field, schema);
        if (Collection.class.isAssignableFrom(type)) {
            return required ? new ArrayList<>() : null;
        }
        if (Map.class.isAssignableFrom(type)) {
            return required ? new LinkedHashMap<String, Object>() : null;
        }
        if (type.isEnum()) {
            Object[] constants = type.getEnumConstants();
            return required && constants != null && constants.length > 0 ? constants[0].toString() : null;
        }
        if (type.getName().startsWith("java.")) {
            return required ? placeholder(type) : null;
        }
        if (depth >= MAX_SAMPLE_DEPTH) {
            return new LinkedHashMap<String, Object>();
        }
        Map<String, Object> nested = sampleObject(type, depth + 1);
        return nested.isEmpty() ? null : nested;
    }

    private Object placeholder(Class<?> type) {
        if (type == Boolean.class || type == boolean.class) {
            return false;
        }
        if (type == Long.class || type == long.class || type == Integer.class || type == int.class
                || type == Short.class || type == short.class || type == Byte.class || type == byte.class) {
            return 0;
        }
        if (type == Double.class || type == double.class || type == Float.class || type == float.class) {
            return 0.0;
        }
        if (type == LocalDate.class) {
            return "2026-01-01";
        }
        if (type == LocalDateTime.class) {
            return "2026-01-01T00:00:00";
        }
        if (type == LocalTime.class) {
            return "00:00:00";
        }
        if (Collection.class.isAssignableFrom(type)) {
            return new ArrayList<>();
        }
        if (Map.class.isAssignableFrom(type)) {
            return new LinkedHashMap<String, Object>();
        }
        return "string";
    }

    private String issuer() {
        if (configuredIssuer != null && !configuredIssuer.isBlank()) {
            return configuredIssuer.replaceAll("/+$", "");
        }
        return baseUrl == null ? "" : baseUrl.replaceAll("/+$", "");
    }

    /** 除供文档页展示本租户的自定义接口外，还用于校验预置参数名是否属于绑定操作的入参。 */
    static Set<String> knownParameterNames(OpenApiOperation operation) {
        Set<String> names = new LinkedHashSet<>(operation.pathVariables());
        collectNames(operation.queryType(), names);
        collectNames(operation.bodyType(), names);
        return names;
    }

    private static void collectNames(Class<?> type, Set<String> names) {
        if (type == null) {
            return;
        }
        for (Class<?> current = type; current != null && current != Object.class; current = current.getSuperclass()) {
            for (Field field : current.getDeclaredFields()) {
                if (!Modifier.isStatic(field.getModifiers()) && !field.isSynthetic()) {
                    names.add(field.getName());
                }
            }
        }
    }
}
