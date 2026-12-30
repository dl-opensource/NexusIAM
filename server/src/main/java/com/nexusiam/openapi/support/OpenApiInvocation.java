package com.nexusiam.openapi.support;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * 一次开放 API 调用的入参。
 *
 * <p>查询参数与请求体已按操作定义转换为对应 DTO 并通过 Bean Validation，
 * 处理器只负责读值，不再做类型转换。转换与校验集中在调度器一处，
 * 避免出厂接口与自定义接口各自实现时遗漏 @Valid。</p>
 *
 * <p>{@link #parameters()} 是预置参数、请求参数与路径变量合并后的原始视图，
 * 自定义接口通过其将预置值应用到绑定操作上。</p>
 */
public final class OpenApiInvocation {

    private final OpenApiPrincipal principal;
    private final Map<String, Object> pathVariables;
    private final Map<String, Object> parameters;
    private final Object query;
    private final Object body;
    private final Set<String> grants;

    public OpenApiInvocation(OpenApiPrincipal principal, Map<String, Object> pathVariables,
                             Map<String, Object> parameters, Object query, Object body,
                             Set<String> grants) {
        this.principal = principal;
        this.pathVariables = pathVariables == null ? Map.of() : Map.copyOf(new LinkedHashMap<>(pathVariables));
        this.parameters = parameters == null ? Map.of() : Map.copyOf(new LinkedHashMap<>(parameters));
        this.query = query;
        this.body = body;
        this.grants = grants == null ? Set.of() : Set.copyOf(new LinkedHashSet<>(grants));
    }

    public OpenApiPrincipal principal() {
        return principal;
    }

    /** 调用方应用当前被授予的权限码，可能含通配 {@code *}。 */
    public Set<String> grants() {
        return grants;
    }

    /**
     * 是否<b>显式</b>持有某个权限码。
     *
     * <p>与调度器的 {@code requireGranted} 不同，通配 {@code *} 在此<b>不</b>计为持有：
     * {@code *} 是租户管理员也可保存的授权值，而部分能力（跨租户导出）只能由平台管理员签发。
     * 本方法用于表达不可由通配满足的授权要求。</p>
     */
    public boolean hasExplicitGrant(String code) {
        return code != null && grants.contains(code);
    }

    /** 当前应用所属租户，业务查询一律以其为准。 */
    public long tenantId() {
        return principal.tenantId() == null ? 0L : principal.tenantId();
    }

    public Map<String, Object> parameters() {
        return parameters;
    }

    public <T> T query(Class<T> type) {
        return type == null ? null : type.cast(query);
    }

    public <T> T body(Class<T> type) {
        return type == null ? null : type.cast(body);
    }

    /** 请求体必填的操作通过本方法取值，缺失时返回 400 而非 NPE。 */
    public <T> T requireBody(Class<T> type) {
        if (body == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "请求体不能为空");
        }
        return type.cast(body);
    }

    public String path(String name) {
        Object value = pathVariables.get(name);
        return value == null || String.valueOf(value).isBlank() ? null : String.valueOf(value);
    }

    public Long pathLong(String name) {
        String value = path(name);
        if (value == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "缺少路径参数: " + name);
        }
        try {
            return Long.valueOf(value.trim());
        } catch (NumberFormatException e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "路径参数 " + name + " 必须是数字: " + value);
        }
    }

    /** 可选布尔参数，缺省返回 {@code defaultValue}。 */
    public boolean bool(String name, boolean defaultValue) {
        Object value = parameters.get(name);
        if (value == null) {
            return defaultValue;
        }
        String text = String.valueOf(value).trim();
        return "true".equalsIgnoreCase(text) || "1".equals(text);
    }

    public String string(String name) {
        Object value = parameters.get(name);
        return value == null || String.valueOf(value).isBlank() ? null : String.valueOf(value).trim();
    }
}
