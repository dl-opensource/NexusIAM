package com.nexusiam.openapi.support;

import org.springframework.http.HttpMethod;

/**
 * 一条出厂开放接口的定义。
 *
 * <p>文档与执行共用同一份定义（{@code FactoryApiCatalog}）：文档页上的路径、参数、
 * 权限码若另行维护一份，会与实际行为产生不一致，且该偏差只能由调用方在集成时发现。</p>
 *
 * @param code         操作编码，如 {@code user.list}；自定义接口通过其绑定出厂操作
 * @param group        文档分组，如「用户管理」
 * @param method       HTTP 方法
 * @param path         相对 {@code /open/v1} 的路径模板，如 {@code /users/{id}}
 * @param permission   调用方应用必须被授予的权限码；{@code null} 表示只要认证即可
 * @param queryType    查询参数 DTO，{@code null} 表示不接受查询参数
 * @param bodyType     请求体 DTO，{@code null} 表示不接受请求体
 * @param pathVariables 路径变量名，顺序与 path 中出现的顺序一致
 */
public record OpenApiOperation(
        String code,
        String name,
        String description,
        String group,
        HttpMethod method,
        String path,
        String permission,
        Class<?> queryType,
        Class<?> bodyType,
        java.util.List<String> pathVariables,
        Handler handler) {

    public OpenApiOperation {
        pathVariables = pathVariables == null ? java.util.List.of() : java.util.List.copyOf(pathVariables);
    }

    /** 操作处理器。返回值置于统一响应信封的 {@code data}。 */
    @FunctionalInterface
    public interface Handler {
        Object handle(OpenApiInvocation invocation);
    }

    /** 文档中的完整路径。 */
    public String fullPath() {
        return "/open/v1" + path;
    }
}
