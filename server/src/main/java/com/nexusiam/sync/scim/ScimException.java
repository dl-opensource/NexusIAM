package com.nexusiam.sync.scim;

import lombok.Getter;

/**
 * SCIM 协议异常。
 *
 * <p>SCIM 端点必须返回 RFC 7644 §3.12 的错误文档而不是项目的 {@code R<T>} 信封，因此本异常
 * 不复用 {@link com.nexusiam.common.api.BizException}：它直接携带 HTTP 状态码与 {@code scimType}。
 * 渲染分两处 —— 进了 DispatcherServlet 的异常由 {@link ScimRestController} 的
 * {@code @ExceptionHandler(ScimException.class)} 处理；机器过滤链阶段产生的 401/403 走不到那里，
 * 由 {@link ScimSecurityErrorHandler} 直接写出同样形态的报文。业务层抛出的 {@code BizException}
 * 也会在 {@link ScimGuard#translate(com.nexusiam.common.api.BizException)} 里被翻译成本类型。</p>
 */
@Getter
public class ScimException extends RuntimeException {

    private final int status;
    private final String scimType;

    public ScimException(int status, String scimType, String detail) {
        super(detail);
        this.status = status;
        this.scimType = scimType;
    }

    public ScimException(int status, String scimType, String detail, Throwable cause) {
        super(detail, cause);
        this.status = status;
        this.scimType = scimType;
    }

    public static ScimException invalidFilter(String detail) {
        return new ScimException(400, ScimConstants.TYPE_INVALID_FILTER, detail);
    }

    public static ScimException invalidValue(String detail) {
        return new ScimException(400, ScimConstants.TYPE_INVALID_VALUE, detail);
    }

    public static ScimException invalidSyntax(String detail) {
        return new ScimException(400, ScimConstants.TYPE_INVALID_SYNTAX, detail);
    }

    public static ScimException invalidPath(String detail) {
        return new ScimException(400, ScimConstants.TYPE_INVALID_PATH, detail);
    }

    public static ScimException noTarget(String detail) {
        return new ScimException(400, ScimConstants.TYPE_NO_TARGET, detail);
    }

    public static ScimException mutability(String detail) {
        return new ScimException(400, ScimConstants.TYPE_MUTABILITY, detail);
    }

    public static ScimException badRequest(String detail) {
        return new ScimException(400, null, detail);
    }

    public static ScimException unauthenticated(String detail) {
        return new ScimException(401, null, detail);
    }

    public static ScimException forbidden(String detail) {
        return new ScimException(403, null, detail);
    }

    public static ScimException notFound(String detail) {
        return new ScimException(404, null, detail);
    }

    public static ScimException conflict(String detail) {
        return new ScimException(409, null, detail);
    }

    public static ScimException uniqueness(String detail) {
        return new ScimException(409, ScimConstants.TYPE_UNIQUENESS, detail);
    }

    public static ScimException preconditionFailed(String detail) {
        return new ScimException(412, null, detail);
    }

    public static ScimException tooMany(String detail) {
        return new ScimException(413, ScimConstants.TYPE_TOO_MANY, detail);
    }

    /**
     * 租户接口速率配额耗尽。与 {@link #tooMany} 语义不同：那个是「本次查询的结果集太大」
     * （RFC 7644 的 {@code tooMany}，413），这个是「一段时间内请求太多」（RFC 6585，429）。
     * 没有对应的 {@code scimType}，规范未为限流定义，留空而不是写入一个自定义值。
     */
    public static ScimException rateLimited(String detail) {
        return new ScimException(429, null, detail);
    }

    public static ScimException unsupported(String detail) {
        return new ScimException(501, null, detail);
    }

    public static ScimException internal(String detail, Throwable cause) {
        return new ScimException(500, null, detail, cause);
    }
}
