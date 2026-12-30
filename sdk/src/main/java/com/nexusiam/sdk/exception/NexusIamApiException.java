package com.nexusiam.sdk.exception;

/**
 * 服务端返回了业务错误（响应体 {@code code != 0}）。
 *
 * <p>HTTP 状态码与 {@link #code()} 相互独立：业务错误通常返回 HTTP 200，
 * 仅认证与授权失败（{@code 401} / {@code 403}）会同时改变状态码。判定调用是否成功
 * 一律依据 {@code code}，不依据 HTTP 状态码。</p>
 */
public class NexusIamApiException extends NexusIamException {

    /** 平台的成功码。 */
    public static final int SUCCESS = 0;

    /** 未认证 / 令牌失效。 */
    public static final int CODE_UNAUTHENTICATED = 2000;
    /** 令牌无效：最常见原因是将 id_token 作为 access_token 使用。 */
    public static final int CODE_TOKEN_INVALID = 2013;
    /** 令牌已过期。 */
    public static final int CODE_TOKEN_EXPIRED = 2014;
    /** 无权访问：应用缺少该接口的权限码，或租户不一致。 */
    public static final int CODE_FORBIDDEN = 3000;
    /** 无权操作该租户资源。 */
    public static final int CODE_TENANT_FORBIDDEN = 3005;

    private final int code;
    private final String traceId;
    private final int httpStatus;

    public NexusIamApiException(int code, String message, String traceId, int httpStatus) {
        super(buildMessage(code, message, traceId, httpStatus));
        this.code = code;
        this.traceId = traceId;
        this.httpStatus = httpStatus;
    }

    /** 服务端的业务状态码，取值见 {@code ErrorCode}。 */
    public int code() {
        return code;
    }

    /** 服务端链路追踪 ID，报障时提供该 ID 便于定位。 */
    public String traceId() {
        return traceId;
    }

    /** 实际的 HTTP 状态码。 */
    public int httpStatus() {
        return httpStatus;
    }

    /** 令牌类失败：可通过重新换取令牌恢复。 */
    public boolean isTokenProblem() {
        return code == CODE_UNAUTHENTICATED || code == CODE_TOKEN_INVALID || code == CODE_TOKEN_EXPIRED;
    }

    /** 授权类失败：重新换取令牌无效，原因为缺少权限码或租户不匹配。 */
    public boolean isAuthorizationProblem() {
        return code == CODE_FORBIDDEN || code == CODE_TENANT_FORBIDDEN;
    }

    private static String buildMessage(int code, String message, String traceId, int httpStatus) {
        StringBuilder text = new StringBuilder()
                .append("NexusIAM 开放 API 调用失败: code=").append(code)
                .append(", httpStatus=").append(httpStatus)
                .append(", message=").append(message == null ? "" : message);
        if (traceId != null && !traceId.isBlank()) {
            text.append(", traceId=").append(traceId);
        }
        return text.toString();
    }
}
