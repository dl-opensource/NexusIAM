package com.nexusiam.sdk.exception;

/**
 * 请求未到达平台，或响应不符合平台信封格式。
 *
 * <p>与 {@link NexusIamApiException} 的区分依据是服务端是否给出业务状态码：
 * 本类对应连接失败、超时、TLS 握手失败、网关返回 HTML 错误页。
 * 处理时先检查 {@link #httpStatus()}：为 0 表示连接层未建立，
 * 非 0 表示网关或中间设备替代平台返回了内容。</p>
 */
public class NexusIamTransportException extends NexusIamException {

    private final int httpStatus;

    /** 连接层失败，未获得任何 HTTP 响应。 */
    public NexusIamTransportException(String message, Throwable cause) {
        super(message, cause);
        this.httpStatus = 0;
    }

    /** 已获得响应，但响应体不是平台信封。 */
    public NexusIamTransportException(int httpStatus, String message) {
        super(message);
        this.httpStatus = httpStatus;
    }

    /** 连接层失败时为 0。 */
    public int httpStatus() {
        return httpStatus;
    }

    /** 失败位于连接层（超时、DNS、TLS），重试可能有效。 */
    public boolean isConnectivityProblem() {
        return httpStatus == 0;
    }
}
