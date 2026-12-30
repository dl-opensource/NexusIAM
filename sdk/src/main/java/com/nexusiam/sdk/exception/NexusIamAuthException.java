package com.nexusiam.sdk.exception;

/**
 * 换令牌失败，或令牌无法获取。
 *
 * <p>与 {@link NexusIamApiException} 分离：本类失败表示
 * <b>调用方身份尚未建立</b>，应检查 client_id / client_secret / scope，
 * 而非具体接口的权限码。合并为同一异常会使 401 与 403 落入同一处理分支。</p>
 */
public class NexusIamAuthException extends NexusIamException {

    public NexusIamAuthException(String message) {
        super(message);
    }

    public NexusIamAuthException(String message, Throwable cause) {
        super(message, cause);
    }
}
