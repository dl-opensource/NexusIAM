package com.nexusiam.sso.federation.provider;

import lombok.Getter;

/**
 * 上游交互失败。
 *
 * <p>携带 {@code upstreamStatus} 与 {@code upstreamMessage}：联邦登录失败时必须把上游的原始说法
 * 透到错误页与审计里，否则管理员只看到「登录失败」四个字，根本不知道是用户拒绝授权、
 * 密钥过期还是上游抖动。</p>
 *
 * <p>{@code safeMessage} 是给终端用户看的版本，不含任何凭据或内部端点细节。</p>
 */
@Getter
public class ProviderException extends RuntimeException {

    private final Integer upstreamStatus;
    private final String upstreamMessage;
    private final String endpoint;

    public ProviderException(String message) {
        this(message, null, null, null);
    }

    public ProviderException(String message, Throwable cause) {
        super(message, cause);
        this.upstreamStatus = null;
        this.upstreamMessage = null;
        this.endpoint = null;
    }

    public ProviderException(String message, Integer upstreamStatus, String upstreamMessage, String endpoint) {
        super(message);
        this.upstreamStatus = upstreamStatus;
        this.upstreamMessage = upstreamMessage;
        this.endpoint = endpoint;
    }

    /** 上游返回的错误原文，没有则为 null。 */
    public String upstreamDetail() {
        StringBuilder sb = new StringBuilder();
        if (upstreamStatus != null) {
            sb.append("HTTP ").append(upstreamStatus);
        }
        if (upstreamMessage != null && !upstreamMessage.isBlank()) {
            if (!sb.isEmpty()) {
                sb.append(' ');
            }
            sb.append(upstreamMessage);
        }
        return sb.isEmpty() ? null : sb.toString();
    }
}
