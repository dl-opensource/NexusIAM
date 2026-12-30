package com.nexusiam.sso.saml;

/**
 * SAML 协议层错误：携带要回填进 samlp:StatusCode 的状态码，
 * 这样协议端点能返回一个 SP 可解析的错误 Response，而不是一个 500 页面。
 */
public class SamlProtocolException extends RuntimeException {

    private final String topLevelStatus;
    private final String statusCode;

    public SamlProtocolException(String statusCode, String message) {
        this(SamlConstants.STATUS_REQUESTER, statusCode, message, null);
    }

    public SamlProtocolException(String statusCode, String message, Throwable cause) {
        this(SamlConstants.STATUS_REQUESTER, statusCode, message, cause);
    }

    public SamlProtocolException(String topLevelStatus, String statusCode, String message, Throwable cause) {
        super(message, cause);
        this.topLevelStatus = topLevelStatus;
        this.statusCode = statusCode;
    }

    public static SamlProtocolException requester(String statusCode, String message) {
        return new SamlProtocolException(SamlConstants.STATUS_REQUESTER, statusCode, message, null);
    }

    public static SamlProtocolException responder(String statusCode, String message) {
        return new SamlProtocolException(SamlConstants.STATUS_RESPONDER, statusCode, message, null);
    }

    public static SamlProtocolException responder(String statusCode, String message, Throwable cause) {
        return new SamlProtocolException(SamlConstants.STATUS_RESPONDER, statusCode, message, cause);
    }

    public String getTopLevelStatus() {
        return topLevelStatus;
    }

    public String getStatusCode() {
        return statusCode;
    }
}
