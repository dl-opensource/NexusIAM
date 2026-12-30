package com.nexusiam.sdk.model;

/**
 * 变更用户状态。
 *
 * <p>状态间的可迁移关系由平台统一校验，传入不允许的目标状态返回业务错误，
 * 调用方不应自行复刻该状态机。</p>
 */
public class StatusChangeRequest {

    private String status;
    private String reason;

    public StatusChangeRequest() {
    }

    public StatusChangeRequest(String status) {
        this.status = status;
    }

    public String getStatus() {
        return status;
    }

    public StatusChangeRequest setStatus(String status) {
        this.status = status;
        return this;
    }

    public String getReason() {
        return reason;
    }

    public StatusChangeRequest setReason(String reason) {
        this.reason = reason;
        return this;
    }
}
