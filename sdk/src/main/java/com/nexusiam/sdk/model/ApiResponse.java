package com.nexusiam.sdk.model;

/**
 * 平台所有接口的统一信封。
 *
 * <p>字段顺序与服务端 {@code R} 一致，便于对照抓包结果。判定成败依据 {@link #code()}，
 * 不依据 HTTP 状态码：业务错误（参数校验失败、权限点不存在等）一律为 HTTP 200
 * 加非零 {@code code}，仅认证授权失败会同时改为 401/403。</p>
 *
 * @param code      业务状态码，0 表示成功
 * @param message   可读说明，成功时可能为 null
 * @param data      业务数据，删除类接口可能没有
 * @param traceId   服务端链路追踪 ID，报障时提供
 * @param timestamp 服务端时间戳（毫秒）
 */
public record ApiResponse<T>(int code, String message, T data, String traceId, long timestamp) {

    public boolean isSuccess() {
        return code == 0;
    }

    /** 成功但无数据体时用于取空值，避免调用方逐处判空。 */
    public T dataOrNull() {
        return data;
    }
}
