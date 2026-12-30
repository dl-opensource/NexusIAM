package com.nexusiam.sync.connector;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import lombok.Getter;

/**
 * 连接器异常。fatal=true 表示整个同步任务必须中止（连不上源、认证失败等），
 * fatal=false 表示单条记录失败，SyncEngine 记入 nxi_sync_log 后继续。
 */
@Getter
public class ConnectorException extends BizException {

    private final boolean fatal;

    public ConnectorException(String message) {
        this(ErrorCode.SYNC_FAILED, message, null, true);
    }

    public ConnectorException(ErrorCode errorCode, String message) {
        this(errorCode, message, null, true);
    }

    public ConnectorException(ErrorCode errorCode, String message, Throwable cause) {
        this(errorCode, message, cause, true);
    }

    public ConnectorException(ErrorCode errorCode, String message, Throwable cause, boolean fatal) {
        super(errorCode, message, cause);
        this.fatal = fatal;
    }

    public static ConnectorException connectFailed(String message, Throwable cause) {
        return new ConnectorException(ErrorCode.ID_SOURCE_CONNECT_FAILED, message, cause, true);
    }

    /** 单条记录级失败，不中止整个任务。 */
    public static ConnectorException record(String message, Throwable cause) {
        return new ConnectorException(ErrorCode.SYNC_FAILED, message, cause, false);
    }
}
