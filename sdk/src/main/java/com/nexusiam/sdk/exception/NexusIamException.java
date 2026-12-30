package com.nexusiam.sdk.exception;

/**
 * SDK 所有异常的基类。
 *
 * <p>继承 {@link RuntimeException} 而非受检异常：远程调用失败在调用方通常意味着本次业务操作失败，
 * 而不是需要逐层声明的可恢复状态。需要分支处理的调用方捕获具体子类。</p>
 */
public class NexusIamException extends RuntimeException {

    public NexusIamException(String message) {
        super(message);
    }

    public NexusIamException(String message, Throwable cause) {
        super(message, cause);
    }
}
