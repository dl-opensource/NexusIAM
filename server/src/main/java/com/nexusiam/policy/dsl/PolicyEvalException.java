package com.nexusiam.policy.dsl;

import lombok.Getter;

/**
 * 策略求值异常。区别于语法错误：语法合法但运行时越界（如步数超限、函数参数非法）。
 */
@Getter
public class PolicyEvalException extends RuntimeException {

    private final int line;
    private final int column;

    public PolicyEvalException(int line, int column, String message) {
        super(message);
        this.line = line;
        this.column = column;
    }

    public PolicyEvalException(int line, int column, String message, Throwable cause) {
        super(message, cause);
        this.line = line;
        this.column = column;
    }

    public DslError toError() {
        return DslError.error(line, column, getMessage());
    }
}
