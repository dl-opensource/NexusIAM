package com.nexusiam.policy.dsl;

import lombok.Getter;

import java.util.ArrayList;
import java.util.List;

/**
 * 策略 DSL 解析异常，携带全部结构化错误（含行列号），
 * 供语法校验接口直接返回给前端编辑器。
 */
@Getter
public class PolicySyntaxException extends RuntimeException {

    private final List<DslError> errors;

    public PolicySyntaxException(List<DslError> errors) {
        super(join(errors));
        this.errors = errors == null ? new ArrayList<>() : errors;
    }

    public PolicySyntaxException(DslError error) {
        this(new ArrayList<>(List.of(error)));
    }

    public PolicySyntaxException(int line, int column, String message) {
        this(DslError.error(line, column, message));
    }

    private static String join(List<DslError> errors) {
        if (errors == null || errors.isEmpty()) {
            return "策略语法错误";
        }
        StringBuilder sb = new StringBuilder();
        for (DslError e : errors) {
            if (sb.length() > 0) {
                sb.append('\n');
            }
            sb.append(e.format());
        }
        return sb.toString();
    }
}
