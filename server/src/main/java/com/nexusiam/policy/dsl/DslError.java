package com.nexusiam.policy.dsl;

/**
 * 带行列号的策略语法/求值错误。
 */
public record DslError(int line, int column, String message, String severity) {

    public static final String SEVERITY_ERROR = "ERROR";
    public static final String SEVERITY_WARNING = "WARNING";

    public static DslError error(int line, int column, String message) {
        return new DslError(line, column, message, SEVERITY_ERROR);
    }

    public static DslError warning(int line, int column, String message) {
        return new DslError(line, column, message, SEVERITY_WARNING);
    }

    public String format() {
        return "第 " + line + " 行第 " + column + " 列：" + message;
    }

    @Override
    public String toString() {
        return format();
    }
}
