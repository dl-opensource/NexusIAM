package com.nexusiam.policy.dto;

/**
 * 结构化条件的运算符集合。与 DSL 运算符一一对应，
 * {@code IS_NULL / NOT_NULL / TRUTHY} 是 JSON 侧对 DSL 写法的简化形式。
 */
public enum ConditionOp {

    EQ("=="),
    NE("!="),
    GT(">"),
    GE(">="),
    LT("<"),
    LE("<="),
    IN("in"),
    NOT_IN("not in"),
    CONTAINS("contains"),
    CONTAINS_ANY("containsAny"),
    CONTAINS_ALL("containsAll"),
    MATCHES("matches"),
    NOT_MATCHES("not matches"),
    IN_CIDR("in cidr"),
    BETWEEN("between"),
    IS_NULL("is null"),
    NOT_NULL("is not null"),
    TRUTHY("");

    private final String symbol;

    ConditionOp(String symbol) {
        this.symbol = symbol;
    }

    /** DSL 中对应的运算符写法。 */
    public String symbol() {
        return symbol;
    }

    /** 无需右值的运算符。 */
    public boolean isUnarySuffix() {
        return this == IS_NULL || this == NOT_NULL || this == TRUTHY;
    }

    public boolean needsRight() {
        return !isUnarySuffix();
    }

    public static ConditionOp fromSymbol(String symbol) {
        if (symbol == null || symbol.isBlank()) {
            return null;
        }
        String normalized = symbol.trim();
        for (ConditionOp op : values()) {
            if (op.name().equalsIgnoreCase(normalized) || op.symbol.equalsIgnoreCase(normalized)) {
                return op;
            }
        }
        return null;
    }
}
