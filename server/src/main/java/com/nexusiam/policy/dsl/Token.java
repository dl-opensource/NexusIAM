package com.nexusiam.policy.dsl;

/**
 * 词法单元。line / column 均从 1 开始，用于把语法错误精确定位到编辑器行列。
 */
public record Token(TokenType type, String text, Object value, int line, int column) {

    public boolean is(TokenType other) {
        return type == other;
    }

    public String describe() {
        return switch (type) {
            case EOF -> "输入结尾";
            case STRING -> "字符串 \"" + text + "\"";
            case NUMBER -> "数字 " + text;
            case IDENT -> "标识符 " + text;
            default -> "'" + text + "'";
        };
    }
}
