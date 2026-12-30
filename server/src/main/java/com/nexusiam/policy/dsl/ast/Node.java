package com.nexusiam.policy.dsl.ast;

import java.util.List;

/**
 * 策略 DSL 抽象语法树。所有节点携带源文本行列号，
 * 求值出错时可回溯到具体位置。
 */
public sealed interface Node
        permits Node.Literal, Node.Variable, Node.FunctionCall, Node.Unary,
        Node.Binary, Node.Between, Node.ArrayLiteral {

    int line();

    int column();

    /** 字面量：字符串 / 数字 / 布尔 / null */
    record Literal(Object value, int line, int column) implements Node {
    }

    /** 变量引用，path 为点分命名空间，如 subject.attributes.dept */
    record Variable(String path, List<String> segments, int line, int column) implements Node {
    }

    /** 内置函数调用，如 cidr("10.0.0.0/8") */
    record FunctionCall(String name, List<Node> args, int line, int column) implements Node {
    }

    /** 一元运算：not / 负号 */
    record Unary(Op op, Node operand, int line, int column) implements Node {
    }

    /** 二元运算：比较、逻辑、集合 */
    record Binary(Op op, Node left, Node right, int line, int column) implements Node {
    }

    /** between a and b（闭区间） */
    record Between(Node value, Node low, Node high, int line, int column) implements Node {
    }

    /** 数组字面量 ["a", "b"] */
    record ArrayLiteral(List<Node> items, int line, int column) implements Node {
    }

    enum Op {
        EQ("=="),
        NE("!="),
        GT(">"),
        GE(">="),
        LT("<"),
        LE("<="),
        AND("and"),
        OR("or"),
        NOT("not"),
        NEG("-"),
        IN("in"),
        NOT_IN("not in"),
        CONTAINS("contains"),
        CONTAINS_ANY("containsAny"),
        CONTAINS_ALL("containsAll"),
        MATCHES("matches"),
        NOT_MATCHES("not matches"),
        IN_CIDR("in cidr");

        private final String symbol;

        Op(String symbol) {
            this.symbol = symbol;
        }

        public String symbol() {
            return symbol;
        }

        public boolean isLogical() {
            return this == AND || this == OR;
        }

        public boolean isSet() {
            return switch (this) {
                case IN, NOT_IN, CONTAINS, CONTAINS_ANY, CONTAINS_ALL, MATCHES, NOT_MATCHES, IN_CIDR -> true;
                default -> false;
            };
        }
    }
}
