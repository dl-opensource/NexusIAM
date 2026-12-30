package com.nexusiam.policy.dsl;

import com.nexusiam.policy.dsl.ast.Node;
import com.nexusiam.policy.dsl.ast.PolicyDocument;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * AST / PolicyDocument → DSL 文本的渲染器。
 *
 * <p>用于三件事：策略规范化（去掉书写差异后再比对版本 diff）、
 * 结构化 JSON 策略反生成等价 DSL、以及导入时补全 definition 字段。</p>
 */
public final class DslRenderer {

    private DslRenderer() {
    }

    public static String render(Node node) {
        StringBuilder sb = new StringBuilder();
        render(node, sb, false);
        return sb.toString();
    }

    private static void render(Node node, StringBuilder sb, boolean insideLogical) {
        if (node == null) {
            sb.append("null");
            return;
        }
        switch (node) {
            case Node.Literal literal -> sb.append(literalText(literal.value()));
            case Node.Variable variable -> sb.append(variable.path());
            case Node.ArrayLiteral array -> {
                sb.append('[');
                List<String> parts = new ArrayList<>(array.items().size());
                for (Node item : array.items()) {
                    parts.add(render(item));
                }
                sb.append(String.join(", ", parts));
                sb.append(']');
            }
            case Node.FunctionCall call -> {
                sb.append(call.name()).append('(');
                List<String> parts = new ArrayList<>(call.args().size());
                for (Node arg : call.args()) {
                    parts.add(render(arg));
                }
                sb.append(String.join(", ", parts)).append(')');
            }
            case Node.Unary unary -> {
                if (unary.op() == Node.Op.NOT) {
                    sb.append("not ");
                    render(unary.operand(), sb, true);
                } else {
                    sb.append('-');
                    render(unary.operand(), sb, false);
                }
            }
            case Node.Between between -> {
                render(between.value(), sb, false);
                sb.append(" between ");
                render(between.low(), sb, false);
                sb.append(" and ");
                render(between.high(), sb, false);
            }
            case Node.Binary binary -> renderBinary(binary, sb, insideLogical);
        }
    }

    private static void renderBinary(Node.Binary binary, StringBuilder sb, boolean insideLogical) {
        Node.Op op = binary.op();
        if (op.isLogical()) {
            if (insideLogical) {
                sb.append('(');
            }
            render(binary.left(), sb, true);
            sb.append(' ').append(op.symbol()).append(' ');
            render(binary.right(), sb, true);
            if (insideLogical) {
                sb.append(')');
            }
            return;
        }
        render(binary.left(), sb, false);
        if (op == Node.Op.IN_CIDR) {
            sb.append(" in cidr ").append(cidrArgument(binary.right()));
            return;
        }
        sb.append(' ').append(op.symbol()).append(' ');
        render(binary.right(), sb, false);
    }

    private static String cidrArgument(Node right) {
        if (right instanceof Node.FunctionCall call && "cidr".equals(call.name().toLowerCase(Locale.ROOT))
                && !call.args().isEmpty()) {
            return render(call.args().get(0));
        }
        return render(right);
    }

    static String literalText(Object value) {
        if (value == null) {
            return "null";
        }
        if (value instanceof String s) {
            return quote(s);
        }
        if (value instanceof Boolean || value instanceof Number) {
            return PolicyValues.asString(value);
        }
        if (value instanceof List<?> list) {
            List<String> parts = new ArrayList<>(list.size());
            for (Object item : list) {
                parts.add(literalText(item));
            }
            return "[" + String.join(", ", parts) + "]";
        }
        return quote(PolicyValues.asString(value));
    }

    static String quote(String value) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> sb.append(c);
            }
        }
        return sb.append('"').toString();
    }

    /** 渲染整条策略为规范 DSL 文本。 */
    public static String renderDocument(PolicyDocument doc) {
        StringBuilder sb = new StringBuilder();
        sb.append("policy ").append(quote(doc.getName() == null ? "" : doc.getName())).append(" {\n");
        appendMeta(sb, "description", doc.getDescription(), true);
        sb.append("  effect = ").append(doc.safeEffect()).append('\n');
        sb.append("  priority = ").append(doc.safePriority()).append('\n');
        appendList(sb, "resource", doc.getResources());
        appendList(sb, "action", doc.getActions());
        appendList(sb, "subjectType", doc.getSubjectTypes());
        appendList(sb, "resourceType", doc.getResourceTypes());
        appendList(sb, "stepUpFactors", doc.getStepUpFactors());
        appendMeta(sb, "obligation", doc.getObligation(), true);
        if (doc.getRiskThreshold() != null) {
            sb.append("  riskThreshold = ").append(doc.getRiskThreshold()).append('\n');
            if (doc.getRiskAction() != null) {
                sb.append("  riskAction = ").append(doc.getRiskAction()).append('\n');
            }
        }
        if (doc.getDryRun() != null) {
            sb.append("  dryRun = ").append(doc.getDryRun()).append('\n');
        }
        if (doc.getEnabled() != null) {
            sb.append("  enabled = ").append(doc.getEnabled()).append('\n');
        }
        if (doc.hasConditions()) {
            sb.append("\n  when {\n");
            for (int i = 0; i < doc.getWhenClauses().size(); i++) {
                sb.append("    ").append(render(doc.getWhenClauses().get(i)));
                if (i < doc.getWhenClauses().size() - 1) {
                    sb.append('\n');
                }
            }
            sb.append("\n  }\n");
        }
        sb.append("}\n");
        return sb.toString();
    }

    private static void appendMeta(StringBuilder sb, String key, String value, boolean quoted) {
        if (value == null || value.isBlank()) {
            return;
        }
        sb.append("  ").append(key).append(" = ").append(quoted ? quote(value) : value).append('\n');
    }

    private static void appendList(StringBuilder sb, String key, List<String> values) {
        if (values == null || values.isEmpty()) {
            return;
        }
        sb.append("  ").append(key);
        if (values.size() == 1) {
            sb.append(" = ").append(quote(values.get(0))).append('\n');
            return;
        }
        List<String> parts = new ArrayList<>(values.size());
        for (String value : values) {
            parts.add(quote(value));
        }
        sb.append(" in [").append(String.join(", ", parts)).append("]\n");
    }
}
