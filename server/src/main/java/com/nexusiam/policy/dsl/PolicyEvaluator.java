package com.nexusiam.policy.dsl;

import com.nexusiam.policy.dsl.ast.Node;

import java.time.LocalDateTime;
import java.time.LocalTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * AST 求值器。无状态、线程安全，所有可变状态都在 {@link EvalContext} 中。
 */
public final class PolicyEvaluator {

    private static final Map<String, Integer> FUNCTION_ARITY = Map.of(
            "cidr", 1,
            "count", 1,
            "len", 1,
            "lower", 1,
            "upper", 1,
            "daysbetween", 2,
            "now", 0,
            "intimerange", 2,
            "onbehalfof", 0);

    private PolicyEvaluator() {
    }

    /** 把条件节点求值为布尔值。 */
    public static boolean evalCondition(Node node, EvalContext ctx) {
        return PolicyValues.truthy(eval(node, ctx));
    }

    public static Object eval(Node node, EvalContext ctx) {
        if (node == null) {
            return null;
        }
        ctx.tick(node.line(), node.column());
        return switch (node) {
            case Node.Literal literal -> literal.value();
            case Node.Variable variable -> ctx.resolve(variable.segments());
            case Node.ArrayLiteral array -> {
                List<Object> items = new ArrayList<>(array.items().size());
                for (Node item : array.items()) {
                    items.add(eval(item, ctx));
                }
                yield items;
            }
            case Node.Unary unary -> evalUnary(unary, ctx);
            case Node.Between between -> evalBetween(between, ctx);
            case Node.Binary binary -> evalBinary(binary, ctx);
            case Node.FunctionCall call -> evalFunction(call, ctx);
        };
    }

    private static Object evalUnary(Node.Unary node, EvalContext ctx) {
        Object value = eval(node.operand(), ctx);
        return switch (node.op()) {
            case NOT -> !PolicyValues.truthy(value);
            case NEG -> {
                Double number = PolicyValues.asNumber(value);
                yield number == null ? null : -number;
            }
            default -> value;
        };
    }

    private static Object evalBetween(Node.Between node, EvalContext ctx) {
        Object value = eval(node.value(), ctx);
        Object low = eval(node.low(), ctx);
        Object high = eval(node.high(), ctx);
        // 允许反写区间（between 21 and 9），先按上下界本身归一化
        Integer boundsOrder = PolicyValues.compare(low, high);
        if (boundsOrder != null && boundsOrder > 0) {
            Object swap = low;
            low = high;
            high = swap;
        }
        Integer toLow = PolicyValues.compare(value, low);
        Integer toHigh = PolicyValues.compare(value, high);
        if (toLow == null || toHigh == null) {
            return false;
        }
        return toLow >= 0 && toHigh <= 0;
    }

    private static Object evalBinary(Node.Binary node, EvalContext ctx) {
        switch (node.op()) {
            case AND -> {
                if (!PolicyValues.truthy(eval(node.left(), ctx))) {
                    return false;
                }
                return PolicyValues.truthy(eval(node.right(), ctx));
            }
            case OR -> {
                if (PolicyValues.truthy(eval(node.left(), ctx))) {
                    return true;
                }
                return PolicyValues.truthy(eval(node.right(), ctx));
            }
            default -> {
            }
        }
        Object left = eval(node.left(), ctx);
        Object right = eval(node.right(), ctx);
        ctx.tick(collectionCost(left) + collectionCost(right), node.line(), node.column());
        Node.Op op = node.op();
        if (op == Node.Op.GT || op == Node.Op.GE || op == Node.Op.LT || op == Node.Op.LE) {
            Integer cmp = PolicyValues.compare(left, right);
            if (cmp == null) {
                return false;
            }
            return switch (op) {
                case GT -> cmp > 0;
                case GE -> cmp >= 0;
                case LT -> cmp < 0;
                default -> cmp <= 0;
            };
        }
        return switch (op) {
            case EQ -> PolicyValues.equals(left, right);
            case NE -> !PolicyValues.equals(left, right);
            case IN -> PolicyValues.in(right, left);
            case NOT_IN -> left != null && !PolicyValues.in(right, left);
            case IN_CIDR -> right instanceof CidrSet cidr && cidr.matches(left);
            case CONTAINS -> PolicyValues.contains(left, right);
            case CONTAINS_ANY -> PolicyValues.containsAny(left, right);
            case CONTAINS_ALL -> PolicyValues.containsAll(left, right);
            case MATCHES -> PolicyValues.matchesAny(left, right);
            case NOT_MATCHES -> left != null && !PolicyValues.matchesAny(left, right);
            default -> false;
        };
    }

    private static int collectionCost(Object value) {
        if (value instanceof List<?> list) {
            return list.size();
        }
        if (value instanceof java.util.Collection<?> collection) {
            return collection.size();
        }
        if (value instanceof Map<?, ?> map) {
            return map.size();
        }
        return 0;
    }

    private static Object evalFunction(Node.FunctionCall call, EvalContext ctx) {
        String name = call.name() == null ? "" : call.name().toLowerCase(Locale.ROOT);
        Integer expected = FUNCTION_ARITY.get(name);
        if (expected == null) {
            throw new PolicyEvalException(call.line(), call.column(),
                    "未知的内置函数 " + call.name() + "()，可用函数："
                            + String.join(", ", "cidr", "count", "len", "lower", "upper",
                            "daysBetween", "now", "inTimeRange", "onBehalfOf"));
        }
        int minimum = "intimerange".equals(name) ? 2 : expected;
        int maximum = "intimerange".equals(name) ? 3 : expected;
        int actual = call.args().size();
        if (actual < minimum || actual > maximum) {
            throw new PolicyEvalException(call.line(), call.column(),
                    "函数 " + call.name() + "() 需要 " + (minimum == maximum ? String.valueOf(minimum)
                            : minimum + " 到 " + maximum) + " 个参数，实际 " + actual + " 个");
        }
        List<Object> args = new ArrayList<>(call.args().size());
        for (Node arg : call.args()) {
            args.add(eval(arg, ctx));
        }
        return switch (name) {
            case "cidr" -> {
                List<String> patterns = new ArrayList<>();
                for (Object arg : args) {
                    for (Object item : PolicyValues.asCollection(arg)) {
                        if (item != null) {
                            patterns.add(String.valueOf(item).trim());
                        }
                    }
                }
                if (patterns.isEmpty()) {
                    throw new PolicyEvalException(call.line(), call.column(), "cidr() 需要至少一个网段参数");
                }
                yield new CidrSet(patterns);
            }
            case "count", "len" -> PolicyValues.length(args.get(0));
            case "lower" -> PolicyValues.lower(args.get(0));
            case "upper" -> PolicyValues.upper(args.get(0));
            case "daysbetween" -> PolicyValues.daysBetween(args.get(0), args.get(1));
            case "now" -> ctx.now();
            case "intimerange" -> inTimeRange(args, ctx, call);
            case "onbehalfof" -> {
                Object delegated = ctx.resolve(List.of("subject", "onBehalfOf"));
                yield delegated == null ? ctx.resolve(List.of("subject", "onbehalfof")) : delegated;
            }
            default -> throw new PolicyEvalException(call.line(), call.column(), "函数 " + name + " 尚未实现");
        };
    }

    /**
     * inTimeRange("09:00","18:00") 判断当前时刻是否在时段内，支持跨零点（如 "22:00","06:00"）。
     * 可选第三个参数显式指定被检查的时刻。
     */
    private static boolean inTimeRange(List<Object> args, EvalContext ctx, Node.FunctionCall call) {
        LocalTime from = parseTime(args.get(0), call, 1);
        LocalTime to = parseTime(args.get(1), call, 2);
        LocalTime current = args.size() > 2
                ? parseTime(args.get(2), call, 3)
                : currentLocalTime(ctx);
        if (from == null || to == null || current == null) {
            return false;
        }
        if (from.equals(to)) {
            return true;
        }
        if (from.isBefore(to)) {
            return !current.isBefore(from) && !current.isAfter(to);
        }
        return !current.isBefore(from) || !current.isAfter(to);
    }

    private static LocalTime currentLocalTime(EvalContext ctx) {
        Object hour = ctx.resolve(List.of("environment", "hour"));
        Object minute = ctx.resolve(List.of("environment", "minute"));
        Double h = PolicyValues.asNumber(hour);
        Double m = PolicyValues.asNumber(minute);
        if (h != null) {
            int hh = (int) Math.floor(h);
            int mm = m == null ? 0 : (int) Math.floor(m);
            if (hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59) {
                return LocalTime.of(hh, mm);
            }
        }
        LocalDateTime dateTime = ctx.currentDateTime();
        return dateTime == null ? null : dateTime.toLocalTime();
    }

    private static LocalTime parseTime(Object value, Node.FunctionCall call, int index) {
        if (value == null) {
            return null;
        }
        if (value instanceof LocalTime time) {
            return time;
        }
        if (value instanceof LocalDateTime dateTime) {
            return dateTime.toLocalTime();
        }
        String text = String.valueOf(value).trim();
        try {
            if (text.contains(":")) {
                String[] parts = text.split(":");
                return LocalTime.of(Integer.parseInt(parts[0].trim()), Integer.parseInt(parts[1].trim()));
            }
            int hour = Integer.parseInt(text);
            return LocalTime.of(hour, 0);
        } catch (Exception e) {
            throw new PolicyEvalException(call.line(), call.column(),
                    "inTimeRange() 第 " + index + " 个参数不是合法时刻：" + text, e);
        }
    }
}
