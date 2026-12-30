package com.nexusiam.policy.dsl;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 一次策略求值的运行时上下文：变量命名空间 + 步数预算 + 墙钟时限。
 *
 * <p>步数上限用于阻断恶意或病态策略（超深层嵌套、超大集合展开）耗尽 PDP 资源。
 * 步数只约束<b>操作次数</b>，不约束单次操作的耗时——一次超大集合展开或
 * 一次跨大集合的 count 可能耗时数百毫秒，而步数只增加一。因此另设墙钟时限：
 * 两个预算任一触顶即中断求值，PDP 的延迟才有上界。</p>
 */
public final class EvalContext {

    private final Map<String, Object> variables;
    private final int maxSteps;
    private final LocalDateTime now;
    private final long timeoutMillis;
    /** 0 表示不设时限（直接构造上下文的单元测试使用该取值）。 */
    private final long deadlineNanos;
    private int steps;

    public EvalContext(Map<String, Object> variables, int maxSteps) {
        this(variables, maxSteps, 0L);
    }

    public EvalContext(Map<String, Object> variables, int maxSteps, long timeoutMillis) {
        this.variables = variables == null ? new LinkedHashMap<>() : variables;
        this.maxSteps = maxSteps <= 0 ? 2000 : maxSteps;
        this.now = LocalDateTime.now();
        this.timeoutMillis = Math.max(0L, timeoutMillis);
        this.deadlineNanos = this.timeoutMillis == 0L ? 0L
                : System.nanoTime() + this.timeoutMillis * 1_000_000L;
    }

    public LocalDateTime now() {
        return now;
    }

    public int steps() {
        return steps;
    }

    public void tick(int line, int column) {
        tick(1, line, column);
    }

    public void tick(int cost, int line, int column) {
        steps += cost;
        if (steps > maxSteps) {
            throw new PolicyEvalException(line, column,
                    "策略求值步数超过上限 " + maxSteps + "，已中断（请简化条件或缩小集合范围）");
        }
        // 用差值而不是直接比大小：nanoTime 的原点未定义，差值形式在回绕时仍然正确
        if (deadlineNanos != 0L && System.nanoTime() - deadlineNanos >= 0L) {
            throw new PolicyEvalException(line, column,
                    "策略求值超过时限 " + timeoutMillis + "ms，已中断（请缩小集合范围或拆分策略）");
        }
    }

    /** 按点分路径解析变量，缺失返回 null。 */
    public Object resolve(String dottedPath) {
        return resolve(List.of(dottedPath.split("\\.")));
    }

    public Object resolve(List<String> segments) {
        Object current = variables;
        for (String segment : segments) {
            if (current == null) {
                return null;
            }
            if (current instanceof Map<?, ?> map) {
                current = lookup(map, segment);
            } else if (current instanceof Collection<?> collection) {
                current = lookupInCollection(collection, segment);
            } else {
                return null;
            }
        }
        return current;
    }

    private Object lookup(Map<?, ?> map, String key) {
        if (map.containsKey(key)) {
            return map.get(key);
        }
        String lower = key.toLowerCase(Locale.ROOT);
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            if (entry.getKey() != null && lower.equals(String.valueOf(entry.getKey()).toLowerCase(Locale.ROOT))) {
                return entry.getValue();
            }
        }
        return null;
    }

    /** 允许对集合直接写 size / count / isEmpty 之类的伪属性。 */
    private Object lookupInCollection(Collection<?> collection, String key) {
        return switch (key.toLowerCase(Locale.ROOT)) {
            case "size", "count", "length", "len" -> collection.size();
            case "isempty" -> collection.isEmpty();
            default -> null;
        };
    }

    /** 求值使用的「当前时刻」：优先取 environment 传入的时间，否则用服务端时钟。 */
    public LocalDateTime currentDateTime() {
        Object override = resolve(List.of("environment", "now"));
        LocalDateTime parsed = PolicyValues.asDateTime(override);
        if (parsed != null) {
            return parsed;
        }
        return now;
    }

    public Map<String, Object> variables() {
        return variables;
    }
}
