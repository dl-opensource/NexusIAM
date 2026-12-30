package com.nexusiam.ueba.support;

import com.nexusiam.common.util.JsonUtils;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 规则阈值解析。
 *
 * <p>{@code nxi_alert_rule.threshold} 是一个 JSON 列，键名见 {@link UebaConstants} 的
 * {@code TH_*} 常量。本类把「JSON 里未写 / 写成字符串 / 写成 null / 写成负数」
 * 这些实际会出现的情况收敛到一处：任何一种都退回全局默认值，而不是抛异常使整轮扫描失败。
 * 一条被运维手工改错的规则不应导致其余规则一并中止。</p>
 */
public final class Thresholds {

    private final Map<String, Object> raw;

    private Thresholds(Map<String, Object> raw) {
        this.raw = raw;
    }

    /** 解析规则的 threshold JSON。入参为 null 或空串时得到一个全走默认值的实例。 */
    public static Thresholds of(String thresholdJson) {
        return new Thresholds(JsonUtils.toMap(thresholdJson));
    }

    public static Thresholds of(Map<String, Object> threshold) {
        return new Thresholds(threshold == null ? Map.of() : threshold);
    }

    /** 取整数阈值；缺失、非数字或超出 [min,max] 时返回 defaultValue。 */
    public int intOf(String key, int defaultValue, int min, int max) {
        Object value = raw.get(key);
        if (value == null) {
            return defaultValue;
        }
        try {
            int parsed = value instanceof Number number
                    ? number.intValue()
                    : Integer.parseInt(String.valueOf(value).trim());
            return Math.max(min, Math.min(max, parsed));
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    /** 取浮点阈值；缺失或非法时返回 defaultValue。 */
    public double doubleOf(String key, double defaultValue, double min, double max) {
        Object value = raw.get(key);
        if (value == null) {
            return defaultValue;
        }
        try {
            double parsed = value instanceof Number number
                    ? number.doubleValue()
                    : Double.parseDouble(String.valueOf(value).trim());
            if (Double.isNaN(parsed) || Double.isInfinite(parsed)) {
                return defaultValue;
            }
            return Math.max(min, Math.min(max, parsed));
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    /**
     * 取字符串列表阈值。同时兼容 JSON 数组与逗号分隔字符串两种写法——
     * 运维在数据库里手改这一列时写 {@code "A,B"} 的概率不低于写 {@code ["A","B"]}。
     */
    public List<String> listOf(String key, Collection<String> defaults) {
        Object value = raw.get(key);
        List<String> result = new ArrayList<>();
        if (value instanceof Collection<?> collection) {
            for (Object item : collection) {
                addIfPresent(result, item);
            }
        } else if (value != null) {
            for (String part : String.valueOf(value).split(",")) {
                addIfPresent(result, part);
            }
        }
        if (result.isEmpty() && defaults != null) {
            for (Object item : defaults) {
                addIfPresent(result, item);
            }
        }
        return result;
    }

    /** 是否显式配置了某个键，用于在解释文本里说明「阈值来自规则还是来自全局默认」。 */
    public boolean has(String key) {
        return raw.containsKey(key) && raw.get(key) != null;
    }

    /** 原始映射的只读视图，直接作为告警证据落库，便于事后复盘当时的阈值到底是什么。 */
    public Map<String, Object> raw() {
        return raw;
    }

    /** 去重且保序，用于把多个来源的角色编码合并成一个列表。 */
    public static Set<String> distinct(Collection<String> values) {
        Set<String> result = new LinkedHashSet<>();
        if (values != null) {
            for (String value : values) {
                if (value != null && !value.isBlank()) {
                    result.add(value.trim());
                }
            }
        }
        return result;
    }

    private void addIfPresent(List<String> target, Object item) {
        if (item == null) {
            return;
        }
        String text = String.valueOf(item).trim();
        if (!text.isEmpty() && !target.contains(text)) {
            target.add(text);
        }
    }
}
