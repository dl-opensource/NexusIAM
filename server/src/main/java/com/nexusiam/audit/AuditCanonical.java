package com.nexusiam.audit;

import com.nexusiam.common.util.JsonUtils;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * 哈希链载荷的规范化规则。写入端 {@link AuditEvent#canonicalPayload()} 与校验端
 * {@code AuditService#rebuildPayload} 必须共用这一份实现，否则链校验恒不通过。
 *
 * <p>约束只有一条：<b>规范化必须对落库与回读的往返保持稳定</b>，因为校验端
 * 只能读取 MySQL 存储的值，而非写入时的内存对象。两处会被数据库改写：</p>
 * <ul>
 *   <li><b>时间</b>：{@code created_at} 是 {@code DATETIME(3)}，而 {@code LocalDateTime.now()}
 *       带微秒，MySQL 会四舍五入到毫秒；{@code LocalDateTime.toString()} 又按最短表示输出
 *       （.930 输出为 .93，整秒不带小数）。因此写入前先截断到毫秒，再统一用固定三位小数的
 *       {@link #TIME_FORMAT} 输出。</li>
 *   <li><b>JSON</b>：{@code detail} 是 JSON 列，MySQL 会按「先键长度、再键字节」重排对象键
 *       （写入 {@code {"riskScore":1,"geo":"x"}} 回读变成 {@code {"geo":"x","riskScore":1}}），
 *       而 {@code Map.of} 的遍历顺序本身未定义。因此两端都先序列化再反序列化，
 *       然后递归按键排序，得到与存储顺序无关的规范文本。</li>
 * </ul>
 */
final class AuditCanonical {

    /** 与 {@code created_at DATETIME(3)} 对齐：固定三位小数，不依赖 toString() 的最短表示。 */
    private static final DateTimeFormatter TIME_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS");

    private AuditCanonical() {
    }

    /** 写入前将时间截断到列精度，保证入库值与被哈希的值完全相同。 */
    static LocalDateTime toColumnPrecision(LocalDateTime value) {
        return value == null ? null : value.truncatedTo(ChronoUnit.MILLIS);
    }

    static String time(LocalDateTime value) {
        return value == null ? "" : toColumnPrecision(value).format(TIME_FORMAT);
    }

    static String json(Object value) {
        if (value == null) {
            return "";
        }
        String raw = JsonUtils.toJson(value);
        if (raw == null) {
            return "";
        }
        Object parsed = JsonUtils.parse(raw, Object.class);
        if (parsed == null) {
            return raw;
        }
        String canonical = JsonUtils.toJson(sortKeys(parsed));
        return canonical == null ? raw : canonical;
    }

    /** 递归把对象键排序；数组顺序原样保留（MySQL 不会重排数组）。 */
    private static Object sortKeys(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> sorted = new TreeMap<>();
            map.forEach((key, item) -> sorted.put(String.valueOf(key), sortKeys(item)));
            return sorted;
        }
        if (value instanceof Collection<?> collection) {
            List<Object> items = new ArrayList<>(collection.size());
            collection.forEach(item -> items.add(sortKeys(item)));
            return items;
        }
        if (value instanceof Object[] array) {
            List<Object> items = new ArrayList<>(array.length);
            for (Object item : array) {
                items.add(sortKeys(item));
            }
            return items;
        }
        return value;
    }
}
