package com.nexusiam.ueba.support;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.List;

/**
 * 时间入参的宽松解析。
 *
 * <p>GET 查询参数走 Spring 的 {@code WebConversionService}（默认 ISO），
 * POST 请求体走 Jackson（{@code application.yml} 里配的是 {@code yyyy-MM-dd HH:mm:ss}），
 * 同一个「时间范围」在两条路径上的合法写法并不一致。服务端接受几种常见写法，
 * 不要求前端区分该差异：安全控制台的时间筛选框是排障时使用最频繁的入口，
 * 因格式问题返回 400 会直接阻断运维操作。</p>
 */
public final class UebaTime {

    /** 支持的写法，按从严到宽排列；ISO 由 {@code LocalDateTime.parse} 兜底。 */
    private static final List<DateTimeFormatter> FORMATTERS = List.of(
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"),
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm"),
            DateTimeFormatter.ofPattern("yyyy/MM/dd HH:mm:ss"),
            DateTimeFormatter.ofPattern("yyyyMMddHHmmss"));

    private UebaTime() {
    }

    /**
     * 解析时间字符串，空值返回 null。
     *
     * <p>只给日期（{@code yyyy-MM-dd}）时按当天 00:00:00 处理，
     * 因为「查 9 月 1 日之后的告警」这种表达里，调用方想的就是当天零点。</p>
     */
    public static LocalDateTime parse(String text) {
        if (text == null || text.isBlank()) {
            return null;
        }
        String value = text.trim();
        try {
            return LocalDateTime.parse(value);
        } catch (DateTimeParseException ignored) {
            // 继续尝试其它写法，全部失败后统一在下面报错
        }
        for (DateTimeFormatter formatter : FORMATTERS) {
            try {
                return LocalDateTime.parse(value, formatter);
            } catch (DateTimeParseException ignored) {
                // 同上
            }
        }
        try {
            return LocalDate.parse(value).atStartOfDay();
        } catch (DateTimeParseException e) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "时间格式无法识别：" + text + "，支持 yyyy-MM-dd[ HH:mm[:ss]] 或 ISO-8601");
        }
    }

    /**
     * 解析区间上界。只给日期时补到当天 23:59:59.999999999，
     * 否则「查到 9 月 1 日」会漏掉 9 月 1 日全天的数据——这是时间筛选最常见的隐性 bug。
     */
    public static LocalDateTime parseEnd(String text) {
        if (text == null || text.isBlank()) {
            return null;
        }
        String value = text.trim();
        if (value.length() == 10) {
            try {
                return LocalDate.parse(value).atTime(23, 59, 59, 999_999_999);
            } catch (DateTimeParseException ignored) {
                // 交给 parse 报出统一错误
            }
        }
        return parse(value);
    }

    /** 校验区间顺序，起止颠倒时给出明确提示而不是返回空结果集让人以为没有告警。 */
    public static void assertOrdered(LocalDateTime from, LocalDateTime to) {
        if (from != null && to != null && from.isAfter(to)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "起始时间不能晚于结束时间");
        }
    }

    /** 回溯若干分钟得到窗口起点。 */
    public static LocalDateTime minutesAgo(int minutes) {
        return LocalDateTime.now().minusMinutes(Math.max(0, minutes));
    }

    /** 回溯若干天得到窗口起点。 */
    public static LocalDateTime daysAgo(int days) {
        return LocalDateTime.now().minusDays(Math.max(0, days));
    }
}
