package com.nexusiam.mfa.impl;

import com.nexusiam.common.util.JsonUtils;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.LocalTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * CONDITIONAL 模式的条件求值。conditions 为 JSON，支持的键：
 * logic(ANY/ALL)、ipRanges、excludeIpRanges、countries、excludeCountries、
 * timeRanges([{start:"22:00",end:"06:00"}])、daysOfWeek(1=周一..7=周日)、
 * complianceStatus、newDevice、trustedDevice、appSensitivity、minRiskScore。
 * 空条件视为不匹配（避免对全量用户生效）。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class MfaConditionEvaluator {

    public static final String LOGIC_ANY = "ANY";
    public static final String LOGIC_ALL = "ALL";

    @Data
    @Builder
    public static class ConditionInput {
        private String ip;
        private String country;
        private String appSensitivity;
        private String complianceStatus;
        private boolean newDevice;
        private boolean trustedDevice;
        private int riskScore;
        private Integer dayOfWeek;
        private Integer hour;
        private Integer minute;
    }

    @Data
    @Builder
    public static class ConditionResult {
        private boolean matched;
        private List<String> reasons;
        private List<String> missed;
    }

    public ConditionResult evaluate(String conditionsJson, ConditionInput input) {
        Map<String, Object> conditions = parse(conditionsJson);
        if (conditions.isEmpty()) {
            return ConditionResult.builder().matched(false)
                    .reasons(new ArrayList<>()).missed(new ArrayList<>()).build();
        }
        ConditionInput safe = input == null ? ConditionInput.builder().build() : input;
        boolean all = LOGIC_ALL.equalsIgnoreCase(stringOf(conditions.get("logic"), LOGIC_ANY));

        List<String> reasons = new ArrayList<>();
        List<String> missed = new ArrayList<>();

        check(reasons, missed, excludeRanges(conditions.get("excludeIpRanges"), safe.getIp()),
                "来源 IP 不在排除名单内");
        check(reasons, missed, matchRanges(conditions.get("ipRanges"), safe.getIp()),
                "来源 IP 命中配置网段");
        check(reasons, missed, matchValues(conditions.get("countries"), safe.getCountry(), true),
                "登录地区命中配置国家/地区");
        check(reasons, missed, matchValues(conditions.get("excludeCountries"), safe.getCountry(), false),
                "登录地区不在排除名单内");
        check(reasons, missed, matchTimeRange(conditions.get("timeRanges"), safe),
                "登录时间落在配置时段内");
        check(reasons, missed, matchDaysOfWeek(conditions.get("daysOfWeek"), safe.getDayOfWeek()),
                "登录日期命中配置的星期");
        check(reasons, missed, matchValues(conditions.get("complianceStatus"), safe.getComplianceStatus(), true),
                "设备合规状态命中配置");
        check(reasons, missed, matchBoolean(conditions.get("newDevice"), safe.isNewDevice()),
                "本次登录来自新设备");
        check(reasons, missed, matchBoolean(conditions.get("trustedDevice"), safe.isTrustedDevice()),
                "可信设备状态命中配置");
        check(reasons, missed, matchValues(conditions.get("appSensitivity"), safe.getAppSensitivity(), true),
                "应用敏感度命中配置");
        check(reasons, missed, matchMinRisk(conditions.get("minRiskScore"), safe.getRiskScore()),
                "风险分达到配置阈值");

        boolean matched;
        if (all) {
            matched = missed.isEmpty() && !reasons.isEmpty();
        } else {
            matched = exclusionSatisfied(missed)
                    && reasons.stream().anyMatch(reason -> !reason.startsWith(EXCLUDE_PREFIX));
        }
        return ConditionResult.builder().matched(matched).reasons(reasons).missed(missed).build();
    }

    private static final String EXCLUDE_PREFIX = "[排除项] ";

    /** 排除项一旦未通过，无论 ANY 还是 ALL 都不匹配。 */
    private static boolean exclusionSatisfied(List<String> missed) {
        for (String item : missed) {
            if (item.startsWith(EXCLUDE_PREFIX)) {
                return false;
            }
        }
        return true;
    }

    private void check(List<String> reasons, List<String> missed, ClauseResult clause, String label) {
        if (clause.skipped()) {
            return;
        }
        String text = clause.exclusion() ? EXCLUDE_PREFIX + label : label;
        if (clause.matched()) {
            reasons.add(text);
        } else {
            missed.add(text);
        }
    }

    private record ClauseResult(boolean matched, boolean exclusion, boolean skipped) {
    }

    private static ClauseResult skip() {
        return new ClauseResult(false, false, true);
    }

    private ClauseResult excludeRanges(Object value, String ip) {
        List<String> ranges = stringList(value);
        if (ranges.isEmpty()) {
            return skip();
        }
        boolean hit = ranges.stream().anyMatch(range -> ipMatches(range, ip));
        return new ClauseResult(!hit, true, false);
    }

    private ClauseResult matchRanges(Object value, String ip) {
        List<String> ranges = stringList(value);
        if (ranges.isEmpty()) {
            return skip();
        }
        boolean hit = ranges.stream().anyMatch(range -> ipMatches(range, ip));
        return new ClauseResult(hit, false, false);
    }

    private static boolean ipMatches(String ipOrCidr, String ip) {
        return com.nexusiam.risk.impl.IpReputationService.matches(ipOrCidr, ip);
    }

    /** positive=false 表示排除类条件：不在列表内才判定通过。 */
    private ClauseResult matchValues(Object value, String actual, boolean positive) {
        List<String> expected = stringList(value);
        if (expected.isEmpty()) {
            return skip();
        }
        boolean hit = actual != null && expected.stream()
                .anyMatch(item -> item.equalsIgnoreCase(actual.trim()));
        return new ClauseResult(positive ? hit : !hit, !positive, false);
    }

    private ClauseResult matchBoolean(Object value, boolean actual) {
        if (value == null) {
            return skip();
        }
        Boolean expected = booleanOf(value);
        if (expected == null) {
            return skip();
        }
        return new ClauseResult(expected == actual, false, false);
    }

    private ClauseResult matchMinRisk(Object value, int riskScore) {
        Integer threshold = intOf(value);
        if (threshold == null) {
            return skip();
        }
        return new ClauseResult(riskScore >= threshold, false, false);
    }

    private ClauseResult matchDaysOfWeek(Object value, Integer dayOfWeek) {
        List<Integer> expected = intList(value);
        if (expected.isEmpty()) {
            return skip();
        }
        int actual = dayOfWeek == null ? java.time.LocalDate.now().getDayOfWeek().getValue() : dayOfWeek;
        return new ClauseResult(expected.contains(actual), false, false);
    }

    private ClauseResult matchTimeRange(Object value, ConditionInput input) {
        List<Map<String, Object>> ranges = mapList(value);
        if (ranges.isEmpty()) {
            return skip();
        }
        LocalTime now = LocalTime.of(
                input.getHour() == null ? java.time.LocalTime.now().getHour() : input.getHour(),
                input.getMinute() == null ? java.time.LocalTime.now().getMinute() : input.getMinute());
        for (Map<String, Object> range : ranges) {
            LocalTime start = timeOf(range.get("start"));
            LocalTime end = timeOf(range.get("end"));
            if (start == null || end == null) {
                continue;
            }
            if (start.isAfter(end)) {
                // 跨零点时段，如 22:00 - 06:00
                if (!now.isBefore(start) || !now.isAfter(end)) {
                    return new ClauseResult(true, false, false);
                }
            } else if (!now.isBefore(start) && !now.isAfter(end)) {
                return new ClauseResult(true, false, false);
            }
        }
        return new ClauseResult(false, false, false);
    }

    private static LocalTime timeOf(Object value) {
        if (value == null) {
            return null;
        }
        String text = String.valueOf(value).trim();
        try {
            if (text.length() <= 2) {
                return LocalTime.of(Integer.parseInt(text), 0);
            }
            String[] parts = text.split(":");
            return LocalTime.of(Integer.parseInt(parts[0].trim()),
                    parts.length > 1 ? Integer.parseInt(parts[1].trim()) : 0);
        } catch (Exception e) {
            return null;
        }
    }

    public static Map<String, Object> parse(String conditionsJson) {
        if (conditionsJson == null || conditionsJson.isBlank()) {
            return Map.of();
        }
        try {
            Map<String, Object> parsed = JsonUtils.toMap(conditionsJson);
            return parsed == null ? Map.of() : parsed;
        } catch (Exception e) {
            log.warn("MFA 条件策略 JSON 解析失败: {}", e.getMessage());
            return Map.of();
        }
    }

    private static String stringOf(Object value, String fallback) {
        return value == null ? fallback : String.valueOf(value);
    }

    private static Boolean booleanOf(Object value) {
        if (value instanceof Boolean bool) {
            return bool;
        }
        if (value instanceof Number number) {
            return number.intValue() != 0;
        }
        if (value instanceof String text) {
            return Boolean.parseBoolean(text.trim());
        }
        return null;
    }

    private static Integer intOf(Object value) {
        if (value instanceof Number number) {
            return number.intValue();
        }
        if (value instanceof String text && !text.isBlank()) {
            try {
                return Integer.valueOf(text.trim());
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return null;
    }

    private static List<String> stringList(Object value) {
        List<String> result = new ArrayList<>();
        if (value instanceof List<?> list) {
            for (Object item : list) {
                if (item != null && !String.valueOf(item).isBlank()) {
                    result.add(String.valueOf(item).trim());
                }
            }
        } else if (value instanceof String text && !text.isBlank()) {
            for (String item : text.split(",")) {
                if (!item.isBlank()) {
                    result.add(item.trim());
                }
            }
        }
        return result;
    }

    private static List<Integer> intList(Object value) {
        List<Integer> result = new ArrayList<>();
        for (String item : stringList(value)) {
            Integer parsed = intOf(item);
            if (parsed != null) {
                result.add(parsed);
            }
        }
        return result;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> mapList(Object value) {
        List<Map<String, Object>> result = new ArrayList<>();
        if (value instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?> map) {
                    result.add((Map<String, Object>) map);
                }
            }
        }
        return result;
    }
}
