package com.nexusiam.ueba.vo;

import com.nexusiam.ueba.support.UebaConstants;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Builder;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 检测类型目录项。
 *
 * <p>前端配规则时需要知道选了 BRUTE_FORCE 之后该填哪些阈值。该信息只写在后端代码里会迫使前端
 * 硬编码一份副本并逐渐失配，因此目录接口把检测类型、中文名、关心的阈值键与各键默认值一起下发，
 * 让规则表单由后端驱动。</p>
 */
@Data
@Builder
@Schema(description = "检测类型定义")
public class DetectionTypeVO {

    @Schema(description = "检测类型编码")
    private String detectionType;

    @Schema(description = "中文名")
    private String label;

    @Schema(description = "检测逻辑说明，直接展示给配置规则的人")
    private String description;

    @Schema(description = "默认规则分类")
    private String category;

    @Schema(description = "默认严重度")
    private String severity;

    @Schema(description = "默认判定窗口（分钟）")
    private Integer windowMinutes;

    @Schema(description = "默认自动处置动作")
    private String autoAction;

    @Schema(description = "是否依赖行为基线；依赖基线的检测在基线未建立前不会告警")
    private boolean baselineRequired;

    @Schema(description = "是否支持事件驱动的实时检测，否则只在批量扫描时执行")
    private boolean realtime;

    @Schema(description = "可配置的阈值键及其中文说明")
    @Builder.Default
    private List<ThresholdHint> thresholds = new ArrayList<>();

    /** 一个阈值键的说明与默认值。 */
    @Data
    @Builder
    @Schema(description = "阈值项说明")
    public static class ThresholdHint {

        @Schema(description = "阈值键名，写入 nxi_alert_rule.threshold 的 JSON")
        private String key;

        @Schema(description = "中文名")
        private String label;

        @Schema(description = "取值类型：INT/DOUBLE/STRING_LIST")
        private String type;

        @Schema(description = "缺省时的兜底值")
        private Object defaultValue;
    }

    /** 检测类型的中文名，未知类型原样返回，避免脏数据显示成空白。 */
    public static String labelOf(String detectionType) {
        if (detectionType == null) {
            return "未知检测";
        }
        return UebaConstants.DETECTION_TYPE_LABELS.getOrDefault(detectionType.trim().toUpperCase(), detectionType);
    }

    /**
     * 把阈值 JSON 渲染成可读文本。
     *
     * <p>规则列表若只显示原始 {@code {"userFailures":5,"ipFailures":20}}，
     * 管理员无法快速判断规则松紧。这里按检测类型挑出它关心的键并加中文标签。</p>
     */
    public static List<String> summarize(String detectionType, Map<String, Object> threshold, Integer windowMinutes) {
        List<String> lines = new ArrayList<>();
        if (threshold == null || threshold.isEmpty()) {
            lines.add("使用系统默认阈值");
        } else {
            threshold.forEach((key, value) -> lines.add(thresholdLabel(key) + "：" + value));
        }
        if (windowMinutes != null && windowMinutes > 0) {
            lines.add("判定窗口：" + windowMinutes + " 分钟");
        }
        if (detectionType != null) {
            lines.add(0, "检测项：" + labelOf(detectionType));
        }
        return lines;
    }

    private static String thresholdLabel(String key) {
        if (key == null) {
            return "未知参数";
        }
        return switch (key) {
            case UebaConstants.TH_USER_FAILURES -> "单账号失败次数上限";
            case UebaConstants.TH_IP_FAILURES -> "单 IP 失败次数上限";
            case UebaConstants.TH_MIN_SAMPLES -> "最少历史样本数";
            case UebaConstants.TH_SIGMA -> "标准差倍数";
            case UebaConstants.TH_DORMANT_DAYS -> "休眠判定天数";
            case UebaConstants.TH_MIN_DISTANCE_KM -> "最小地理距离(公里)";
            case UebaConstants.TH_SENSITIVE_ROLES -> "敏感角色";
            case UebaConstants.TH_GRANT_COUNT -> "授权变更条数上限";
            case UebaConstants.TH_EXPORT_COUNT -> "导出操作条数上限";
            case UebaConstants.TH_EXPORT_ROWS -> "单次导出行数上限";
            case UebaConstants.TH_AGENT_SIGMA -> "工具调用标准差倍数";
            default -> key;
        };
    }
}
