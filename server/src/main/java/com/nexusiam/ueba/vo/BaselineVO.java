package com.nexusiam.ueba.vo;

import com.nexusiam.ueba.entity.UebaBaselineEntity;
import com.nexusiam.ueba.support.UebaConstants;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 行为基线响应。
 *
 * <p>不直接返回实体：实体里的 {@code bucketKey} 对管理员来说是一串裸值
 * （{@code H07}、设备指纹哈希），必须配上中文标签才读得懂。VO 的职责就是把
 * 「机器怎么存的」翻译成「人怎么看」，同时补上 {@code dimensionLabel} 这类展示字段。</p>
 */
@Data
@Schema(description = "UEBA 行为基线")
public class BaselineVO {

    @Schema(description = "主键")
    private Long id;

    @Schema(description = "租户 ID")
    private Long tenantId;

    @Schema(description = "主体类型：USER/SERVICE_ACCOUNT/AGENT/IP")
    private String subjectType;

    @Schema(description = "主体 ID")
    private Long subjectId;

    @Schema(description = "基线维度")
    private String dimension;

    @Schema(description = "维度中文名，如「登录时段」")
    private String dimensionLabel;

    @Schema(description = "桶键原始值，如 H07 / CN / 设备指纹")
    private String bucketKey;

    @Schema(description = "桶键的中文展示名，如「07 时」「中国」")
    private String bucketLabel;

    @Schema(description = "窗口内落入该桶的观测次数")
    private Integer sampleCount;

    @Schema(description = "日均观测次数均值")
    private Double mean;

    @Schema(description = "日均观测次数标准差")
    private Double stddev;

    private Double minValue;

    private Double maxValue;

    @Schema(description = "日均观测次数中位数")
    private Double p50;

    @Schema(description = "日均观测次数 95 分位")
    private Double p95;

    @Schema(description = "窗口内平均每日频次")
    private Double frequencyPerDay;

    @Schema(description = "该桶最早出现时间")
    private LocalDateTime firstSeenAt;

    @Schema(description = "该桶最近出现时间")
    private LocalDateTime lastSeenAt;

    @Schema(description = "基线置信度 0-1，低于阈值时检测器不会据此判定异常")
    private Double confidence;

    @Schema(description = "基线是否已达到可用于判定的置信度")
    private boolean usable;

    @Schema(description = "本次基线计算时间")
    private LocalDateTime computedAt;

    public static BaselineVO from(UebaBaselineEntity entity, double usableConfidence) {
        BaselineVO vo = new BaselineVO();
        vo.setId(entity.getId());
        vo.setTenantId(entity.getTenantId());
        vo.setSubjectType(entity.getSubjectType());
        vo.setSubjectId(entity.getSubjectId());
        vo.setDimension(entity.getDimension());
        vo.setDimensionLabel(dimensionLabel(entity.getDimension()));
        vo.setBucketKey(entity.getBucketKey());
        vo.setBucketLabel(bucketLabel(entity.getDimension(), entity.getBucketKey()));
        vo.setSampleCount(entity.getSampleCount());
        vo.setMean(entity.getMean());
        vo.setStddev(entity.getStddev());
        vo.setMinValue(entity.getMinValue());
        vo.setMaxValue(entity.getMaxValue());
        vo.setP50(entity.getP50());
        vo.setP95(entity.getP95());
        vo.setFrequencyPerDay(entity.getFrequencyPerDay());
        vo.setFirstSeenAt(entity.getFirstSeenAt());
        vo.setLastSeenAt(entity.getLastSeenAt());
        vo.setConfidence(entity.getConfidence());
        vo.setUsable(entity.getConfidence() != null && entity.getConfidence() >= usableConfidence);
        vo.setComputedAt(entity.getComputedAt());
        return vo;
    }

    /** 维度中文名。 */
    public static String dimensionLabel(String dimension) {
        if (dimension == null) {
            return "未知维度";
        }
        return switch (dimension) {
            case UebaConstants.DIM_LOGIN_HOUR -> "登录时段";
            case UebaConstants.DIM_LOGIN_GEO -> "登录地点";
            case UebaConstants.DIM_LOGIN_DEVICE -> "使用设备";
            case UebaConstants.DIM_LOGIN_FREQ -> "访问频率";
            case UebaConstants.DIM_RESOURCE_ACCESS -> "资源访问";
            case UebaConstants.DIM_TOOL_USAGE -> "工具使用";
            default -> dimension;
        };
    }

    /**
     * 桶键的中文展示名。
     *
     * <p>{@code LOGIN_HOUR} 的桶键形如 {@code H07}，直接展示对管理员毫无意义；
     * {@code LOGIN_GEO} 走 {@code GeoCatalog} 的国家码翻译；
     * 其余维度（设备指纹、资源标识、工具名）本身就是可读字符串，原样返回。</p>
     */
    public static String bucketLabel(String dimension, String bucketKey) {
        if (bucketKey == null || bucketKey.isBlank()) {
            return "未知";
        }
        if (UebaConstants.DIM_LOGIN_HOUR.equals(dimension) && bucketKey.length() == 3
                && bucketKey.charAt(0) == 'H') {
            return bucketKey.substring(1) + " 时";
        }
        if (UebaConstants.DIM_LOGIN_GEO.equals(dimension)) {
            return com.nexusiam.risk.impl.GeoCatalog.nameOf(bucketKey);
        }
        if (UebaConstants.BUCKET_DAILY_LOGIN_COUNT.equals(bucketKey)) {
            return "每日登录次数";
        }
        return bucketKey;
    }
}
