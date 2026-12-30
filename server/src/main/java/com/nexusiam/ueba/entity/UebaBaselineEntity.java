package com.nexusiam.ueba.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * UEBA 行为基线（{@code nxi_ueba_baseline}）。
 *
 * <p>一行 = 一个主体在一个维度上的一个取值桶的统计画像。唯一键是
 * {@code (tenant_id, subject_type, subject_id, dimension, bucket_key)}，
 * 因此「某用户的常用登录地点」会被拆成多行（CN 一行、SG 一行），
 * 而不是把国家列表写入一个 JSON：拆行后单行即可算出该地点的
 * 样本数、日均频次与置信度，判定时不需要再解析结构。</p>
 *
 * <p>本表<b>没有</b>逻辑删除列，因为基线是派生数据：每次重建直接覆盖，
 * 不再出现的桶物理删除即可，保留历史版本没有意义（真正不可篡改的历史在审计表里）。</p>
 */
@Data
@TableName("nxi_ueba_baseline")
public class UebaBaselineEntity implements Serializable {

    @TableId(type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** USER / SERVICE_ACCOUNT / AGENT / IP。 */
    private String subjectType;

    private Long subjectId;

    /** LOGIN_HOUR / LOGIN_GEO / LOGIN_DEVICE / LOGIN_FREQ / RESOURCE_ACCESS / TOOL_USAGE。 */
    private String dimension;

    /** 维度取值，如小时段 {@code H07}、国家码 {@code CN}、设备指纹。 */
    private String bucketKey;

    /** 窗口内落入该桶的观测次数。 */
    private Integer sampleCount;

    /** 日均观测次数的均值。 */
    private Double mean;

    /** 日均观测次数的总体标准差。 */
    private Double stddev;

    private Double minValue;

    private Double maxValue;

    private Double p50;

    private Double p95;

    /** 窗口内的平均每日频次 = sampleCount / 窗口天数。 */
    private Double frequencyPerDay;

    /** 该桶最早一次被观测到的时间。 */
    private LocalDateTime firstSeenAt;

    /** 该桶最近一次被观测到的时间。 */
    private LocalDateTime lastSeenAt;

    /** 基线置信度 0-1，样本太少时接近 0，检测器据此决定是否敢于判定异常。 */
    private Double confidence;

    /** 本次基线计算时间。 */
    private LocalDateTime computedAt;

    private LocalDateTime updatedAt;
}
