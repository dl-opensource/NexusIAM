package com.nexusiam.ueba.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 一轮异常扫描的执行结果。
 *
 * <p>除了「抓到几条」，还必须回答「哪些检测跑了、哪些因为基线不足而跳过了、哪些被冷却期抑制了」。
 * 只返回告警数量的话，运维无法区分「确实没有异常」和「检测根本没生效」——
 * 后者是这类系统最危险的静默失效。</p>
 */
@Data
@Schema(description = "异常扫描执行结果")
public class DetectionRunVO {

    @Schema(description = "租户 ID")
    private Long tenantId;

    @Schema(description = "扫描窗口起点")
    private LocalDateTime from;

    @Schema(description = "扫描窗口终点")
    private LocalDateTime to;

    @Schema(description = "是否为试运行（试运行不落库、不通知、不自动处置）")
    private boolean dryRun;

    @Schema(description = "参与本轮扫描的规则数")
    private int rulesEvaluated;

    @Schema(description = "命中异常数（含被冷却期抑制的）")
    private int findings;

    @Schema(description = "实际产生的告警数")
    private int alertsRaised;

    @Schema(description = "被冷却期抑制的告警数")
    private int suppressed;

    @Schema(description = "因单次扫描限额被丢弃的告警数；大于 0 说明本轮异常成片，应收窄窗口分批处理")
    private int truncated;

    @Schema(description = "回溯的审计记录条数")
    private int auditRecordsScanned;

    @Schema(description = "审计回溯是否被 maxScanRecordsPerTenant 截断，为 true 时结论不完整")
    private boolean scanTruncated;

    @Schema(description = "按检测类型统计的命中数")
    private Map<String, Integer> byDetectionType = new LinkedHashMap<>();

    @Schema(description = "本轮跳过原因，键为检测类型，或 SCAN / ALERT_CAP 这两个整轮级别的限制；用于解释「为什么没抓到」")
    private Map<String, String> skipped = new LinkedHashMap<>();

    @Schema(description = "产生的告警明细；试运行时为将要产生的告警")
    private List<AlertVO> alerts = new ArrayList<>();

    @Schema(description = "耗时（毫秒）")
    private long elapsedMs;
}
