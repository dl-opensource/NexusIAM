package com.nexusiam.ueba.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.List;

/**
 * 手动触发一轮异常扫描的请求。
 *
 * <p>全部字段可空：不传时间范围就用规则的窗口回看，不传检测类型就跑全部启用的规则。
 * 提供这个入口的原因很实际——调阈值的时候必须能立刻看到效果，
 * 否则只能等第二天凌晨的定时任务，或者去日志里翻，两者都会让规则调优变成盲调。</p>
 */
@Data
@Schema(description = "手动触发异常扫描的请求")
public class DetectionRunRequest {

    @Schema(description = "扫描窗口起点，含；为空时按各规则的 window_minutes 回看")
    private String from;

    @Schema(description = "扫描窗口终点，含；为空时为当前时间")
    private String to;

    @Size(max = 20, message = "单次最多指定 20 个检测类型")
    @Schema(description = "只跑这些检测类型；为空表示跑全部启用规则")
    private List<String> detectionTypes;

    @Schema(description = "只针对某个主体（用户/服务账号/Agent）扫描")
    private Long subjectId;

    @Schema(description = "试运行：只返回将要产生的告警，不落库、不通知、不执行自动处置",
            defaultValue = "false")
    private boolean dryRun;
}
