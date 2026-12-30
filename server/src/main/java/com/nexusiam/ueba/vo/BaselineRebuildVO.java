package com.nexusiam.ueba.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * 一次基线重建的执行结果。
 *
 * <p>基线是所有 UEBA 检测的前提，基线未建成时检测器全部不产出结果。
 * 因此重建结果必须说明扫描日志条数、覆盖主体数、写入桶数与是否被截断，
 * 否则管理员看到「零告警」时无法区分确实无异常与基线未计算成功。</p>
 */
@Data
@Schema(description = "基线重建执行结果")
public class BaselineRebuildVO {

    @Schema(description = "租户 ID；为空表示本轮跑了全部租户")
    private Long tenantId;

    @Schema(description = "基线学习窗口起点")
    private LocalDateTime from;

    @Schema(description = "基线学习窗口终点")
    private LocalDateTime to;

    @Schema(description = "窗口天数")
    private int windowDays;

    @Schema(description = "回溯的审计记录条数")
    private int auditRecordsScanned;

    @Schema(description = "审计回溯是否被上限截断，为 true 时基线不完整")
    private boolean scanTruncated;

    @Schema(description = "参与学习的主体数")
    private int subjects;

    @Schema(description = "写入或更新的基线桶数")
    private int bucketsWritten;

    @Schema(description = "清理掉的过期基线桶数（窗口内不再出现的取值）")
    private int bucketsPurged;

    @Schema(description = "达到可用置信度的主体数")
    private int subjectsReady;

    @Schema(description = "样本量不足、暂不参与判定的主体数")
    private int subjectsInsufficient;

    @Schema(description = "样本量不足的主体清单，最多返回前 50 个，便于运维定位是谁的数据太少")
    private List<String> insufficientSubjects = new ArrayList<>();

    @Schema(description = "本次重建完成时间")
    private LocalDateTime completedAt;

    @Schema(description = "耗时（毫秒）")
    private long elapsedMs;

    @Schema(description = "UEBA 总开关是否为开；关闭时本结果为空壳")
    private boolean enabled;
}
