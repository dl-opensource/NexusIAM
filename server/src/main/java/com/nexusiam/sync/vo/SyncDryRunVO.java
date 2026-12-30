package com.nexusiam.sync.vo;

import com.nexusiam.sync.engine.SyncEngine;
import io.swagger.v3.oas.annotations.media.Schema;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/**
 * 试跑（dry-run）结果视图。
 *
 * <p>试跑会完整走一遍「拉取 → 字段映射 → 匹配键解析」，但不写任何业务数据，
 * 用于配好字段映射后先确认结果对不对。默认只跑前 {@code config.dryRunPages}（缺省 3）页，
 * 因此 {@code readCount} 不等于源系统总量，{@code warnings} 里会明确说明。</p>
 *
 * @param sourceId    身份源 ID
 * @param sourceType  身份源类型
 * @param mode        实际生效的同步模式（FULL/INCREMENTAL）
 * @param readCount   试跑期间从源侧读到的对象数
 * @param wouldCreate 将会新建的用户数
 * @param wouldUpdate 将会更新的用户数
 * @param wouldSkip   将会跳过（无变化或不满足自动建号条件）的用户数
 * @param wouldFail   将会失败的用户数，逐条原因见 {@code warnings}
 * @param orgCount    解析出的组织节点数
 * @param warnings    试跑告警与逐条失败原因
 * @param samples     样例映射结果，含源字段、映射后字段、匹配到的键与 IAM 用户 ID
 * @param executedAt  试跑时间
 */
@Schema(description = "同步试跑结果")
public record SyncDryRunVO(
        @Schema(description = "身份源 ID") Long sourceId,
        @Schema(description = "身份源类型") String sourceType,
        @Schema(description = "实际生效的同步模式") String mode,
        @Schema(description = "试跑期间读取的对象数") int readCount,
        @Schema(description = "将会新建") int wouldCreate,
        @Schema(description = "将会更新") int wouldUpdate,
        @Schema(description = "将会跳过") int wouldSkip,
        @Schema(description = "将会失败") int wouldFail,
        @Schema(description = "解析出的组织节点数") int orgCount,
        @Schema(description = "告警与逐条失败原因") List<String> warnings,
        @Schema(description = "样例映射结果") List<Map<String, Object>> samples,
        @Schema(description = "试跑时间") LocalDateTime executedAt) {

    public static SyncDryRunVO from(SyncEngine.DryRunResult result) {
        if (result == null) {
            return null;
        }
        return new SyncDryRunVO(result.getSourceId(), result.getSourceType(), result.getMode(),
                result.getReadCount(), result.getWouldCreate(), result.getWouldUpdate(),
                result.getWouldSkip(), result.getWouldFail(), result.getOrgCount(),
                result.getWarnings() == null ? List.of() : List.copyOf(result.getWarnings()),
                result.getSamples() == null ? List.of() : List.copyOf(result.getSamples()),
                LocalDateTime.now());
    }
}
