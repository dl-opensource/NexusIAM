package com.nexusiam.sync.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import lombok.Data;

/**
 * 触发一次同步任务的请求。
 *
 * <p>{@code direction} 留空表示「按身份源自己配置的方向来」，这也是定时触发之外的常态用法。
 * 显式给出时由 {@code SyncEngine.resolvePhases} 与身份源配置比对：INBOUND 产生一条拉取任务、
 * OUTBOUND 产生一条推送任务、BIDIRECTIONAL 产生两条（先拉后推，共用同一把源级锁）。
 * 请求方向与配置冲突时一律拒绝而不是取交集。</p>
 *
 * <p>这里的 {@code @Pattern} 在 {@code SyncJobService.start} 之前生效，
 * 因此取值范围必须与服务层一致——比服务层窄会让合法请求拿不到服务层那句可操作的中文提示，
 * 只能看到一条 Bean Validation 的模板消息。</p>
 */
@Data
@Schema(description = "同步任务触发请求")
public class SyncStartRequest {

    @NotNull(message = "身份源 ID 不能为空")
    @Schema(description = "身份源 ID", example = "12")
    private Long sourceId;

    @Pattern(regexp = "FULL|INCREMENTAL", message = "同步模式只允许 FULL/INCREMENTAL")
    @Schema(description = "FULL=全量，INCREMENTAL=按水位增量；为空则取身份源的 sync_mode。"
            + "出站推送一律按 FULL 执行，推送没有增量水位语义", example = "INCREMENTAL")
    private String mode;

    @Pattern(regexp = "INBOUND|OUTBOUND|BIDIRECTIONAL",
            message = "同步方向只允许 INBOUND/OUTBOUND/BIDIRECTIONAL")
    @Schema(description = "同步方向；为空则按身份源配置的方向执行。"
            + "OUTBOUND/BIDIRECTIONAL 要求连接器声明 push 能力且身份源已开启反向推送",
            example = "BIDIRECTIONAL")
    private String direction;
}
