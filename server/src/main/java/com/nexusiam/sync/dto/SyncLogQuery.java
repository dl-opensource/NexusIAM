package com.nexusiam.sync.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

/**
 * 同步明细日志检索条件。
 *
 * <p>主要用于回答「这个用户为什么在昨晚被停用了」：按 {@code externalId} 或 {@code objectId}
 * 过滤，再展开 {@code diff} 看字段级前后值。</p>
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "同步明细日志检索条件")
public class SyncLogQuery extends PageQuery {

    @Schema(description = "CREATE/UPDATE/DISABLE/DELETE/SKIP/FAIL")
    private String action;

    @Schema(description = "USER/ORG")
    private String objectType;

    @Schema(description = "IAM 侧对象 ID（USER 时为用户 ID，ORG 时为组织 ID）")
    private Long objectId;

    @Schema(description = "源系统里的外部 ID，精确匹配")
    private String externalId;

    @Schema(description = "跨任务查某个身份源的全部明细；不传则只查当前任务")
    private Long idSourceId;
}
