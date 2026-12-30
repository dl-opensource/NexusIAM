package com.nexusiam.auth.oidc.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 令牌台账与链路流水的通用聚合结果。
 *
 * <p>一个 VO 服务所有分组统计，由 {@code bucket} 承载分组键，取值可能是状态名、
 * 授权类型、应用名或日期。这是 {@code ApiKeyUsageStatVO} 已采用的写法：
 * 为每种分组各定义一个只有一列不同的 VO 会产生重复类型，改由调用方按分组维度解释 bucket。</p>
 */
@Data
@Schema(description = "OIDC 令牌统计项")
public class OidcTokenStatVO {

    @Schema(description = "分组键：状态 / 授权类型 / 应用名 / 日期，取决于查询")
    private String bucket;

    @Schema(description = "该分组下的记录数")
    private Long total;

    @Schema(description = "该分组下仍活跃的记录数；仅台账统计有值")
    private Long activeTotal;

    @Schema(description = "该分组下已吊销的记录数；仅台账统计有值")
    private Long revokedTotal;

    @Schema(description = "该分组下失败或拒绝的跳数；仅流水统计有值")
    private Long failureTotal;

    @Schema(description = "该分组下最近一次发生时间")
    private LocalDateTime lastAt;
}
