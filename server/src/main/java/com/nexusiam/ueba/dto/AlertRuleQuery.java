package com.nexusiam.ueba.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

/**
 * 告警规则检索条件。
 *
 * <p>默认同时返回本租户规则与平台内置规则（{@code tenantId = 0}），
 * 因为平台规则也是这个租户实际生效的判据；{@code onlyOwn} 可以只看租户自定义的那部分。</p>
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "告警规则分页检索条件")
public class AlertRuleQuery extends PageQuery {

    @Schema(description = "规则分类：UEBA/THRESHOLD/PATTERN/COMPLIANCE")
    private String category;

    @Schema(description = "检测类型，如 BRUTE_FORCE / IMPOSSIBLE_TRAVEL")
    private String detectionType;

    @Schema(description = "严重度：LOW/MEDIUM/HIGH/CRITICAL")
    private String severity;

    @Schema(description = "规则状态：ACTIVE/DISABLED")
    private String status;

    @Schema(description = "是否启用")
    private Boolean enabled;

    @Schema(description = "只看本租户自定义的规则，不含平台内置")
    private boolean onlyOwn;
}
