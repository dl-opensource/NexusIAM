package com.nexusiam.ueba.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Pattern;
import lombok.Data;
import lombok.EqualsAndHashCode;

/**
 * 行为基线检索条件。
 *
 * <p>租户一律取自登录上下文，不接受请求参数，否则修改一个 query 即可读取其他租户员工的登录地点画像。</p>
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "UEBA 行为基线分页检索条件")
public class BaselineQuery extends PageQuery {

    @Schema(description = "主体类型：USER/SERVICE_ACCOUNT/AGENT/IP", example = "USER")
    @Pattern(regexp = "USER|SERVICE_ACCOUNT|AGENT|IP", message = "主体类型非法")
    private String subjectType;

    @Schema(description = "主体 ID，通常为用户 ID")
    private Long subjectId;

    @Schema(description = "基线维度：LOGIN_HOUR/LOGIN_GEO/LOGIN_DEVICE/LOGIN_FREQ/RESOURCE_ACCESS/TOOL_USAGE")
    @Pattern(regexp = "LOGIN_HOUR|LOGIN_GEO|LOGIN_DEVICE|LOGIN_FREQ|RESOURCE_ACCESS|TOOL_USAGE",
            message = "基线维度非法")
    private String dimension;

    @Schema(description = "桶键精确匹配，如 H07 / CN / DAILY_LOGIN_COUNT")
    private String bucketKey;

    @Schema(description = "只返回置信度不低于该值的基线，0-1")
    private Double minConfidence;
}
