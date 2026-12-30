package com.nexusiam.nhi.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

import java.time.LocalDateTime;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "API Key 调用流水检索条件")
public class ApiKeyUsageQuery extends PageQuery {

    @Schema(description = "ALLOW/DENY/RATE_LIMITED")
    private String result;

    @Schema(description = "HTTP 方法")
    private String method;

    @Schema(description = "路径前缀过滤")
    private String pathPrefix;

    @Schema(description = "来源 IP")
    private String ip;

    @Schema(description = "起始时间（含），默认统计窗口起点")
    private LocalDateTime from;

    @Schema(description = "截止时间（不含），默认当前时间")
    private LocalDateTime to;
}
