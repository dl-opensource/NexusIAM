package com.nexusiam.nhi.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * 单个 API Key 的用量报告：总览 + 按天趋势 + 热点路径。
 * 一次请求返回控制台画图所需的全部数据，避免前端为了三张图打三次接口。
 */
@Data
@Schema(description = "API Key 用量报告")
public class ApiKeyUsageReportVO {

    private Long apiKeyId;
    private String keyId;
    private String name;

    @Schema(description = "统计起始时间（含）")
    private LocalDateTime from;

    @Schema(description = "统计截止时间（不含）")
    private LocalDateTime to;

    @Schema(description = "库中累计使用次数（nxi_api_key.use_count，不受统计窗口限制）")
    private Long useCount;

    @Schema(description = "统计窗口内的总览")
    private ApiKeyUsageStatVO overview;

    @Schema(description = "按天趋势，bucket 为 yyyy-MM-dd")
    private List<ApiKeyUsageStatVO> daily = new ArrayList<>();

    @Schema(description = "热点路径 Top N，bucket 为请求路径")
    private List<ApiKeyUsageStatVO> topPaths = new ArrayList<>();
}
