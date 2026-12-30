package com.nexusiam.nhi.vo;

import com.nexusiam.nhi.entity.NhiApiKeyUsageEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * API Key 单次调用明细。{@code nxi_api_key_usage} 是逐调用一行（不是聚合计数），
 * 因此这里是那一行的只读投影，用于下钻定位该 Key 的实际调用内容。
 */
@Data
@Schema(description = "API Key 调用明细")
public class ApiKeyUsageVO {

    private Long id;

    @Schema(description = "API Key 主键")
    private Long apiKeyId;

    @Schema(description = "API Key 公开标识")
    private String keyId;

    private String method;
    private String path;

    @Schema(description = "HTTP 响应码")
    private Integer statusCode;

    private String ip;
    private String userAgent;

    @Schema(description = "服务端处理耗时（毫秒）")
    private Integer durationMs;

    @Schema(description = "ALLOW/DENY/RATE_LIMITED")
    private String result;

    private LocalDateTime createdAt;

    public static ApiKeyUsageVO from(NhiApiKeyUsageEntity e) {
        if (e == null) {
            return null;
        }
        ApiKeyUsageVO vo = new ApiKeyUsageVO();
        vo.setId(e.getId());
        vo.setApiKeyId(e.getApiKeyId());
        vo.setKeyId(e.getKeyId());
        vo.setMethod(e.getMethod());
        vo.setPath(e.getPath());
        vo.setStatusCode(e.getStatusCode());
        vo.setIp(e.getIp());
        vo.setUserAgent(e.getUserAgent());
        vo.setDurationMs(e.getDurationMs());
        vo.setResult(e.getResult());
        vo.setCreatedAt(e.getCreatedAt());
        return vo;
    }
}
