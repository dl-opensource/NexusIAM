package com.nexusiam.sso.federation.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/**
 * 上游连通性/凭据自检结果。
 *
 * <p>连不通不是异常：{@code success=false} 时 {@code upstreamStatus} 与 {@code upstreamMessage}
 * 原样回传上游的说法（去掉凭据），管理员据此判断是 client_id 写错、密钥过期还是网络不通。
 * {@code steps} 记录多步探测（如飞书的 app_access_token → 用户信息）里每一步的结论。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Schema(description = "上游身份源自检结果")
public class UpstreamTestResultVO {

    @Schema(description = "是否成功")
    private boolean success;

    @Schema(description = "总耗时（毫秒）")
    private long latencyMs;

    @Schema(description = "实际探测的端点")
    private String endpoint;

    @Schema(description = "上游 HTTP 状态码，未拿到响应时为 null")
    private Integer upstreamStatus;

    @Schema(description = "上游返回的错误原文（已剔除凭据）")
    private String upstreamMessage;

    @Schema(description = "面向管理员的中文结论与处置建议")
    private String message;

    @Schema(description = "多步探测的分步结果")
    private List<Step> steps;

    @Schema(description = "非敏感的补充信息，如 OIDC 发现文档里的 issuer、支持的 scope")
    private Map<String, Object> detail;

    private LocalDateTime checkedAt;

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    @Schema(description = "自检分步结果")
    public static class Step {

        private String name;
        private boolean success;
        private long latencyMs;
        private String endpoint;
        private Integer status;
        private String message;
    }
}
