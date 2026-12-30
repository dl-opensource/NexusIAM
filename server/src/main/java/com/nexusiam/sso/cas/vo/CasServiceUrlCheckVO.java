package com.nexusiam.sso.cas.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Builder;
import lombok.Data;

@Data
@Builder
@Schema(description = "service URL 白名单试匹配结果")
public class CasServiceUrlCheckVO {

    @Schema(description = "是否命中白名单")
    private boolean matched;

    @Schema(description = "被检测的 service URL（去除片段标识符后的原文）")
    private String serviceUrl;

    @Schema(description = "命中的注册表记录 ID，未命中为空")
    private Long serviceId;

    @Schema(description = "命中的注册表记录名称")
    private String serviceName;

    @Schema(description = "命中的正则")
    private String matchedPattern;

    @Schema(description = "命中记录的协议版本")
    private String protocolVersion;

    @Schema(description = "未命中原因或命中说明")
    private String reason;

    @Schema(description = "参与匹配的候选规则数量")
    private int candidateCount;
}
