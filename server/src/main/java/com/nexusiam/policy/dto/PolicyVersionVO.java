package com.nexusiam.policy.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

@Data
@Schema(description = "策略版本视图")
public class PolicyVersionVO implements Serializable {

    @Schema(description = "版本记录主键")
    private Long id;
    @Schema(description = "所属策略 ID")
    private Long policyId;
    @Schema(description = "所属策略编码")
    private String policyCode;
    @Schema(description = "版本号")
    private Integer version;
    @Schema(description = "该版本的 DSL 正文（列表接口不返回，只走单版本接口）")
    private String definition;
    @Schema(description = "该版本的结构化定义（列表接口不返回，只走单版本接口）")
    private PolicyDefinitionJson definitionJson;
    @Schema(description = "变更说明")
    private String changeSummary;
    @Schema(description = "与上一版本的行级 diff（列表接口不返回，比差异走 diff 接口）")
    private String diff;
    @Schema(description = "是否为当前生效版本")
    private Boolean current;
    @Schema(description = "是否已发布")
    private Boolean published;
    private LocalDateTime createdAt;
    private String createdBy;
}
