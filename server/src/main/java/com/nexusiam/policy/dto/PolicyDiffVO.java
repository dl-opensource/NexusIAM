package com.nexusiam.policy.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

@Data
@Schema(description = "两个策略版本的差异")
public class PolicyDiffVO implements Serializable {

    @Schema(description = "策略 ID")
    private Long policyId;
    @Schema(description = "策略编码")
    private String policyCode;
    @Schema(description = "左侧版本号")
    private Integer fromVersion;
    @Schema(description = "右侧版本号")
    private Integer toVersion;
    @Schema(description = "统一 diff 文本（- 删除行 / + 新增行）")
    private String diff;
    @Schema(description = "新增行数")
    private int added;
    @Schema(description = "删除行数")
    private int removed;
    @Schema(description = "是否有实质变化")
    private boolean changed;
    @Schema(description = "结构化差异摘要，便于前端渲染要点")
    private List<String> summary = new ArrayList<>();
    @Schema(description = "左侧正文")
    private String fromDefinition;
    @Schema(description = "右侧正文")
    private String toDefinition;
}
