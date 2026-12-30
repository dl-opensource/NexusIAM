package com.nexusiam.policy.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;
import java.util.List;

@Data
@Schema(description = "策略视图")
public class PolicyVO implements Serializable {

    @Schema(description = "主键")
    private Long id;
    @Schema(description = "租户 ID，0 表示平台级策略")
    private Long tenantId;
    @Schema(description = "策略编码")
    private String code;
    @Schema(description = "策略名称")
    private String name;
    @Schema(description = "策略说明")
    private String description;
    @Schema(description = "授权模型")
    private String model;
    @Schema(description = "定义类型")
    private String definitionType;
    @Schema(description = "DSL 策略正文")
    private String definition;
    @Schema(description = "结构化策略定义")
    private PolicyDefinitionJson definitionJson;
    @Schema(description = "适用资源范围")
    private String resourceScope;
    @Schema(description = "适用动作范围")
    private String actionScope;
    @Schema(description = "优先级")
    private Integer priority;
    @Schema(description = "命中效果")
    private String effectOnMatch;
    @Schema(description = "STEP_UP 因子")
    private List<String> stepUpFactors;
    @Schema(description = "是否启用")
    private Boolean enabled;
    @Schema(description = "影子模式")
    private Boolean dryRun;
    @Schema(description = "当前版本号")
    private Integer currentVersion;
    @Schema(description = "系统内置")
    private Boolean systemBuiltin;
    @Schema(description = "风险自适应阈值")
    private Integer riskThreshold;
    @Schema(description = "超阈值降级动作")
    private String riskAction;
    @Schema(description = "编译状态：OK / ERROR")
    private String compileStatus;
    @Schema(description = "编译错误信息，正常为 null")
    private String compileError;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;
    private String createdBy;
    private String updatedBy;
}
