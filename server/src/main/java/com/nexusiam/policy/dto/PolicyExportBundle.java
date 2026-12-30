package com.nexusiam.policy.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * 策略导入导出包。JSON 格式，便于测试/预发/生产多环境迁移。
 */
@Data
@Schema(description = "策略导入导出包")
public class PolicyExportBundle implements Serializable {

    @Schema(description = "包格式版本", example = "1.0")
    private String formatVersion = "1.0";

    @Schema(description = "导出时间")
    private LocalDateTime exportedAt;

    @Schema(description = "来源实例标识")
    private String source;

    @Schema(description = "源租户 ID")
    private Long tenantId;

    @Schema(description = "策略条数")
    private int count;

    @Schema(description = "策略明细")
    private List<Item> policies = new ArrayList<>();

    @Data
    @Schema(description = "导出包中的单条策略")
    public static class Item implements Serializable {
        private String code;
        private String name;
        private String description;
        private String model;
        @Schema(description = "DSL / JSON")
        private String definitionType;
        @Schema(description = "DSL 正文")
        private String definition;
        @Schema(description = "结构化定义")
        private PolicyDefinitionJson definitionJson;
        private String resourceScope;
        private String actionScope;
        private Integer priority;
        private String effectOnMatch;
        private List<String> stepUpFactors = new ArrayList<>();
        private Boolean enabled;
        private Boolean dryRun;
        private Boolean systemBuiltin;
        @Schema(description = "导出时的版本号，仅作参考")
        private Integer currentVersion;
    }
}
