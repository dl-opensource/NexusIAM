package com.nexusiam.policy.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

/**
 * 结构化策略的目标范围。对应 nxi_policy 的 resource_scope / action_scope，
 * 在 DSL 求值之前做通配符粗筛以削减候选集。
 */
@Data
@JsonInclude(JsonInclude.Include.NON_NULL)
@Schema(description = "策略适用范围")
public class PolicyTarget implements Serializable {

    @Schema(description = "资源匹配模式，支持 * 与 ?", example = "[\"db:prod:*\"]")
    private List<String> resources = new ArrayList<>();

    @Schema(description = "动作匹配模式", example = "[\"write\",\"delete\",\"*\"]")
    private List<String> actions = new ArrayList<>();

    @Schema(description = "主体类型限定", example = "[\"USER\",\"AGENT\"]")
    private List<String> subjectTypes = new ArrayList<>();

    @Schema(description = "资源类型限定", example = "[\"DATABASE\"]")
    private List<String> resourceTypes = new ArrayList<>();
}
