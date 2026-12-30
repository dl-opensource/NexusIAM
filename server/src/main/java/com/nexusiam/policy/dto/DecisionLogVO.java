package com.nexusiam.policy.dto;

import com.nexusiam.policy.entity.AuthzDecisionLogEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

@Data
@Schema(description = "授权决策日志视图")
public class DecisionLogVO implements Serializable {

    private Long id;
    private Long tenantId;
    @Schema(description = "请求/链路 ID")
    private String requestId;
    private String subjectType;
    private String subjectId;
    private String subjectName;
    private String resource;
    private String action;
    @Schema(description = "环境属性快照")
    private Map<String, Object> environment;
    @Schema(description = "决策结果")
    private String decision;
    @Schema(description = "附加义务，如 REQUIRE_MFA")
    private String obligation;
    private Long matchedPolicyId;
    private String matchedPolicyCode;
    private Integer matchedVersion;
    @Schema(description = "决策理由")
    private String reason;
    @Schema(description = "命中链，可解释性来源")
    private List<String> evaluationPath;
    private Integer riskScore;
    private Integer durationMs;
    private String pepSource;
    private LocalDateTime createdAt;

    public static DecisionLogVO of(AuthzDecisionLogEntity entity) {
        DecisionLogVO vo = new DecisionLogVO();
        vo.setId(entity.getId());
        vo.setTenantId(entity.getTenantId());
        vo.setRequestId(entity.getRequestId());
        vo.setSubjectType(entity.getSubjectType());
        vo.setSubjectId(entity.getSubjectId());
        vo.setSubjectName(entity.getSubjectName());
        vo.setResource(entity.getResource());
        vo.setAction(entity.getAction());
        vo.setEnvironment(com.nexusiam.common.util.JsonUtils.toMap(entity.getEnvironment()));
        vo.setDecision(entity.getDecision());
        vo.setObligation(entity.getObligation());
        vo.setMatchedPolicyId(entity.getMatchedPolicyId());
        vo.setMatchedPolicyCode(entity.getMatchedPolicyCode());
        vo.setMatchedVersion(entity.getMatchedVersion());
        vo.setReason(entity.getReason());
        vo.setEvaluationPath(com.nexusiam.common.util.JsonUtils.toStringList(entity.getEvaluationPath()));
        vo.setRiskScore(entity.getRiskScore());
        vo.setDurationMs(entity.getDurationMs());
        vo.setPepSource(entity.getPepSource());
        vo.setCreatedAt(entity.getCreatedAt());
        return vo;
    }
}
