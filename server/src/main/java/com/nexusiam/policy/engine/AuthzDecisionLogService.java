package com.nexusiam.policy.engine;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.authz.spi.AuthzDecision;
import com.nexusiam.authz.spi.AuthzRequest;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.TraceContext;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.config.AsyncConfig;
import com.nexusiam.policy.dto.DecisionLogQuery;
import com.nexusiam.policy.entity.AuthzDecisionLogEntity;
import com.nexusiam.policy.mapper.AuthzDecisionLogMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 决策日志写入与检索。写入走 auditExecutor 异步线程池，不阻塞 PDP 主链路。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AuthzDecisionLogService {

    private static final int MAX_TEXT = 512;

    private final AuthzDecisionLogMapper decisionLogMapper;
    private final PolicyEngineProperties properties;

    @Async(AsyncConfig.EXECUTOR_AUDIT)
    public void recordAsync(AuthzRequest request, PolicyDecisionResult result) {
        if (!properties.isDecisionLogEnabled() || request == null || request.isDryRun()) {
            return;
        }
        try {
            decisionLogMapper.insert(toEntity(request, result));
        } catch (Exception e) {
            log.warn("write authz decision log failed: {}", e.getMessage());
        }
    }

    public AuthzDecisionLogEntity toEntity(AuthzRequest request, PolicyDecisionResult result) {
        AuthzDecision decision = result.decision();
        AuthzDecisionLogEntity entity = new AuthzDecisionLogEntity();
        entity.setTenantId(request.getTenantId() == null ? 0L : request.getTenantId());
        entity.setRequestId(firstNonBlank(request.getTraceId(), TraceContext.currentTraceId(), CodecUtils.uuid()));
        entity.setSubjectType(truncate(firstNonBlank(request.getSubjectType(), "UNKNOWN"), 16));
        entity.setSubjectId(truncate(firstNonBlank(request.getSubjectId(), "-"), 64));
        entity.setSubjectName(truncate(request.getSubjectName(), 128));
        entity.setResource(truncate(request.getResource(), MAX_TEXT));
        entity.setAction(truncate(firstNonBlank(request.getAction(), "*"), 64));
        entity.setEnvironment(JsonUtils.toJson(environmentSnapshot(request)));
        entity.setDecision(decision.getEffect() == null ? "INDETERMINATE" : decision.getEffect().name());
        entity.setObligation(truncate(obligation(decision), 128));
        entity.setMatchedPolicyId(decision.getMatchedPolicyId());
        entity.setMatchedPolicyCode(truncate(decision.getMatchedPolicyCode(), 64));
        entity.setMatchedVersion(decision.getMatchedPolicyVersion());
        entity.setReason(truncate(decision.getReason(), MAX_TEXT));
        entity.setEvaluationPath(JsonUtils.toJson(pathOf(result)));
        entity.setRiskScore(decision.getRiskScore() == null
                ? (request.getRiskScore() == null ? 0 : request.getRiskScore())
                : decision.getRiskScore());
        entity.setDurationMs((int) Math.min(decision.getDurationMs(), Integer.MAX_VALUE));
        entity.setPepSource(truncate(firstNonBlank(request.getPepSource(), "API"), 32));
        entity.setCreatedAt(LocalDateTime.now());
        return entity;
    }

    private List<String> pathOf(PolicyDecisionResult result) {
        List<String> path = new ArrayList<>();
        if (result.decision() != null && result.decision().getEvaluationPath() != null) {
            path.addAll(result.decision().getEvaluationPath());
        }
        return path;
    }

    private String obligation(AuthzDecision decision) {
        if (decision.getEffect() == AuthzDecision.Effect.STEP_UP) {
            List<String> factors = decision.getStepUpFactors();
            if (factors != null && !factors.isEmpty()) {
                return "REQUIRE_" + String.join("+", factors);
            }
            return "REQUIRE_MFA";
        }
        return null;
    }

    private Map<String, Object> environmentSnapshot(AuthzRequest request) {
        Map<String, Object> snapshot = new LinkedHashMap<>();
        if (request.getEnvironment() != null) {
            snapshot.putAll(request.getEnvironment());
        }
        snapshot.putIfAbsent("riskScore", request.getRiskScore());
        snapshot.putIfAbsent("riskLevel", request.getRiskLevel());
        snapshot.putIfAbsent("pepSource", request.getPepSource());
        return snapshot;
    }

    public PageResult<AuthzDecisionLogEntity> search(DecisionLogQuery query, Long tenantId) {
        LambdaQueryWrapper<AuthzDecisionLogEntity> wrapper = new LambdaQueryWrapper<>();
        wrapper.eq(AuthzDecisionLogEntity::getTenantId, tenantId == null ? 0L : tenantId);
        if (notBlank(query.getSubjectType())) {
            wrapper.eq(AuthzDecisionLogEntity::getSubjectType, query.getSubjectType().trim());
        }
        if (notBlank(query.getSubjectId())) {
            wrapper.eq(AuthzDecisionLogEntity::getSubjectId, query.getSubjectId().trim());
        }
        if (notBlank(query.getSubjectName())) {
            wrapper.like(AuthzDecisionLogEntity::getSubjectName, query.getSubjectName().trim());
        }
        if (notBlank(query.getResource())) {
            wrapper.like(AuthzDecisionLogEntity::getResource, query.getResource().trim());
        }
        if (notBlank(query.getAction())) {
            wrapper.eq(AuthzDecisionLogEntity::getAction, query.getAction().trim());
        }
        if (notBlank(query.getDecision())) {
            wrapper.eq(AuthzDecisionLogEntity::getDecision, query.getDecision().trim().toUpperCase());
        }
        if (notBlank(query.getMatchedPolicyCode())) {
            wrapper.eq(AuthzDecisionLogEntity::getMatchedPolicyCode, query.getMatchedPolicyCode().trim());
        }
        if (query.getMatchedPolicyId() != null) {
            wrapper.eq(AuthzDecisionLogEntity::getMatchedPolicyId, query.getMatchedPolicyId());
        }
        if (notBlank(query.getPepSource())) {
            wrapper.eq(AuthzDecisionLogEntity::getPepSource, query.getPepSource().trim());
        }
        if (query.getMinRiskScore() != null) {
            wrapper.ge(AuthzDecisionLogEntity::getRiskScore, query.getMinRiskScore());
        }
        if (query.getFrom() != null) {
            wrapper.ge(AuthzDecisionLogEntity::getCreatedAt, query.getFrom());
        }
        if (query.getTo() != null) {
            wrapper.le(AuthzDecisionLogEntity::getCreatedAt, query.getTo());
        }
        if (notBlank(query.getKeyword())) {
            String like = query.getKeyword();
            wrapper.and(w -> w.like(AuthzDecisionLogEntity::getResource, like)
                    .or().like(AuthzDecisionLogEntity::getSubjectId, like)
                    .or().like(AuthzDecisionLogEntity::getSubjectName, like)
                    .or().like(AuthzDecisionLogEntity::getReason, like)
                    .or().like(AuthzDecisionLogEntity::getRequestId, like));
        }
        wrapper.orderByDesc(AuthzDecisionLogEntity::getId);

        Page<AuthzDecisionLogEntity> page = new Page<>(query.getPageNum(), query.getPageSize());
        Page<AuthzDecisionLogEntity> result = decisionLogMapper.selectPage(page, wrapper);
        return PageResult.of(result.getRecords(), result.getTotal(), query.getPageNum(), query.getPageSize());
    }

    private boolean notBlank(String value) {
        return value != null && !value.isBlank();
    }

    private String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }

    private String truncate(String value, int max) {
        if (value == null || value.length() <= max) {
            return value;
        }
        return value.substring(0, max);
    }
}
