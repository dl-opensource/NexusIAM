package com.nexusiam.policy.controller;

import com.nexusiam.authz.spi.AuthzRequest;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.api.TraceContext;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.policy.dto.AuthzDecisionBatchRequest;
import com.nexusiam.policy.dto.AuthzDecisionRequest;
import com.nexusiam.policy.dto.AuthzDecisionVO;
import com.nexusiam.policy.dto.DecisionLogQuery;
import com.nexusiam.policy.dto.DecisionLogVO;
import com.nexusiam.policy.engine.AuthzDecisionLogService;
import com.nexusiam.policy.engine.PolicyDecisionResult;
import com.nexusiam.policy.engine.PolicyEngine;
import com.nexusiam.policy.entity.AuthzDecisionLogEntity;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.List;

@Tag(name = "授权决策", description = "PDP 决策接口（供网关/SDK 等外部 PEP 调用）与决策日志检索")
@RestController
@RequestMapping("/api/v1/authz")
@RequiredArgsConstructor
public class AuthzDecisionController {

    private final PolicyEngine policyEngine;
    private final AuthzDecisionLogService decisionLogService;

    @Operation(summary = "单条授权决策；verbose=true 时返回结构化命中链")
    @PostMapping("/decision")
    public R<AuthzDecisionVO> decide(@Valid @RequestBody AuthzDecisionRequest request,
                                     @RequestParam(defaultValue = "false") boolean verbose) {
        AuthzRequest authzRequest = request.toAuthzRequest(SecurityUtils.currentTenantId(), TraceContext.currentTraceId());
        PolicyDecisionResult result = policyEngine.decide(authzRequest, true);
        return R.ok(AuthzDecisionVO.of(result, verbose));
    }

    @Operation(summary = "批量授权决策，用于访问审查与权限预演，单次最多 200 条")
    @PostMapping("/decision/batch")
    public R<List<AuthzDecisionVO>> decideBatch(@Valid @RequestBody AuthzDecisionBatchRequest request,
                                                @RequestParam(defaultValue = "false") boolean verbose) {
        Long tenantId = SecurityUtils.currentTenantId();
        List<AuthzDecisionVO> decisions = new ArrayList<>(request.getRequests().size());
        for (AuthzDecisionRequest item : request.getRequests()) {
            AuthzRequest authzRequest = item.toAuthzRequest(tenantId, TraceContext.currentTraceId());
            if (request.isDryRun()) {
                authzRequest.setDryRun(true);
            }
            decisions.add(AuthzDecisionVO.of(policyEngine.decide(authzRequest, true), verbose));
        }
        return R.ok(decisions);
    }

    @Operation(summary = "决策日志分页检索，支持按主体/资源/动作/决策结果/时间过滤")
    @GetMapping("/decisions")
    public R<PageResult<DecisionLogVO>> decisions(DecisionLogQuery query) {
        PageResult<AuthzDecisionLogEntity> page =
                decisionLogService.search(query, SecurityUtils.currentTenantId());
        List<DecisionLogVO> records = new ArrayList<>(page.getRecords().size());
        for (AuthzDecisionLogEntity entity : page.getRecords()) {
            records.add(DecisionLogVO.of(entity));
        }
        return R.ok(PageResult.of(records, page.getTotal(), page.getPageNum(), page.getPageSize()));
    }
}
