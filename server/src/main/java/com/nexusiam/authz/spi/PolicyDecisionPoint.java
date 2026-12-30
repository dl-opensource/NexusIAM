package com.nexusiam.authz.spi;

/**
 * 策略决策点（PDP）。所有授权判断的唯一入口，
 * 网关、SDK、管理 API 均通过它做决策。
 */
public interface PolicyDecisionPoint {

    AuthzDecision evaluate(AuthzRequest request);

    /** 批量决策，用于访问审查与权限预演。 */
    java.util.List<AuthzDecision> evaluateBatch(java.util.List<AuthzRequest> requests);

    /** 校验策略文本语法，返回错误列表（空表示通过）。 */
    java.util.List<String> validatePolicy(String definition, String definitionType);
}
