package com.nexusiam.identity.support;

import java.util.Map;

/**
 * 动态组规则求值 SPI。默认实现支持「字段 运算符 值」的 AND/OR 组合表达式，
 * 策略引擎模块可用 @Primary Bean 替换为 PBAC/ABAC 统一求值实现。
 */
public interface DynamicGroupRuleEvaluator {

    /**
     * 判断用户上下文是否命中规则。
     *
     * @param rule        规则表达式（文本）或结构化规则 JSON（以 { 开头）
     * @param userContext 用户字段上下文：status、user_type、department、department_code、
     *                    primary_org_id、hire_date、username、email、attributes.* 等
     */
    boolean matches(String rule, Map<String, Object> userContext);
}
