package com.nexusiam.authz.spi;

import lombok.Builder;
import lombok.Data;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 授权决策请求（PDP 入参）。遵循 XACML 的 subject/resource/action/environment 四元组模型，
 * 额外携带风险评分以支持"风险自适应授权"。
 */
@Data
@Builder
public class AuthzRequest {

    private Long tenantId;

    private String subjectType;
    private String subjectId;
    private String subjectName;

    private String resource;
    private String action;

    /** 资源属性，参与 ABAC/PBAC 求值 */
    @Builder.Default
    private Map<String, Object> resourceAttributes = new LinkedHashMap<>();

    /** 环境属性：时间、IP、地理、设备合规状态等 */
    @Builder.Default
    private Map<String, Object> environment = new LinkedHashMap<>();

    /** 主体属性快照（角色、组、组织、自定义字段） */
    @Builder.Default
    private Map<String, Object> subjectAttributes = new LinkedHashMap<>();

    private Integer riskScore;
    private String riskLevel;

    /** PEP 来源：GATEWAY / SDK / API / CONSOLE */
    private String pepSource;
    private String traceId;
    /** 只评估不落审计日志（用于批量预演） */
    private boolean dryRun;

    public AuthzRequest env(String key, Object value) {
        if (environment == null) {
            environment = new LinkedHashMap<>();
        }
        if (key != null && value != null) {
            environment.put(key, value);
        }
        return this;
    }

    public AuthzRequest subjectAttr(String key, Object value) {
        if (subjectAttributes == null) {
            subjectAttributes = new LinkedHashMap<>();
        }
        if (key != null && value != null) {
            subjectAttributes.put(key, value);
        }
        return this;
    }

    public AuthzRequest resourceAttr(String key, Object value) {
        if (resourceAttributes == null) {
            resourceAttributes = new LinkedHashMap<>();
        }
        if (key != null && value != null) {
            resourceAttributes.put(key, value);
        }
        return this;
    }
}
