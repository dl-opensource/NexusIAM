package com.nexusiam.policy.service;

import com.nexusiam.policy.dto.PolicyUpsertRequest;
import com.nexusiam.policy.mapper.PolicyMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * 内置示例策略。覆盖 RBAC 角色授权、ABAC 时间+地域限制、设备合规升级认证、
 * Agent 委派范围收敛、职责分离拒绝、风险自适应升级认证六类典型场景。
 *
 * <p>所有内置策略都遵循「属性缺失即条件为假」的写法：DENY / STEP_UP 的触发条件
 * 一定显式判空，避免调用方没传某个属性时被误拒。</p>
 *
 * <p>本类只暴露 {@link #seedIfAbsent(Long)}，不自带启动引导逻辑，
 * 由平台的初始化编排方在租户开通时调用。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class PolicySeedProvider {

    private final PolicyService policyService;
    private final PolicyMapper policyMapper;

    /** 内置策略种子：code / name / model / DSL 正文。 */
    private record Seed(String code, String name, String description, String model, String definition) {
    }

    private static final List<Seed> SEEDS = List.of(
            new Seed("BUILTIN_RBAC_ADMIN_APP_ACCESS", "RBAC：管理角色访问应用",
                    "拥有管理类角色的主体可以读写其被授权的应用，是最基础的 RBAC 放行策略。",
                    "RBAC", """
                            policy "RBAC：管理角色访问应用" {
                              effect = ALLOW
                              priority = 100
                              description = "管理类角色放行应用读写"
                              resource = "app:*"
                              action in ["read", "write", "login"]

                              when {
                                subject.status == "ACTIVE"
                                and subject.roles containsAny ["admin", "tenant_admin", "app_owner", "auditor"]
                              }
                            }"""),
            new Seed("BUILTIN_ABAC_SENSITIVE_EXPORT_GUARD", "ABAC：敏感数据导出受时段与网络限制",
                    "高敏资源导出必须来自内网网段且落在工作时段，否则直接拒绝。",
                    "ABAC", """
                            policy "ABAC：敏感数据导出受时段与网络限制" {
                              effect = DENY
                              priority = 20
                              description = "非内网或非工作时段禁止导出高敏数据"
                              resource = "*"
                              action in ["export", "download"]

                              when {
                                resource.sensitivity in ["HIGH", "CRITICAL"]
                                and environment.ip != null
                                and (environment.ip not in cidr ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
                                     or not inTimeRange("09:00", "21:00"))
                              }
                            }"""),
            new Seed("BUILTIN_STEP_UP_DEVICE_COMPLIANCE", "设备合规：高敏资源要求升级认证",
                    "设备不合规或本次会话未使用 MFA 时，访问高敏资源需要补充认证因子。",
                    "ABAC", """
                            policy "设备合规：高敏资源要求升级认证" {
                              effect = STEP_UP
                              priority = 30
                              description = "设备不合规或未用 MFA 时要求升级认证"
                              resource = "*"
                              stepUpFactors = ["MFA"]

                              when {
                                resource.sensitivity in ["HIGH", "CRITICAL"]
                                and (environment.deviceCompliant == false or environment.mfaUsed == false)
                              }
                            }"""),
            new Seed("BUILTIN_AGENT_DELEGATION_SCOPE", "Agent 委派：越权范围直接拒绝",
                    "AI Agent 必须携带被代理用户，且不得触碰 CRITICAL 级资源，除非显式授予 agent 角色。",
                    "PBAC", """
                            policy "Agent 委派：越权范围直接拒绝" {
                              effect = DENY
                              priority = 5
                              description = "Agent 未携带委派关系或超出委派范围时拒绝"
                              subjectType = "AGENT"
                              resource = "*"

                              when {
                                onBehalfOf() == null
                                or (resource.sensitivity == "CRITICAL"
                                    and not (subject.roles contains "agent_privileged"))
                              }
                            }"""),
            new Seed("BUILTIN_SOD_SELF_APPROVAL_DENY", "职责分离：不得审批自己发起的申请",
                    "申请人审批自己的单据，或同时持有互斥角色时，一律拒绝。",
                    "PBAC", """
                            policy "职责分离：不得审批自己发起的申请" {
                              effect = DENY
                              priority = 1
                              description = "SoD：自审批与互斥角色双条件拒绝"
                              resource = "approval:*"
                              action in ["approve", "reject"]

                              when {
                                (resource.owner != null and resource.owner == subject.username)
                                or subject.roles containsAll ["sod_applicant", "sod_approver"]
                              }
                            }"""),
            new Seed("BUILTIN_RISK_ADAPTIVE_STEP_UP", "风险自适应：高风险会话要求升级认证",
                    "风险引擎给出高分时，即使角色与策略都匹配也要升级认证，是风险自适应授权的核心策略。",
                    "ABAC", """
                            policy "风险自适应：高风险会话要求升级认证" {
                              effect = STEP_UP
                              priority = 15
                              description = "风险分达到阈值时要求补充认证"
                              resource = "*"
                              stepUpFactors = ["MFA", "PASSKEY"]
                              riskThreshold = 70
                              riskAction = STEP_UP

                              when {
                                environment.riskScore >= 70 or environment.riskLevel in ["HIGH", "CRITICAL"]
                              }
                            }"""));

    /** 内置策略编码清单，供初始化编排方做进度展示与自检。 */
    public static final List<String> BUILTIN_CODES = SEEDS.stream().map(Seed::code).toList();

    /** 内置策略 DSL 正文清单，可直接作为策略编辑器的模板，也用于解析自检。 */
    public static final List<String> BUILTIN_DEFINITIONS = SEEDS.stream().map(Seed::definition).toList();

    /**
     * 幂等写入内置策略：按 (tenantId, code) 判重，已存在则跳过。
     * 单条失败只记录日志，不影响其余策略。
     *
     * @param tenantId 目标租户，null 或 0 表示平台级策略
     */
    public void seedIfAbsent(Long tenantId) {
        Long target = tenantId == null ? 0L : tenantId;
        int created = 0;
        int skipped = 0;
        for (Seed seed : SEEDS) {
            try {
                if (policyMapper.selectByCode(target, seed.code()) != null) {
                    skipped++;
                    continue;
                }
                policyService.create(toRequest(seed), target, true);
                created++;
            } catch (Exception e) {
                log.warn("内置策略写入失败: tenantId={}, code={}, err={}", target, seed.code(), e.getMessage());
            }
        }
        log.info("内置策略初始化完成: tenantId={}, created={}, skipped={}, total={}",
                target, created, skipped, SEEDS.size());
    }

    private PolicyUpsertRequest toRequest(Seed seed) {
        PolicyUpsertRequest request = new PolicyUpsertRequest();
        request.setCode(seed.code());
        request.setName(seed.name());
        request.setDescription(seed.description());
        request.setModel(seed.model());
        request.setDefinitionType("DSL");
        request.setDefinition(seed.definition());
        request.setEnabled(true);
        request.setDryRun(false);
        request.setValidate(true);
        request.setChangeSummary("系统内置策略初始化");
        return request;
    }
}
