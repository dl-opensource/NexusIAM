package com.nexusiam.governance.support;

import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.audit.AuditService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 治理模块的审计写入封装。
 *
 * <p>{@code AuditService} 是 append-only 且带哈希链的，写入本身很便宜，但每次都要拼十几个字段。
 * 治理模块的审计点密集（申请、审批、转办、加签、撤回、超时、落地、回收、续期、审查决策、审查收尾），
 * 统一走这里可以保证 {@code actorName} 在定时任务场景下不会被漏掉——调度线程没有 SecurityContext，
 * {@code AuditService#enrich} 从 TenantContext 兜底取到的会是 null，审计里就成了"匿名操作"。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class GovAudit {

    private final AuditService auditService;

    /** 键值对快速构造审计明细，奇数个参数时最后一个键的值记为 null（调用方笔误可见于日志）。 */
    public static Map<String, Object> details(Object... keyValues) {
        Map<String, Object> detail = new LinkedHashMap<>();
        if (keyValues == null) {
            return detail;
        }
        for (int i = 0; i < keyValues.length; i += 2) {
            Object key = keyValues[i];
            Object value = i + 1 < keyValues.length ? keyValues[i + 1] : null;
            if (key != null) {
                detail.put(String.valueOf(key), value);
            }
        }
        return detail;
    }

    /** 成功操作。 */
    public void record(Long tenantId, AuditCategory category, String eventType, String actorName,
                       String targetType, String targetId, String targetName, String resource,
                       Map<String, Object> detail) {
        submit(tenantId, category, eventType, AuditResult.SUCCESS, AuditSeverity.INFO, actorName,
                targetType, targetId, targetName, resource, detail, null, null);
    }

    /** 操作失败（系统或数据原因），审计里必须能看到失败原因，否则排查只能靠日志。 */
    public void failure(Long tenantId, AuditCategory category, String eventType, String actorName,
                        String targetType, String targetId, String targetName, String resource,
                        Map<String, Object> detail, String errorCode, String errorMessage) {
        submit(tenantId, category, eventType, AuditResult.FAILURE, AuditSeverity.WARN, actorName,
                targetType, targetId, targetName, resource, detail, errorCode, errorMessage);
    }

    /** 操作被拒绝（越权、职责分离、状态不允许），严重级别高于普通失败。 */
    public void denied(Long tenantId, AuditCategory category, String eventType, String actorName,
                       String targetType, String targetId, String targetName, String resource,
                       Map<String, Object> detail, String errorCode, String errorMessage) {
        submit(tenantId, category, eventType, AuditResult.DENIED, AuditSeverity.WARN, actorName,
                targetType, targetId, targetName, resource, detail, errorCode, errorMessage);
    }

    private void submit(Long tenantId, AuditCategory category, String eventType, AuditResult result,
                        AuditSeverity severity, String actorName, String targetType, String targetId,
                        String targetName, String resource, Map<String, Object> detail,
                        String errorCode, String errorMessage) {
        try {
            AuditEvent event = AuditEvent.builder()
                    .tenantId(tenantId)
                    .category(category)
                    .eventType(eventType)
                    .action(eventType)
                    .result(result)
                    .severity(severity)
                    .actorName(actorName)
                    .targetType(targetType)
                    .targetId(targetId)
                    .targetName(targetName)
                    .resource(resource)
                    .detail(detail == null || detail.isEmpty() ? null : new LinkedHashMap<>(detail))
                    .errorCode(errorCode)
                    .errorMessage(errorMessage)
                    .build();
            auditService.record(event);
        } catch (Exception e) {
            // 审计写入失败不能反过来打断治理动作：单据已经落地，回滚它会造成更严重的不一致
            log.error("治理审计写入失败 eventType={} target={}: {}", eventType, targetId, e.getMessage());
        }
    }
}
