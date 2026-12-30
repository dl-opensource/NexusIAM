package com.nexusiam.session.impl;

import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.session.impl.entity.SessionEntity;
import com.nexusiam.session.spi.SessionRevocationScope;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 口令变更后强制下线。
 *
 * <p>{@code user.password.changed} 的全部改密入口都必须触发会话吊销。管理员重置与 SCIM 改密
 * 只更新口令哈希，若未吊销会话，攻击者已建立的会话仍然有效；口令泄露正是运维重置口令的主要动机。</p>
 *
 * <p>语义：</p>
 * <ul>
 *   <li>管理员重置 / SCIM 改密 / 令牌找回：当前主体不是受害用户本人（甚至没有用户主体），
 *       不存在需要保留的会话，名下全部会话一律终止；</li>
 *   <li>自助改密（{@code /api/v1/auth/password/change}）：由 {@link SessionRevocationScope} 抑制，
 *       仍走 LoginOrchestrator 中受 {@code revokeOtherSessions} 约束的逻辑，避免同一动作出现两套吊销语义；</li>
 *   <li>自助改密（{@code /api/v1/users/password/change}）：由本监听器执行，但保留发起改密的那条会话
 *       ——「其它会话下线」中的"其它"以当前会话为参照，见 {@link #actorOf}；</li>
 *   <li>幂等：吊销前先统计活跃会话，已终止的会话不会被再次处理，重复事件不报错。</li>
 * </ul>
 *
 * <p>使用 {@code AFTER_COMMIT} 而非普通监听：口令变更是安全关键动作且已落库，
 * 会话吊销失败不得回滚该变更——口令变更失败的后果比保留一个旧会话更严重。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SessionRevocationListener {

    private static final String ACTION = "session.revoke_on_password_changed";

    private final SessionService sessionService;
    private final AuditService auditService;

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onIdentityEvent(IdentityEvent event) {
        if (event == null || !IdentityEvents.USER_PASSWORD_CHANGED.equals(event.getEventType())) {
            return;
        }
        if (SessionRevocationScope.suppressed()) {
            // 自助改密链路由 revokeOtherSessions 决定吊销范围，此处不重复吊销
            return;
        }
        Long tenantId = event.getTenantId();
        Long userId = asLong(event.getPayload().get("userId"));
        if (tenantId == null || userId == null) {
            log.warn("口令变更事件缺少 tenantId/userId，跳过会话吊销: eventId={}", event.getEventId());
            return;
        }
        String operator = asText(event.getPayload().get("operator"));
        UserPrincipal actor = actorOf(userId);
        String keepSessionId = actor == null ? null : actor.getSessionId();
        try {
            int revoked = (int) sessionService.activeSessionsOf(tenantId, userId).stream()
                    .filter(session -> !session.getId().equals(keepSessionId))
                    .count();
            sessionService.revokeAllOfUser(tenantId, userId, SessionEntity.REASON_PASSWORD_CHANGED, keepSessionId);
            audit(tenantId, userId, operator, event, revoked, actor != null, keepSessionId,
                    AuditResult.SUCCESS, null);
        } catch (Exception e) {
            // 事务已提交，口令变更已生效；此处继续上抛只会让调用方收到 500
            log.error("口令变更后吊销会话失败: tenantId={}, userId={}, err={}",
                    tenantId, userId, e.getMessage(), e);
            audit(tenantId, userId, operator, event, -1, actor != null, keepSessionId,
                    AuditResult.FAILURE, e.getMessage());
        }
    }

    /**
     * 本次口令变更是否由用户自己发起：当前登录主体即事件中的用户。
     *
     * <p>自助改密保留发起它的那条会话——「其它会话下线」中的"其它"以当前会话为参照。
     * 管理员重置口令时当前主体是管理员，SCIM 供给与令牌找回时没有用户主体，
     * 两种情况都返回 {@code null}，名下会话全部终止。</p>
     *
     * <p>{@code AFTER_COMMIT} 监听与发布方同线程同步执行，此刻 SecurityContext 仍在，
     * 读到的是发起本次改密的那个请求。</p>
     */
    private static UserPrincipal actorOf(Long userId) {
        return SecurityUtils.currentPrincipal()
                .filter(principal -> userId.equals(principal.getId()))
                .orElse(null);
    }

    private void audit(Long tenantId, Long userId, String operator, IdentityEvent event, int revoked,
                       boolean selfService, String keepSessionId, AuditResult result, String errorMessage) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("trigger", event.getEventType());
        detail.put("eventId", event.getEventId());
        detail.put("operator", operator);
        detail.put("self", selfService);
        detail.put("revokedSessions", Math.max(revoked, 0));
        detail.put("keptSession", keepSessionId);
        detail.put("reason", SessionEntity.REASON_PASSWORD_CHANGED);
        AuditEvent auditEvent = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.SESSION)
                .eventType(IdentityEvents.SESSION_REVOKED)
                .action(ACTION)
                .result(result)
                .severity(result == AuditResult.SUCCESS ? AuditSeverity.INFO : AuditSeverity.WARN)
                // actorType / actorId 刻意留空：管理员重置与 SCIM 改密的操作人不是受害者本人，
                // 由 AuditService.enrich 从 TenantContext / SecurityContext 解析，避免归属错误。
                .actorName(operator)
                .targetType("USER")
                .targetId(String.valueOf(userId))
                .resource("session:user:" + userId)
                .detail(detail)
                .errorCode(result == AuditResult.SUCCESS ? null : ErrorCode.INTERNAL_ERROR.name())
                .errorMessage(errorMessage)
                .build();
        try {
            auditService.record(auditEvent);
        } catch (Exception e) {
            log.warn("记录口令变更吊销审计失败: tenantId={}, userId={}, err={}", tenantId, userId, e.getMessage());
        }
    }

    private static Long asLong(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value instanceof String text && !text.isBlank()) {
            try {
                return Long.valueOf(text.trim());
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    private static String asText(Object value) {
        return value == null ? null : String.valueOf(value);
    }
}
