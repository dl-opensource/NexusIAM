package com.nexusiam.session.impl;

import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.session.impl.entity.SessionEntity;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

import java.util.Set;

/**
 * 账号被停用、离职或锁定时，终止其全部会话。
 *
 * <p>{@code UserService.changeStatus} 只修改状态、写审计、发事件，不终止会话。
 * 已停用账号在浏览器会话到达空闲超时前仍可操作控制台，其 OIDC refresh token 仍可无限续期。
 * 本监听器补齐该处置缺口。</p>
 *
 * <p>令牌吊销不在此处执行：本监听器调用 {@code revokeAllOfUser}，该方法收尾时经
 * {@code TokenRevocationPort} 联动吊销令牌（见 {@code SessionService.revokeTokensOfUser}）。
 * 会话与令牌两条链路在同一处挂钩，不会出现会话已终止而令牌仍有效的状态。</p>
 *
 * <p>使用 {@code AFTER_COMMIT}：状态变更落库后才执行吊销。在事务内执行时，
 * 事务回滚不会撤销已完成的会话吊销。与 {@code SessionRevocationListener} 采用同一处理方式。</p>
 *
 * <p>刻意不监听 {@code USER_UNLOCKED} 与 {@code USER_ACTIVATED}：两者表示恢复访问而非处置。
 * {@code UserService.unlock} 同样发布 {@code USER_UNLOCKED}，监听该事件会在解锁时终止会话。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AccountDisposalListener {

    /** 这三个状态表示该账号不应再持有任何访问权限，因此终止其全部会话。 */
    private static final Set<String> DISPOSAL_EVENTS = Set.of(
            IdentityEvents.USER_SUSPENDED, IdentityEvents.USER_OFFBOARDED, IdentityEvents.USER_LOCKED);

    private final SessionService sessionService;

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onIdentityEvent(IdentityEvent event) {
        if (event == null || !DISPOSAL_EVENTS.contains(event.getEventType())) {
            return;
        }
        Long tenantId = event.getTenantId();
        Long userId = asLong(event.getPayload().get("userId"));
        if (tenantId == null || userId == null) {
            log.warn("账号处置事件缺少 tenantId/userId，跳过会话终止: eventType={}, eventId={}",
                    event.getEventType(), event.getEventId());
            return;
        }
        try {
            // nxi_session.logout_reason 词表中没有「账号处置」项，取语义最接近的 ADMIN：
            // 停用与离职均为管理动作；锁定可能由登录失败自动触发，但同样不属于用户自助登出
            sessionService.revokeAllOfUser(tenantId, userId, SessionEntity.REASON_ADMIN, null);
        } catch (RuntimeException e) {
            // 事务已提交，账号状态变更已生效。此处继续上抛只会让调用方收到 500，
            // 因此仅记录错误日志，不改变已成功的处置结果
            log.error("账号处置后终止会话失败: tenantId={}, userId={}, eventType={}, err={}",
                    tenantId, userId, event.getEventType(), e.getMessage(), e);
        }
    }

    private static Long asLong(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value instanceof String text && !text.isBlank()) {
            try {
                return Long.parseLong(text.trim());
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }
}
