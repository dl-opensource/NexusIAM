package com.nexusiam.ueba.service;

import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.TraceContext;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.risk.spi.RiskEnginePort;
import com.nexusiam.ueba.entity.AlertEntity;
import com.nexusiam.ueba.entity.AlertRuleEntity;
import com.nexusiam.ueba.mapper.AlertMapper;
import com.nexusiam.ueba.mapper.AlertRuleMapper;
import com.nexusiam.ueba.support.AnomalyFinding;
import com.nexusiam.ueba.support.UebaConstants;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.MDC;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 告警产生的事务边界：事务里只判定 + 插行，处置/通知/留痕一律在提交之后。
 *
 * <p>原来 {@code raise} 整个方法是 {@code @Transactional}，里面顺序做了「插告警行 → 终止会话/封号/封 IP →
 * SMTP/Webhook 分发 → 回写结果 → 发事件 → 记审计」。后面任一步抛异常，<b>告警行会被回滚，
 * 而会话已经断了、邮件已经发出去了</b>：管理员一条告警也看不到，却已经有人被停了号，
 * 事后连「为什么停的」都查不到。分发还会在 SMTP/Webhook 上等网络，那段时间一直占着 Hikari 连接
 * （池上限 12），一次告警风暴就能把整个应用的数据库连接耗光。</p>
 *
 * <p>纯 Mockito，不起 Spring：{@code @Transactional} 在没有代理时不生效，所以这里用
 * {@link TransactionSynchronizationManager} 手工开一个同步上下文来代表「事务进行中」，
 * 再手工触发 {@code afterCommit} / {@code afterCompletion(ROLLED_BACK)} 代表提交与回滚。
 * 判据是<b>副作用发生的时机</b>：提交前一个都不许有，回滚后一个都不许有。</p>
 */
class AlertServiceCommitBoundaryTest {

    private static final long TENANT = 7L;
    private static final long USER = 42L;
    private static final Long ALERT_ID = 100L;
    private static final String TRACE_ID = "trace-ueba-0001";

    private AlertMapper alertMapper;
    private AlertDispatcher alertDispatcher;
    private AlertAutoActionService autoActionService;
    private AuditService auditService;
    private PlatformTransactionManager transactionManager;
    private AlertService service;

    @BeforeEach
    void setUp() {
        alertMapper = mock(AlertMapper.class);
        alertDispatcher = mock(AlertDispatcher.class);
        autoActionService = mock(AlertAutoActionService.class);
        auditService = mock(AuditService.class);
        transactionManager = mock(PlatformTransactionManager.class);
        service = new AlertService(alertMapper, mock(AlertRuleMapper.class), alertDispatcher,
                autoActionService, mock(RiskEnginePort.class), auditService,
                mock(IdentityEventPublisher.class), transactionManager);
        when(alertMapper.insert(any(AlertEntity.class))).thenAnswer(call -> {
            AlertEntity entity = call.getArgument(0);
            entity.setId(ALERT_ID);
            return 1;
        });
        when(autoActionService.apply(any(), any(), any())).thenReturn(UebaConstants.ACTION_TERMINATE_SESSION);
        when(alertDispatcher.dispatch(any(), any())).thenReturn(
                new AlertDispatcher.DispatchOutcome(List.of("EMAIL"), List.of(), Map.of(), 1));
        when(transactionManager.getTransaction(any())).thenReturn(new SimpleTransactionStatus());
    }

    @AfterEach
    void tearDown() {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.clearSynchronization();
        }
        TenantContext.clear();
        TraceContext.clear();
    }

    @Test
    @DisplayName("事务进行中：只插告警行，处置/分发/回写/事件/审计一个都还没发生")
    void insideTheTransactionOnlyTheAlertRowIsInserted() {
        TransactionSynchronizationManager.initSynchronization();

        AlertEntity alert = service.raise(finding(), null);

        assertThat(alert).isNotNull();
        assertThat(alert.getId()).isEqualTo(ALERT_ID);
        assertThat(alert.getNotifyStatus()).isEqualTo(UebaConstants.NOTIFY_PENDING);
        verify(alertMapper).insert(alert);
        verifyNoInteractions(autoActionService, alertDispatcher);
        verify(auditService, never()).record(any());
        verify(alertMapper, never()).updateById(any(AlertEntity.class));
        assertThat(TransactionSynchronizationManager.getSynchronizations()).hasSize(1);
    }

    @Test
    @DisplayName("提交之后：处置 → 分发 → 回写 → 发事件 → 留痕，且返回的告警对象带上结果（详情不会停在待通知）")
    void afterCommitAppliesDispatchesWritesBackPublishesAndAudits() {
        AnomalyFinding finding = finding();
        TransactionSynchronizationManager.initSynchronization();
        AlertEntity alert = service.raise(finding, null);

        commit();

        verify(autoActionService).apply(same(alert), same(finding.getRule()), eq("203.0.113.9"));
        verify(alertDispatcher).dispatch(same(alert), same(finding.getRule()));
        verify(alertDispatcher).publishRaised(same(alert), same(finding.getRule()));
        ArgumentCaptor<AlertEntity> update = ArgumentCaptor.forClass(AlertEntity.class);
        verify(alertMapper).updateById(update.capture());
        assertThat(update.getValue().getId()).isEqualTo(ALERT_ID);
        assertThat(update.getValue().getNotifyStatus()).isEqualTo(UebaConstants.NOTIFY_SENT);
        assertThat(update.getValue().getNotifiedChannels()).isEqualTo("EMAIL");
        assertThat(update.getValue().getAutoActionTaken()).isEqualTo(UebaConstants.ACTION_TERMINATE_SESSION);
        assertThat(alert.getNotifyStatus()).isEqualTo(UebaConstants.NOTIFY_SENT);
        assertThat(alert.getNotifiedChannels()).isEqualTo("EMAIL");
        assertThat(alert.getAutoActionTaken()).isEqualTo(UebaConstants.ACTION_TERMINATE_SESSION);

        ArgumentCaptor<AuditEvent> event = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(event.capture());
        assertThat(event.getValue().getEventType()).isEqualTo("alert.raised");
        assertThat(event.getValue().getTenantId()).isEqualTo(TENANT);
        assertThat(event.getValue().getDetail()).containsEntry("notifyStatus", UebaConstants.NOTIFY_SENT);
    }

    @Test
    @DisplayName("结果回写必须 REQUIRES_NEW：afterCommit 里原事务已提交，REQUIRED 的 update 会在清理时被丢掉")
    void theOutcomeWriteBackRunsInItsOwnTransaction() {
        TransactionSynchronizationManager.initSynchronization();
        service.raise(finding(), null);

        commit();

        ArgumentCaptor<TransactionDefinition> definition = ArgumentCaptor.forClass(TransactionDefinition.class);
        verify(transactionManager).getTransaction(definition.capture());
        assertThat(definition.getValue().getPropagationBehavior())
                .isEqualTo(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        verify(transactionManager).commit(any());
        verify(alertMapper).updateById(any(AlertEntity.class));
    }

    @Test
    @DisplayName("事务回滚：告警行没了，处置/通知/审计也一个都没发生（不可逆副作用不许先于提交）")
    void rollbackLeavesNoIrreversibleSideEffects() {
        TransactionSynchronizationManager.initSynchronization();
        service.raise(finding(), null);

        TransactionSynchronizationManager.getSynchronizations()
                .forEach(sync -> sync.afterCompletion(TransactionSynchronization.STATUS_ROLLED_BACK));

        verifyNoInteractions(autoActionService, alertDispatcher);
        verify(auditService, never()).record(any());
        verify(alertMapper, never()).updateById(any(AlertEntity.class));
        verify(transactionManager, never()).getTransaction(any());
    }

    @Test
    @DisplayName("没有事务上下文时立刻收尾：定时任务/试运行这类入口不会因为等不到提交而永远不通知")
    void withoutATransactionTheSettlementRunsImmediately() {
        AlertEntity alert = service.raise(finding(), null);

        verify(autoActionService).apply(any(), any(), anyString());
        verify(alertDispatcher).dispatch(any(), any());
        verify(alertMapper).updateById(any(AlertEntity.class));
        verify(auditService).record(any());
        assertThat(alert.getNotifyStatus()).isEqualTo(UebaConstants.NOTIFY_SENT);
    }

    @Test
    @DisplayName("分发抛异常不外泄给调用方：告警行已经提交成功，不能让调用方以为整件事失败了")
    void aDispatchFailureDoesNotPropagateToTheCaller() {
        when(alertDispatcher.dispatch(any(), any())).thenThrow(new IllegalStateException("SMTP 连接超时"));
        TransactionSynchronizationManager.initSynchronization();
        AlertEntity alert = service.raise(finding(), null);

        assertDoesNotThrow(this::commit);

        verify(alertMapper).insert(alert);
        verify(alertMapper, never()).updateById(any(AlertEntity.class));
    }

    @Test
    @DisplayName("回写失败仍发事件与留痕：Webhook 订阅方与审计不能因为一次 update 失败就丢掉这条告警")
    void aWriteBackFailureStillPublishesAndAudits() {
        when(alertMapper.updateById(any(AlertEntity.class))).thenThrow(new IllegalStateException("回写失败"));
        TransactionSynchronizationManager.initSynchronization();
        service.raise(finding(), null);

        assertDoesNotThrow(this::commit);

        verify(alertDispatcher).publishRaised(any(), any());
        verify(auditService).record(any());
    }

    @Test
    @DisplayName("提交边界不切线程：TenantContext 与 MDC 的 traceId 在处置/留痕时原样还在")
    void tenantContextAndTraceIdSurviveTheCommitBoundary() {
        TenantContext.set(TenantContext.Ctx.builder().tenantId(TENANT).userId(USER).username("alice").build());
        TraceContext.put(TRACE_ID);
        AtomicLong seenTenant = new AtomicLong(-1L);
        AtomicReference<String> seenTrace = new AtomicReference<>();
        AtomicReference<String> seenThread = new AtomicReference<>();
        when(autoActionService.apply(any(), any(), any())).thenAnswer(call -> {
            seenTenant.set(TenantContext.tenantId());
            seenTrace.set(MDC.get(TraceContext.MDC_TRACE_ID));
            seenThread.set(Thread.currentThread().getName());
            return UebaConstants.ACTION_TERMINATE_SESSION;
        });
        TransactionSynchronizationManager.initSynchronization();
        service.raise(finding(), null);

        commit();

        assertThat(seenTenant.get()).isEqualTo(TENANT);
        assertThat(seenTrace.get()).isEqualTo(TRACE_ID);
        assertThat(seenThread.get()).isEqualTo(Thread.currentThread().getName());
    }

    // ============================== 桩与断言辅助 ==============================

    /** 手工触发 Spring 提交时会调的那一个回调。 */
    private void commit() {
        List<TransactionSynchronization> synchronizations = TransactionSynchronizationManager.getSynchronizations();
        assertThat(synchronizations).isNotEmpty();
        synchronizations.forEach(TransactionSynchronization::afterCommit);
    }

    private static AlertRuleEntity rule() {
        AlertRuleEntity rule = new AlertRuleEntity();
        rule.setId(5L);
        rule.setTenantId(TenantContext.PLATFORM_TENANT_ID);
        rule.setCode("RULE_NEW_GEO");
        rule.setDetectionType(UebaConstants.DT_NEW_GEO);
        rule.setSeverity(UebaConstants.SEVERITY_HIGH);
        rule.setAutoAction(UebaConstants.ACTION_TERMINATE_SESSION);
        // 冷却期为 0：抑制判定直接返回 false，本类只断言事务边界
        rule.setCooldownMinutes(0);
        rule.setWindowMinutes(60);
        return rule;
    }

    private static AnomalyFinding finding() {
        return AnomalyFinding.builder()
                .tenantId(TENANT)
                .rule(rule())
                .detectionType(UebaConstants.DT_NEW_GEO)
                .severity(UebaConstants.SEVERITY_HIGH)
                .title("alice 从新地理位置登录")
                .subjectType(UebaConstants.SUBJECT_USER)
                .subjectId(USER)
                .subjectName("alice")
                .ip("203.0.113.9")
                .geo("US-Ashburn")
                .explainText("本次登录地区不在历史基线内")
                .build();
    }
}