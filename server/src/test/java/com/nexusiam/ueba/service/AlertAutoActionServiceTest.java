package com.nexusiam.ueba.service;

import com.nexusiam.identity.service.UserService;
import com.nexusiam.risk.impl.IpReputationService;
import com.nexusiam.risk.impl.mapper.IpReputationMapper;
import com.nexusiam.session.spi.SessionPort;
import com.nexusiam.ueba.entity.AlertEntity;
import com.nexusiam.ueba.entity.AlertRuleEntity;
import com.nexusiam.ueba.support.UebaConstants;
import com.nexusiam.ueba.support.UebaProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 断言 UEBA 自动处置传给会话模块的<b>下线原因</b>。
 *
 * <p>若 {@code apply} 传 {@code "ALERT:" + alert.getAlertNo()} 或
 * {@code "ALERT_MFA:" + alert.getAlertNo()}，两者都不在 {@link SessionPort#REASONS} 里，
 * 会被 {@code SessionService.normalizeReason} 静默回落成 {@code USER}：
 * 「UEBA 自动终止失陷账号的全部会话」在会话列表与审计里显示为「用户主动退出」，告警号也一并丢失，
 * 运维会误判为正常登出而不查阅该告警。</p>
 *
 * <p>因此断言的核心不是「原因等于 ALERT」，而是<b>该值经归一后保持不变</b>：
 * {@code canonicalReason(captured) == captured}。只要传入的值是归一的不动点，
 * {@code normalizeReason} 就不会改写它，会话行记录的即是调用方指定的原因。</p>
 *
 * <p>「哪种处置、由哪条告警触发」这一细节刻意不写入 {@code logout_reason}：那是一列闭集词表，
 * 不是外键。正向链在 {@code nxi_alert.auto_action_taken} 上（{@code apply} 的返回值即写入这一列），
 * 反向链由 {@code terminateSessions} 里那条 {@code log.info} 承担。</p>
 */
class AlertAutoActionServiceTest {

    private static final long TENANT_ID = 7L;
    private static final long USER_ID = 4242L;
    private static final String ALERT_NO = "UA20260917001";

    private SessionPort sessionPort;
    private UserService userService;
    private AlertAutoActionService service;

    @SuppressWarnings("unchecked")
    @BeforeEach
    void setUp() {
        sessionPort = mock(SessionPort.class);
        userService = mock(UserService.class);
        ObjectProvider<SessionPort> sessionPortProvider = mock(ObjectProvider.class);
        ObjectProvider<UserService> userServiceProvider = mock(ObjectProvider.class);
        when(sessionPortProvider.getIfAvailable()).thenReturn(sessionPort);
        when(userServiceProvider.getIfAvailable()).thenReturn(userService);
        service = new AlertAutoActionService(sessionPortProvider, userServiceProvider,
                mock(IpReputationMapper.class), mock(IpReputationService.class), mock(UebaProperties.class));
    }

    @ParameterizedTest(name = "[{index}] {0}")
    @ValueSource(strings = {UebaConstants.ACTION_TERMINATE_SESSION, UebaConstants.ACTION_REQUIRE_MFA})
    @DisplayName("两种终止会话的处置都必须传词表内的 ALERT，且该值经得住归一")
    void sessionTerminationCarriesAVocabularyReason(String action) {
        AlertRuleEntity rule = rule(action);

        String taken = service.apply(userAlert(), rule, "203.0.113.9");

        assertEquals(UebaConstants.ACTION_TERMINATE_SESSION, taken,
                "auto_action_taken 必须记下实际做了什么，管理员在告警详情里靠它判断处置结果");
        ArgumentCaptor<String> reason = ArgumentCaptor.forClass(String.class);
        verify(sessionPort).revokeAllOfUser(eq(TENANT_ID), eq(USER_ID), reason.capture(), any());

        String captured = reason.getValue();
        assertNotNull(captured, "下线原因为 null 会被 normalizeReason 记成 USER，等于没说");
        assertEquals(SessionPort.REASON_ALERT, captured,
                "UEBA 自动处置必须以 ALERT 下线；记成别的值会让运维看不出这条会话是被自动处置掉的");
        // 真正的不变式：传下去的值必须是归一的不动点，否则 SessionService 会把它改写成 USER
        assertEquals(captured, SessionPort.canonicalReason(captured),
                "传下去的原因 \"" + captured + "\" 不在 SessionPort.REASONS 里，"
                        + "会被 normalizeReason 静默回落成 USER——这正是本测试要防的缺陷");
    }

    @ParameterizedTest(name = "[{index}] {0}")
    @ValueSource(strings = {UebaConstants.ACTION_TERMINATE_SESSION, UebaConstants.ACTION_REQUIRE_MFA})
    @DisplayName("告警号不得被拼进下线原因（会掉出词表，反而把两个方向的链都断掉）")
    void alertNumberIsNeverInlinedIntoTheReason(String action) {
        service.apply(userAlert(), rule(action), "203.0.113.9");

        ArgumentCaptor<String> reason = ArgumentCaptor.forClass(String.class);
        verify(sessionPort).revokeAllOfUser(anyLong(), anyLong(), reason.capture(), any());
        assertFalse(reason.getValue().contains(ALERT_NO),
                "下线原因里出现了告警号 " + ALERT_NO + "：logout_reason 是闭集词表，"
                        + "拼进去就会被回落成 USER，正向链与反向链一起断掉");
        assertFalse(reason.getValue().contains(":"),
                "下线原因里出现了分隔符，说明又有人往词表里塞复合值了");
    }

    @Test
    @DisplayName("下线必须按告警自带的租户与主体执行，不得依赖调用线程的安全上下文")
    void terminationUsesTheAlertsOwnTenantAndSubject() {
        service.apply(userAlert(), rule(UebaConstants.ACTION_TERMINATE_SESSION), null);

        // 自动处置跑在定时任务或异步事件线程里，那些线程没有安全上下文；
        // 一旦这里退化成「取当前租户」，租户会被解析成平台租户，处置就打到了错误的租户上
        verify(sessionPort).revokeAllOfUser(eq(TENANT_ID), eq(USER_ID),
                eq(SessionPort.REASON_ALERT), any());
    }

    @Test
    @DisplayName("主体不是用户账号时无会话可终止，必须跳过而不是抛错")
    void nonUserSubjectIsSkipped() {
        AlertEntity alert = userAlert();
        alert.setSubjectType(UebaConstants.SUBJECT_IP);
        alert.setSubjectId(null);

        String taken = service.apply(alert, rule(UebaConstants.ACTION_TERMINATE_SESSION), "203.0.113.9");

        assertTrue(taken.startsWith("TERMINATE_SESSION:SKIPPED"),
                "跳过时必须写明原因，auto_action_taken 是管理员唯一的线索：" + taken);
        verifyNoInteractions(sessionPort);
    }

    @Test
    @DisplayName("会话模块未装配时必须跳过，不得让告警丢失")
    void missingSessionModuleIsSkipped() {
        @SuppressWarnings("unchecked")
        ObjectProvider<SessionPort> empty = mock(ObjectProvider.class);
        when(empty.getIfAvailable()).thenReturn(null);
        AlertAutoActionService withoutSessions = new AlertAutoActionService(empty, mock(ObjectProvider.class),
                mock(IpReputationMapper.class), mock(IpReputationService.class), mock(UebaProperties.class));

        String taken = withoutSessions.apply(userAlert(), rule(UebaConstants.ACTION_TERMINATE_SESSION), null);

        assertEquals("TERMINATE_SESSION:SKIPPED(会话模块未装配)", taken);
    }

    @Test
    @DisplayName("会话模块抛错时必须收口成 FAILED 文本，绝不能让告警丢失")
    void sessionFailureIsContained() {
        doThrow(new IllegalStateException("Redis 不可用"))
                .when(sessionPort).revokeAllOfUser(anyLong(), anyLong(), any(), any());

        String taken = service.apply(userAlert(), rule(UebaConstants.ACTION_TERMINATE_SESSION), null);

        assertEquals("TERMINATE_SESSION:FAILED(Redis 不可用)", taken,
                "处置失败必须把「想做什么、为什么没做成」写进 auto_action_taken");
    }

    @ParameterizedTest(name = "[{index}] {0}")
    @ValueSource(strings = {UebaConstants.ACTION_DISABLE_USER, UebaConstants.ACTION_BLOCK_IP})
    @DisplayName("停用账号与封禁 IP 都不得同时终止会话：那是另一种处置，不应合并到同一条原因")
    void otherActionsDoNotTerminateSessions(String action) {
        service.apply(userAlert(), rule(action), "203.0.113.9");

        verify(sessionPort, never()).revokeAllOfUser(anyLong(), anyLong(), any(), any());
    }

    @Test
    @DisplayName("未配置动作或 NONE 时返回 null，不做任何处置")
    void noActionMeansNoDisposal() {
        assertNull(service.apply(userAlert(), rule(UebaConstants.ACTION_NONE), null));
        assertNull(service.apply(userAlert(), rule("  "), null));
        assertNull(service.apply(userAlert(), null, null));
        verifyNoInteractions(sessionPort);
    }

    @Test
    @DisplayName("动作名大小写与首尾空白必须被归一后再分派")
    void actionNameIsNormalizedBeforeDispatch() {
        String taken = service.apply(userAlert(), rule("  terminate_session  "), null);

        assertEquals(UebaConstants.ACTION_TERMINATE_SESSION, taken);
        verify(sessionPort).revokeAllOfUser(eq(TENANT_ID), eq(USER_ID),
                eq(SessionPort.REASON_ALERT), any());
    }

    @Test
    @DisplayName("未知动作必须写明「已跳过」，不得静默当成处置成功")
    void unknownActionIsReportedNotSwallowed() {
        String taken = service.apply(userAlert(), rule("REBOOT_SERVER"), null);

        assertEquals("REBOOT_SERVER:UNSUPPORTED(未知处置动作，已跳过)", taken);
        verifyNoInteractions(sessionPort);
    }

    private static AlertEntity userAlert() {
        AlertEntity alert = new AlertEntity();
        alert.setTenantId(TENANT_ID);
        alert.setSubjectType(UebaConstants.SUBJECT_USER);
        alert.setSubjectId(USER_ID);
        alert.setAlertNo(ALERT_NO);
        alert.setTitle("异地登录后 5 分钟内下载了 2GB 数据");
        return alert;
    }

    private static AlertRuleEntity rule(String action) {
        AlertRuleEntity rule = new AlertRuleEntity();
        rule.setTenantId(TENANT_ID);
        rule.setAutoAction(action);
        return rule;
    }
}
