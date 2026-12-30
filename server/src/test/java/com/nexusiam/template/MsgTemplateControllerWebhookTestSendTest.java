package com.nexusiam.template;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.template.entity.MailConfigEntity;
import com.nexusiam.template.entity.MsgTemplateEntity;
import com.nexusiam.template.mail.MailConfigService;
import com.nexusiam.template.mail.MailDispatchService;
import com.nexusiam.template.mail.MailModels;
import com.nexusiam.template.sms.SmsConfigService;
import com.nexusiam.template.sms.SmsSenders;
import com.nexusiam.webhook.WebhookDispatcher;
import com.nexusiam.webhook.entity.WebhookDeliveryEntity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * WEBHOOK 模板的「测试发送」（纯 Mockito，无 Spring 上下文/DB/网络）。
 *
 * <p>三项必须固定：</p>
 * <ol>
 *   <li><b>测试发送必须实际投递一次。</b>WEBHOOK 落入 {@code default -> R.ok(rendered)} 时
 *       返回 HTTP 200 而未发出任何数据，管理员会据此判定回调地址可用。</li>
 *   <li><b>结果必须是对端的真实结果。</b>通知端口默认异步（{@code nexusiam.mail.send-async}），
 *       经它会先返回 success=true 再在后台投递，构成同类缺陷。因此此处同步走
 *       {@code WebhookDispatcher.sendTestEvent}，5xx 与连接失败均如实标为失败。</li>
 *   <li><b>兜底分支必须抛错。</b>{@code TemplateService.CHANNELS} 新增渠道时若未在此处接入投递，
 *       返回渲染结果即再次出现「未投递但显示成功」。</li>
 * </ol>
 */
class MsgTemplateControllerWebhookTestSendTest {

    private static final Long TENANT = 7L;
    private static final Long TEMPLATE_ID = 501L;
    private static final Long WEBHOOK_ID = 42L;
    private static final Long DELIVERY_ID = 900L;

    // 凭据保护用例专用：投递记录里带请求体与签名，二者不得出现在返回前端的测试结果里
    private static final String PLAINTEXT_SECRET = "PLAINTEXT-WEBHOOK-SECRET-4c8d2a";
    private static final String SIGNATURE_VALUE = "sha256=PLAINTEXT-SIGNATURE-9e1b7f";

    private TemplateService templateService;
    private MailConfigService mailConfigService;
    private MailDispatchService mailDispatchService;
    private SmsConfigService smsConfigService;
    private SmsSenders.SmsDispatchService smsDispatchService;
    private ObjectProvider<NotificationPort> notificationPortProvider;
    private WebhookDispatcher webhookDispatcher;
    private MsgTemplateController controller;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        templateService = mock(TemplateService.class);
        mailConfigService = mock(MailConfigService.class);
        mailDispatchService = mock(MailDispatchService.class);
        smsConfigService = mock(SmsConfigService.class);
        smsDispatchService = mock(SmsSenders.SmsDispatchService.class);
        notificationPortProvider = mock(ObjectProvider.class);
        webhookDispatcher = mock(WebhookDispatcher.class);
        controller = new MsgTemplateController(templateService, mailConfigService, mailDispatchService,
                smsConfigService, smsDispatchService, notificationPortProvider, webhookDispatcher);
        // 控制器从 SecurityUtils 取租户，而它没有 SecurityContext 时回落到 TenantContext；
        // 因此无需为取得一个 tenantId 而构造整套认证主体
        TenantContext.set(TenantContext.Ctx.builder().tenantId(TENANT).userId(42L).build());
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    // ============================== 实际投递 ==============================

    @Test
    @DisplayName("WEBHOOK 模板测试发送：真的投递一次，并把对端 200 回给控制台")
    void webhookTestSendActuallyDelivers() {
        stubRendered(rendered("WEBHOOK"));
        when(webhookDispatcher.sendTestEvent(eq(TENANT), eq(WEBHOOK_ID), any()))
                .thenReturn(delivery("SUCCESS", 200, null));

        MsgTemplateController.WebhookTestOutcome outcome = send("42");

        assertTrue(outcome.isSuccess());
        assertEquals("WEBHOOK", outcome.getChannel());
        assertEquals(WEBHOOK_ID, outcome.getWebhookId());
        assertEquals(DELIVERY_ID, outcome.getDeliveryId(), "控制台要能顺着这个 ID 跳到投递记录里看详情");
        assertEquals(Integer.valueOf(200), outcome.getHttpStatus());
        assertEquals(Integer.valueOf(120), outcome.getDurationMs());
        assertNull(outcome.getErrorCode());

        // 走同步的 dispatcher，而不是异步的通知端口：端口会先回 success=true 再在后台投递
        verifyNoInteractions(notificationPortProvider);
    }

    @Test
    @DisplayName("投递体带上渲染结果与 testSend 标记，对端才分得清测试流量和真事件")
    void webhookPayloadCarriesTheRenderedTemplate() {
        stubRendered(rendered("WEBHOOK"));
        when(webhookDispatcher.sendTestEvent(eq(TENANT), eq(WEBHOOK_ID), any()))
                .thenReturn(delivery("SUCCESS", 200, null));

        send("42");

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> captor = ArgumentCaptor.forClass(Map.class);
        verify(webhookDispatcher).sendTestEvent(eq(TENANT), eq(WEBHOOK_ID), captor.capture());
        Map<String, Object> data = captor.getValue();
        assertEquals(Boolean.TRUE, data.get("testSend"));
        assertEquals("USER_WELCOME", data.get("templateCode"));
        assertEquals("欢迎使用 NexusIAM", data.get("title"));
        assertEquals("<p>你好，张三</p>", data.get("content"));
        assertEquals(Map.of("name", "张三"), data.get("variables"));
    }

    // ============================== 失败必须如实返回 ==============================

    @Test
    @DisplayName("对端返 500：标失败并回传状态码，不能把 HTTP 200 当成投递成功")
    void serverErrorIsReportedAsFailure() {
        stubRendered(rendered("WEBHOOK"));
        when(webhookDispatcher.sendTestEvent(eq(TENANT), eq(WEBHOOK_ID), any()))
                .thenReturn(delivery("FAILED", 500, "Internal Server Error"));

        MsgTemplateController.WebhookTestOutcome outcome = send("42");

        assertFalse(outcome.isSuccess());
        assertEquals(Integer.valueOf(500), outcome.getHttpStatus());
        assertEquals("WEBHOOK_DELIVERY_FAILED", outcome.getErrorCode());
        assertEquals("Internal Server Error", outcome.getErrorMessage());
    }

    @Test
    @DisplayName("连不上对端：状态码为空、原因带回来，而不是抛 500 让管理员以为是平台坏了")
    void connectFailureIsReportedNotThrown() {
        stubRendered(rendered("WEBHOOK"));
        when(webhookDispatcher.sendTestEvent(eq(TENANT), eq(WEBHOOK_ID), any()))
                .thenReturn(delivery("FAILED", null, "Connection refused"));

        MsgTemplateController.WebhookTestOutcome outcome = send("42");

        assertFalse(outcome.isSuccess());
        assertNull(outcome.getHttpStatus());
        assertEquals("Connection refused", outcome.getErrorMessage());
    }

    // ============================== 入参与兜底 ==============================

    @Test
    @DisplayName("收件人栏填了邮箱：说清楚这一栏要填订阅 ID，且一次都不投递")
    void nonNumericTargetIsRejectedBeforeDispatch() {
        stubRendered(rendered("WEBHOOK"));

        BizException e = assertThrows(BizException.class, () -> send("ops@example.com"));

        assertEquals(ErrorCode.BAD_REQUEST, e.getErrorCode());
        assertTrue(e.getMessage().contains("订阅 ID"), "报错要告诉管理员去哪找这个数字");
        verify(webhookDispatcher, never()).sendTestEvent(anyLong(), anyLong(), any());
    }

    @Test
    @DisplayName("渠道没有对应的投递分支时必须抛错：返回渲染结果就是「显示成功但什么都没发」")
    void unknownChannelIsRefusedNotSilentlyRendered() {
        stubRendered(rendered("PUSH"));

        BizException e = assertThrows(BizException.class, () -> send("42"));

        assertEquals(ErrorCode.UNSUPPORTED, e.getErrorCode());
        assertTrue(e.getMessage().contains("PUSH"));
        verifyNoInteractions(webhookDispatcher);
    }

    @Test
    @DisplayName("渠道清单与投递分支一一对应：清单加了渠道而分支没跟上，这里先红")
    void everyDeclaredChannelHasItsOwnBranch() {
        assertEquals(List.of("EMAIL", "SMS", "INBOX", "WEBHOOK"), TemplateService.CHANNELS);
    }

    // ============================== 凭据保护 ==============================

    @Test
    @DisplayName("回给前端的结果里不出现投递请求体与签名值")
    void outcomeNeverCarriesPayloadOrSignature() {
        stubRendered(rendered("WEBHOOK"));
        WebhookDeliveryEntity delivery = delivery("FAILED", 502, "Bad Gateway");
        delivery.setRequestPayload("{\"secret\":\"" + PLAINTEXT_SECRET + "\"}");
        delivery.setSignature(SIGNATURE_VALUE);
        delivery.setRequestHeaders("{\"X-NexusIAM-Signature\":\"" + SIGNATURE_VALUE + "\"}");
        when(webhookDispatcher.sendTestEvent(eq(TENANT), eq(WEBHOOK_ID), any())).thenReturn(delivery);

        MsgTemplateController.WebhookTestOutcome outcome = send("42");

        // 响应体会被浏览器、网关与前端日志留存：签名与密钥材料一旦写入，即等于额外存储一份凭据
        String serialized = JsonUtils.toJson(outcome);
        assertFalse(serialized.contains(PLAINTEXT_SECRET), "测试结果里出现了投递请求体");
        assertFalse(serialized.contains(SIGNATURE_VALUE), "测试结果里出现了签名值");
        assertTrue(serialized.contains("Bad Gateway"), "对端的原因要说给管理员，只是不能连着请求体一起说");
    }

    // ============================== 渠道隔离 ==============================

    @Test
    @DisplayName("EMAIL 仍走邮件通道，不得改为投递 Webhook")
    void emailStillGoesThroughTheMailChannel() {
        stubRendered(rendered("EMAIL"));
        MailConfigEntity config = new MailConfigEntity();
        when(mailConfigService.resolveDefault(TENANT)).thenReturn(config);
        when(mailDispatchService.send(any(MailConfigEntity.class), any(), any(), any(MailModels.MailMessage.class)))
                .thenReturn(MailModels.SendOutcome.builder().success(true).provider("SMTP").build());

        Object data = controller.testSend(TEMPLATE_ID, request("someone@example.com")).getData();

        assertTrue(data instanceof MailModels.SendOutcome);
        verify(mailDispatchService).send(any(MailConfigEntity.class), any(), any(),
                any(MailModels.MailMessage.class));
        verifyNoInteractions(webhookDispatcher);
    }

    @Test
    @DisplayName("INBOX 仍走通知端口写站内信")
    void inboxStillGoesThroughTheNotificationPort() {
        stubRendered(rendered("INBOX"));
        NotificationPort port = mock(NotificationPort.class);
        when(notificationPortProvider.getIfAvailable()).thenReturn(port);
        when(port.send(any(NotificationPort.SendRequest.class)))
                .thenReturn(NotificationPort.SendResult.builder().success(true).channel("INBOX").build());

        Object data = controller.testSend(TEMPLATE_ID, request("zhangsan")).getData();

        assertEquals("INBOX", ((NotificationPort.SendResult) data).getChannel());
        verifyNoInteractions(webhookDispatcher);
    }

    // ============================== 夹具 ==============================

    private void stubRendered(TemplateService.RenderedMessage rendered) {
        when(templateService.require(TENANT, TEMPLATE_ID)).thenReturn(new MsgTemplateEntity());
        when(templateService.renderTemplate(eq(TENANT), any(MsgTemplateEntity.class), any(), any()))
                .thenReturn(rendered);
    }

    private static TemplateService.RenderedMessage rendered(String channel) {
        return TemplateService.RenderedMessage.builder()
                .templateId(TEMPLATE_ID)
                .code("USER_WELCOME")
                .channel(channel)
                .scene("USER_REGISTER")
                .locale("zh-CN")
                .subject("欢迎使用 NexusIAM")
                .content("<p>你好，张三</p>")
                .contentType("HTML")
                .variables(Map.of("name", "张三"))
                .build();
    }

    private static WebhookDeliveryEntity delivery(String status, Integer responseStatus, String errorMessage) {
        WebhookDeliveryEntity delivery = new WebhookDeliveryEntity();
        delivery.setId(DELIVERY_ID);
        delivery.setTenantId(TENANT);
        delivery.setWebhookId(WEBHOOK_ID);
        delivery.setEventType("webhook.test");
        delivery.setStatus(status);
        delivery.setResponseStatus(responseStatus);
        delivery.setErrorMessage(errorMessage);
        delivery.setDurationMs(120);
        return delivery;
    }

    private static MsgTemplateController.TestSendRequest request(String to) {
        MsgTemplateController.TestSendRequest request = new MsgTemplateController.TestSendRequest();
        request.setTo(to);
        request.setLocale("zh-CN");
        request.setVariables(Map.of("name", "张三"));
        return request;
    }

    /** 收件人栏在 WEBHOOK 下语义是订阅 ID，各用例只改这一处入参。 */
    private MsgTemplateController.WebhookTestOutcome send(String to) {
        R<Object> response = controller.testSend(TEMPLATE_ID, request(to));
        assertEquals(ErrorCode.SUCCESS.getCode(), response.getCode());
        return (MsgTemplateController.WebhookTestOutcome) response.getData();
    }
}
