package com.nexusiam.template;

import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.template.entity.MsgSendLogEntity;
import com.nexusiam.template.mapper.MsgSendLogMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 发送日志的收件人脱敏与单条回显（纯 Mockito，无 Spring 上下文 / DB / Redis）。
 *
 * <p>收件人列是本平台里唯一「落库存真值、对外只给掩码」的身份字段：它既不能像用户表的
 * email 那样整列脱敏（投递链路需要真实地址），也不能像审计明细那样完全不展示
 * （排查「验证码发给了谁」依赖它）。因此口径是「读路径一律脱敏 + 需要明文时单条回显并留痕」。</p>
 *
 * <p>此处固定四项：<b>列表与详情均已脱敏</b>、<b>脱敏不回写库</b>、<b>回显确实返回原文</b>、
 * <b>每回显一条恰好留一条审计且审计里没有明文</b>。最后一项是关键——审计明细长期留存、
 * 可被审计员批量读取，写入明文等于在掩码之外另存一份未脱敏副本。</p>
 */
class SendLogRecipientMaskingTest {

    private static final Long TENANT = 7L;
    private static final Long OTHER_TENANT = 8L;
    private static final Long LOG_ID = 101L;
    private static final String EMAIL = "zhangsan@example.com";
    private static final String MOBILE = "13812348888";
    private static final String TEMPLATE_CODE = "LOGIN_CODE";

    private MsgSendLogMapper sendLogMapper;
    private AuditService auditService;
    private SendLogService service;

    @BeforeEach
    void setUp() {
        sendLogMapper = mock(MsgSendLogMapper.class);
        auditService = mock(AuditService.class);
        service = new SendLogService(sendLogMapper, auditService);
    }

    // ============================== 读路径脱敏 ==============================

    @Test
    @DisplayName("列表返回的收件人已脱敏，其余字段原样，且不回写数据库")
    void theListMasksRecipientsAndLeavesOtherFieldsAlone() {
        when(sendLogMapper.selectPage(any(), any())).thenReturn(pageOf(LOG_ID, EMAIL, 102L, MOBILE));

        PageResult<MsgSendLogEntity> result = service.page(
                TENANT, null, null, null, null, null, null, new PageQuery());

        List<MsgSendLogEntity> records = result.getRecords();
        assertEquals("z***@example.com", records.get(0).getRecipient(),
                "邮箱必须保留首字符与域名，运维要能直接判断是哪个域、哪个用户");
        assertEquals("138****8888", records.get(1).getRecipient(),
                "手机号必须保留前 3 后 4，否则「收到验证码了吗」这类排障就无法核对");
        assertEquals(TEMPLATE_CODE, records.get(0).getTemplateCode(), "其余字段不该被脱敏波及");
        assertEquals("SENT", records.get(0).getStatus());
        assertEquals(2L, result.getTotal());
        verify(sendLogMapper, never()).updateById(any(MsgSendLogEntity.class));
    }

    @Test
    @DisplayName("详情与列表同一口径：收件人已脱敏")
    void theDetailMasksTheRecipientToo() {
        when(sendLogMapper.selectById(LOG_ID)).thenReturn(row(LOG_ID, EMAIL));

        MsgSendLogEntity detail = service.get(TENANT, LOG_ID);

        assertEquals("z***@example.com", detail.getRecipient(),
                "详情页可直接展开，明文写进它的返回值等于掩码只覆盖了列表");
    }

    @Test
    @DisplayName("其他租户的发送记录按不存在处理，读到的不是脱敏值而是 null")
    void anotherTenantsRecordIsNotReadable() {
        when(sendLogMapper.selectById(LOG_ID)).thenReturn(row(LOG_ID, EMAIL));

        assertNull(service.get(OTHER_TENANT, LOG_ID));
        assertNull(service.revealRecipient(OTHER_TENANT, LOG_ID, null));
        verify(auditService, never()).record(any());
    }

    // ============================== 单条回显 ==============================

    @Test
    @DisplayName("回显交出的是真实地址，同时恰好留下一条审计")
    void theRevealReturnsTheRawRecipientAndIsAuditedOnce() {
        when(sendLogMapper.selectById(LOG_ID)).thenReturn(row(LOG_ID, EMAIL));

        assertEquals(EMAIL, service.revealRecipient(TENANT, LOG_ID, "收件人反馈没收到验证码"));

        AuditEvent event = capturedEvent();
        assertEquals(SendLogService.EVENT_RECIPIENT_REVEALED, event.getEventType());
        assertEquals(AuditCategory.TEMPLATE, event.getCategory());
        assertEquals(TENANT, event.getTenantId(),
                "租户必须显式带上：缺租户时 AuditService.enrich 会兜底记到默认租户的链上");
        assertEquals("MSG_SEND_LOG", event.getTargetType());
        assertEquals(String.valueOf(LOG_ID), event.getTargetId(),
                "targetId 记不到那一条日志，「这个地址被谁翻过」就永远查不出来");
        assertEquals(TEMPLATE_CODE, event.getTargetName());
        assertEquals("收件人反馈没收到验证码", event.getDetail().get("reason"),
                "理由要照实带进明细：只记「谁看了」而不记「为什么看」，事后仍说不清这次访问是否正当");
    }

    @Test
    @DisplayName("审计明细里只有掩码，没有明文：证据本身不能再写入一份明文")
    void theAuditDetailCarriesTheMaskedValueOnly() {
        when(sendLogMapper.selectById(LOG_ID)).thenReturn(row(LOG_ID, EMAIL));

        service.revealRecipient(TENANT, LOG_ID, "排查");

        Map<String, Object> detail = capturedEvent().getDetail();
        assertEquals("z***@example.com", detail.get("recipient"));
        assertEquals(LOG_ID, detail.get("logId"));

        String serialized = JsonUtils.toJson(detail);
        assertFalse(serialized.contains(EMAIL),
                "哈希链可被审计员与运维批量读取，写入明文等于另存一份没有掩码的副本");
        assertFalse(serialized.contains("zhangsan"), "连完整本地部分也不该出现");
    }

    @Test
    @DisplayName("没有理由也照记：理由为空只说明调用方没填，不能因此少一条痕迹")
    void aRevealWithoutAReasonIsStillAudited() {
        when(sendLogMapper.selectById(LOG_ID)).thenReturn(row(LOG_ID, MOBILE));

        assertEquals(MOBILE, service.revealRecipient(TENANT, LOG_ID, "  "));

        AuditEvent event = capturedEvent();
        assertFalse(event.getDetail().containsKey("reason"), "空白理由不该变成一个空格串混进明细");
    }

    @Test
    @DisplayName("不存在的记录：返回 null 且不写审计")
    void aMissingRecordLeavesNoTrace() {
        when(sendLogMapper.selectById(LOG_ID)).thenReturn(null);

        assertNull(service.revealRecipient(TENANT, LOG_ID, "排查"));

        verify(auditService, never()).record(any());
    }

    @Test
    @DisplayName("收件人为空时不写审计：没有任何值被揭开，记一条只会稀释真正的那几条")
    void aBlankRecipientIsNotReportedAsAReveal() {
        when(sendLogMapper.selectById(LOG_ID)).thenReturn(row(LOG_ID, "  "));

        assertTrue(service.revealRecipient(TENANT, LOG_ID, "排查").isBlank());

        verify(auditService, never()).record(any());
    }

    // ============================== 桩 ==============================

    private static MsgSendLogEntity row(long id, String recipient) {
        MsgSendLogEntity log = new MsgSendLogEntity();
        log.setId(id);
        log.setTenantId(TENANT);
        log.setChannel("EMAIL");
        log.setScene("LOGIN_CODE");
        log.setTemplateCode(TEMPLATE_CODE);
        log.setRecipient(recipient);
        log.setStatus("SENT");
        return log;
    }

    private static Page<MsgSendLogEntity> pageOf(long firstId, String firstRecipient,
                                                long secondId, String secondRecipient) {
        Page<MsgSendLogEntity> page = new Page<>(1, 20);
        page.setRecords(List.of(row(firstId, firstRecipient), row(secondId, secondRecipient)));
        page.setTotal(2);
        return page;
    }

    private AuditEvent capturedEvent() {
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        return captor.getValue();
    }
}
