package com.nexusiam.template;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.template.entity.MsgTemplateEntity;
import com.nexusiam.template.entity.MsgTemplateI18nEntity;
import com.nexusiam.template.entity.MsgTemplateVersionEntity;
import com.nexusiam.template.mail.MailConfigService;
import com.nexusiam.template.mail.MailDispatchService;
import com.nexusiam.template.mail.MailModels;
import com.nexusiam.template.sms.SmsConfigService;
import com.nexusiam.template.sms.SmsSenders;
import com.nexusiam.webhook.WebhookDispatcher;
import com.nexusiam.webhook.entity.WebhookDeliveryEntity;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Tag(name = "消息模板", description = "模板中心：CRUD、多语言、版本、预览与测试发送")
@RestController
@RequestMapping("/api/v1/msg-templates")
@RequiredArgsConstructor
public class MsgTemplateController {

    private final TemplateService templateService;
    private final MailConfigService mailConfigService;
    private final MailDispatchService mailDispatchService;
    private final SmsConfigService smsConfigService;
    private final SmsSenders.SmsDispatchService smsDispatchService;
    private final ObjectProvider<NotificationPort> notificationPortProvider;
    private final WebhookDispatcher webhookDispatcher;

    @Data
    public static class PreviewRequest {
        private String locale;
        private Map<String, Object> variables;
    }

    @Data
    public static class TestSendRequest {
        /**
         * 收件目标，语义随渠道而变：EMAIL 是邮箱、SMS 是手机号、INBOX 是登录名，
         * WEBHOOK 则是「通知与集成 → Webhook」里的订阅 ID —— 该渠道没有收件人，
         * 只有已登记的回调地址。
         */
        @NotBlank(message = "测试收件人不能为空")
        private String to;
        private String locale;
        private Map<String, Object> variables;
    }

    @Data
    @Builder
    public static class WebhookTestOutcome {
        private boolean success;
        private String channel;
        private Long webhookId;
        private Long deliveryId;
        private Integer httpStatus;
        private Integer durationMs;
        private String errorCode;
        private String errorMessage;
    }

    @Data
    public static class I18nSaveRequest {
        @NotBlank(message = "语言不能为空")
        private String locale;
        private String subjectTemplate;
        private String contentTemplate;
        private List<Map<String, Object>> blocks;
        private String changeNote;
    }

    @Data
    public static class RollbackRequest {
        private Long versionId;
    }

    @Operation(summary = "分页查询模板", description = "含平台内置模板（tenant_id=0）")
    @GetMapping
    public R<PageResult<MsgTemplateEntity>> page(@RequestParam(required = false) String channel,
                                                 @RequestParam(required = false) String scene,
                                                 PageQuery query) {
        return R.ok(templateService.page(SecurityUtils.currentTenantId(), channel, scene, query));
    }

    @Operation(summary = "支持的渠道列表")
    @GetMapping("/channels")
    public R<List<String>> channels() {
        return R.ok(TemplateService.CHANNELS);
    }

    @Operation(summary = "支持的业务场景列表")
    @GetMapping("/scenes")
    public R<List<String>> scenes() {
        return R.ok(TemplateSeedData.SCENES);
    }

    @Operation(summary = "按编码查询模板")
    @GetMapping("/by-code")
    public R<MsgTemplateEntity> byCode(@RequestParam String code) {
        MsgTemplateEntity entity = templateService.findByCode(SecurityUtils.currentTenantId(), code);
        if (entity == null) {
            throw new BizException(ErrorCode.TEMPLATE_NOT_FOUND, "模板不存在: " + code);
        }
        return R.ok(entity);
    }

    @Operation(summary = "模板详情")
    @GetMapping("/{id}")
    public R<MsgTemplateEntity> get(@PathVariable Long id) {
        return R.ok(templateService.require(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "新建/更新模板")
    @PostMapping
    public R<MsgTemplateEntity> save(@Valid @RequestBody TemplateService.SaveRequest request) {
        return R.ok(templateService.save(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "删除模板", description = "平台内置模板不可删除")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        templateService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }

    @Operation(summary = "模板预览", description = "传入变量返回渲染后的标题与正文，不写发送日志")
    @PostMapping("/{id}/preview")
    public R<TemplateService.RenderedMessage> preview(@PathVariable Long id,
                                                      @RequestBody(required = false) PreviewRequest request) {
        PreviewRequest body = request == null ? new PreviewRequest() : request;
        return R.ok(templateService.renderById(SecurityUtils.currentTenantId(), id,
                body.getLocale(), body.getVariables()));
    }

    @Operation(summary = "测试发送",
            description = "按模板渲染后发送到指定邮箱/手机号、写入站内信，或投递到指定的 Webhook 订阅")
    @PostMapping("/{id}/test-send")
    public R<Object> testSend(@PathVariable Long id, @Valid @RequestBody TestSendRequest request) {
        Long tenantId = SecurityUtils.currentTenantId();
        MsgTemplateEntity template = templateService.require(tenantId, id);
        TemplateService.RenderedMessage rendered = templateService.renderTemplate(tenantId, template,
                request.getLocale(), request.getVariables());
        return switch (rendered.getChannel()) {
            case "EMAIL" -> R.ok((Object) sendMail(tenantId, rendered, request.getTo()));
            case "SMS" -> R.ok((Object) sendSms(tenantId, rendered, request.getTo()));
            case "INBOX" -> R.ok((Object) sendInbox(tenantId, rendered, request.getTo()));
            case "WEBHOOK" -> R.ok((Object) sendWebhook(tenantId, rendered, request.getTo()));
            // 兜底必须抛错。CHANNELS 新增渠道时若未在此处接入投递，返回渲染结果会使管理员
            // 看到「发送成功」而实际未发出任何数据，比直接报错更难定位
            default -> throw new BizException(ErrorCode.UNSUPPORTED,
                    "该渠道不支持测试发送: " + rendered.getChannel());
        };
    }

    private MailModels.SendOutcome sendMail(Long tenantId, TemplateService.RenderedMessage rendered, String to) {
        var config = mailConfigService.resolveDefault(tenantId);
        if (config == null) {
            throw new BizException(ErrorCode.CONFIG_NOT_FOUND, "未配置邮件通道，无法测试发送");
        }
        mailConfigService.acquireQuota(config);
        MailModels.MailMessage message = MailModels.MailMessage.builder()
                .to(List.of(to))
                .subject(rendered.getSubject())
                .html("HTML".equalsIgnoreCase(rendered.getContentType()) ? rendered.getContent() : null)
                .text("HTML".equalsIgnoreCase(rendered.getContentType()) ? null : rendered.getContent())
                .build();
        return mailDispatchService.send(config, mailConfigService.decryptPassword(config),
                mailConfigService.decryptApiKey(config), message);
    }

    private MailModels.SendOutcome sendSms(Long tenantId, TemplateService.RenderedMessage rendered, String to) {
        var config = smsConfigService.resolveDefault(tenantId);
        if (config == null) {
            throw new BizException(ErrorCode.CONFIG_NOT_FOUND, "未配置短信通道，无法测试发送");
        }
        SmsSenders.SmsMessage message = SmsSenders.SmsMessage.builder()
                .mobile(to)
                .content(rendered.getContent())
                .signName(rendered.getSmsSignName() == null ? config.getSignName() : rendered.getSmsSignName())
                .templateId(rendered.getSmsTplId())
                .templateParams(rendered.getVariables() == null ? Map.of() : rendered.getVariables())
                .build();
        return smsDispatchService.send(config, smsConfigService.decryptAccessKey(config),
                smsConfigService.decryptAccessSecret(config), message);
    }

    private Object sendInbox(Long tenantId, TemplateService.RenderedMessage rendered, String to) {
        NotificationPort port = notificationPortProvider.getIfAvailable();
        if (port == null) {
            return rendered;
        }
        NotificationPort.SendResult result = port.send(NotificationPort.SendRequest.builder()
                .tenantId(tenantId)
                .channel("INBOX")
                .templateCode(rendered.getCode())
                .scene(rendered.getScene())
                .locale(rendered.getLocale())
                .recipients(List.of(to))
                .build());
        return result;
    }

    /**
     * WEBHOOK 走 {@code sendTestEvent} 而不是通知端口：端口默认异步
     * （{@code nexusiam.mail.send-async}），会先返回 success=true 再在后台投递，测试无法验证真实结果。
     * 此处同步发送一次，把对端真实的 HTTP 状态原样返回控制台。
     */
    private WebhookTestOutcome sendWebhook(Long tenantId, TemplateService.RenderedMessage rendered, String to) {
        WebhookDeliveryEntity delivery = webhookDispatcher.sendTestEvent(tenantId, webhookIdOf(to),
                webhookPayload(rendered));
        boolean success = "SUCCESS".equals(delivery.getStatus());
        return WebhookTestOutcome.builder()
                .success(success)
                .channel("WEBHOOK")
                .webhookId(delivery.getWebhookId())
                .deliveryId(delivery.getId())
                .httpStatus(delivery.getResponseStatus())
                .durationMs(delivery.getDurationMs())
                .errorCode(success ? null : "WEBHOOK_DELIVERY_FAILED")
                .errorMessage(success ? null : delivery.getErrorMessage())
                .build();
    }

    private static Long webhookIdOf(String to) {
        try {
            return Long.valueOf(to == null ? "" : to.trim());
        } catch (NumberFormatException e) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "WEBHOOK 通道没有收件人，这一栏要填「通知与集成 → Webhook」里的订阅 ID（数字）");
        }
    }

    /** 与 {@code MessageDeliverer} 的正式投递同构，额外带 testSend 标记供对端区分测试流量。 */
    private static Map<String, Object> webhookPayload(TemplateService.RenderedMessage rendered) {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("testSend", true);
        data.put("channel", "WEBHOOK");
        data.put("templateCode", rendered.getCode());
        data.put("scene", rendered.getScene());
        data.put("locale", rendered.getLocale());
        data.put("title", rendered.getSubject());
        data.put("content", rendered.getContent());
        data.put("contentType", rendered.getContentType());
        if (rendered.getVariables() != null) {
            data.put("variables", rendered.getVariables());
        }
        return data;
    }

    @Operation(summary = "多语言版本列表")
    @GetMapping("/{id}/i18n")
    public R<List<MsgTemplateI18nEntity>> listI18n(@PathVariable Long id) {
        return R.ok(templateService.listI18n(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "新建/更新多语言版本")
    @PostMapping("/{id}/i18n")
    public R<MsgTemplateI18nEntity> saveI18n(@PathVariable Long id,
                                             @Valid @RequestBody I18nSaveRequest request) {
        return R.ok(templateService.saveI18n(SecurityUtils.currentTenantId(), id, request.getLocale(),
                request.getSubjectTemplate(), request.getContentTemplate(), request.getBlocks(),
                request.getChangeNote()));
    }

    @Operation(summary = "删除多语言版本")
    @DeleteMapping("/i18n/{i18nId}")
    public R<Void> deleteI18n(@PathVariable Long i18nId) {
        templateService.deleteI18n(SecurityUtils.currentTenantId(), i18nId);
        return R.ok();
    }

    @Operation(summary = "版本历史")
    @GetMapping("/{id}/versions")
    public R<PageResult<MsgTemplateVersionEntity>> versions(@PathVariable Long id,
                                                            @RequestParam(required = false) String locale,
                                                            PageQuery query) {
        return R.ok(templateService.versions(SecurityUtils.currentTenantId(), id, locale, query));
    }

    @Operation(summary = "回滚到指定版本")
    @PostMapping("/{id}/rollback")
    public R<Void> rollback(@PathVariable Long id, @RequestBody RollbackRequest request) {
        if (request == null || request.getVersionId() == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "versionId 不能为空");
        }
        templateService.rollback(SecurityUtils.currentTenantId(), id, request.getVersionId());
        return R.ok();
    }

    @Operation(summary = "初始化内置模板", description = "幂等：已存在的编码自动跳过")
    @PostMapping("/seed")
    public R<Integer> seed(@RequestParam(required = false, defaultValue = "0") Long tenantId) {
        return R.ok(templateService.seedIfAbsent(tenantId));
    }
}
