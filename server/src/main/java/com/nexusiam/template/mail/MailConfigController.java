package com.nexusiam.template.mail;

import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.template.entity.MailConfigEntity;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@Tag(name = "邮件配置", description = "SMTP / SendGrid / 阿里邮件推送 / 腾讯 SES 通道管理")
@RestController
@RequestMapping("/api/v1/mail-configs")
@RequiredArgsConstructor
@Validated
public class MailConfigController {

    private final MailConfigService mailConfigService;

    @Data
    public static class TestRequest {
        @NotBlank(message = "测试收件人不能为空")
        private String to;
    }

    @Operation(summary = "分页查询邮件配置")
    @GetMapping
    public R<PageResult<Map<String, Object>>> page(PageQuery query) {
        return R.ok(mailConfigService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "支持的服务商列表")
    @GetMapping("/providers")
    public R<List<String>> providers() {
        return R.ok(MailConfigService.PROVIDERS);
    }

    @Operation(summary = "当前租户生效的默认配置")
    @GetMapping("/default")
    public R<Map<String, Object>> defaultConfig() {
        MailConfigEntity config = mailConfigService.resolveDefault(SecurityUtils.currentTenantId());
        return R.ok(config == null ? null : mailConfigService.toVo(config));
    }

    @Operation(summary = "新建/更新邮件配置")
    @PostMapping
    public R<Map<String, Object>> save(@Valid @RequestBody MailConfigService.SaveRequest request) {
        return R.ok(mailConfigService.toVo(
                mailConfigService.save(SecurityUtils.currentTenantId(), request)));
    }

    @Operation(summary = "删除邮件配置")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        mailConfigService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }

    @Operation(summary = "测试发送", description = "向指定邮箱发送测试邮件，验证通道连通性")
    @PostMapping("/{id}/test")
    public R<MailModels.SendOutcome> test(@PathVariable Long id, @Valid @RequestBody TestRequest request) {
        return R.ok(mailConfigService.test(SecurityUtils.currentTenantId(), id, request.getTo()));
    }
}
