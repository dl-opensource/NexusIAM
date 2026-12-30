package com.nexusiam.template.sms;

import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.template.entity.SmsConfigEntity;
import com.nexusiam.template.mail.MailModels;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@Tag(name = "短信配置", description = "阿里云 / 腾讯云 / 华为云 / 自定义短信通道管理")
@RestController
@RequestMapping("/api/v1/sms-configs")
@RequiredArgsConstructor
public class SmsConfigController {

    private final SmsConfigService smsConfigService;

    @Data
    public static class TestRequest {
        @NotBlank(message = "测试手机号不能为空")
        private String mobile;
        private String content;
    }

    @Operation(summary = "分页查询短信配置")
    @GetMapping
    public R<PageResult<Map<String, Object>>> page(PageQuery query) {
        return R.ok(smsConfigService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "支持的服务商列表")
    @GetMapping("/providers")
    public R<List<String>> providers() {
        return R.ok(SmsConfigService.PROVIDERS);
    }

    @Operation(summary = "当前租户生效的默认配置")
    @GetMapping("/default")
    public R<Map<String, Object>> defaultConfig() {
        SmsConfigEntity config = smsConfigService.resolveDefault(SecurityUtils.currentTenantId());
        return R.ok(config == null ? null : smsConfigService.toVo(config));
    }

    @Operation(summary = "新建/更新短信配置")
    @PostMapping
    public R<Map<String, Object>> save(@Valid @RequestBody SmsConfigService.SaveRequest request) {
        return R.ok(smsConfigService.toVo(
                smsConfigService.save(SecurityUtils.currentTenantId(), request)));
    }

    @Operation(summary = "删除短信配置")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        smsConfigService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }

    @Operation(summary = "测试发送", description = "向指定手机号发送测试短信，验证通道连通性")
    @PostMapping("/{id}/test")
    public R<MailModels.SendOutcome> test(@PathVariable Long id, @Valid @RequestBody TestRequest request) {
        return R.ok(smsConfigService.test(SecurityUtils.currentTenantId(), id,
                request.getMobile(), request.getContent()));
    }
}
