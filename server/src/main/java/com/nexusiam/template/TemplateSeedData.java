package com.nexusiam.template;

import com.nexusiam.template.entity.MsgTemplateEntity;
import lombok.Builder;
import lombok.Data;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * 内置默认模板清单：11 个场景的邮件模板（zh-CN/en-US 内容文件位于 classpath:templates/mail/），
 * 以及验证码类短信模板与站内信模板（内容短小，直接内联）。
 */
public final class TemplateSeedData {

    private TemplateSeedData() {
    }

    @Data
    @Builder
    public static class SeedTemplate {
        private String code;
        private String name;
        private String channel;
        private String scene;
        private String contentType;
        private String editorMode;
        private String subjectZh;
        private String subjectEn;
        /** zh-CN 内容：classpath: 前缀读文件，否则内联文本 */
        private String contentZh;
        private String contentEn;
        private String variablesJson;
        private Integer inheritBrand;
        private Integer footerEnabled;
        private Integer unsubscribeEnabled;
    }

    public static final List<String> SCENES = List.of(
            "REGISTER_VERIFY", "PASSWORD_RESET", "MFA_CODE", "MAGIC_LINK", "PERMISSION_CHANGE",
            "ACCESS_REVIEW", "ANOMALY_LOGIN", "ALERT", "DELEGATION", "WELCOME", "NOTIFY");

    /**
     * 渠道 + 场景 → 内置模板编码。
     *
     * <p>由 {@link #builtinTemplates()} 自身推导，不另写一份 slug 规则：增删模板时两边不会不一致。
     * 调用方不得直接把场景名（{@code MAGIC_LINK}、{@code MFA_CODE_SMS}）当编码传下去：
     * {@code TemplateService.findByCode} 查不到该编码，异常又被投递方的 quiet 包装捕获，
     * 结果是验证码邮件、魔法链接、密码重置全部静默失效。</p>
     *
     * @return 对应内置模板的编码；该渠道下没有这个场景的内置模板时返回 {@code null}，
     *         调用方据此跳过投递，而不是发起一次必然失败的请求
     */
    public static String builtinCode(String channel, String scene) {
        if (channel == null || scene == null) {
            return null;
        }
        return BUILTIN_CODES.get(channel.trim().toUpperCase() + '|' + scene.trim().toUpperCase());
    }

    private static final String MAIL_DIR = "classpath:templates/mail/";

    private static SeedTemplate mail(String scene, String name,
                                     String subjectZh, String subjectEn,
                                     String file, String variables, int unsubscribe) {
        return SeedTemplate.builder()
                .code("builtin.email." + scene.toLowerCase().replace('_', '-'))
                .name(name)
                .channel("EMAIL")
                .scene(scene)
                .contentType("HTML")
                .editorMode("SOURCE")
                .subjectZh(subjectZh)
                .subjectEn(subjectEn)
                .contentZh(MAIL_DIR + file + ".zh-CN.html")
                .contentEn(MAIL_DIR + file + ".en-US.html")
                .variablesJson(variables)
                .inheritBrand(1)
                .footerEnabled(1)
                .unsubscribeEnabled(unsubscribe)
                .build();
    }

    private static SeedTemplate sms(String scene, String name,
                                    String subjectZh, String contentZh, String contentEn,
                                    String variables) {
        return SeedTemplate.builder()
                .code("builtin.sms." + scene.toLowerCase().replace('_', '-'))
                .name(name)
                .channel("SMS")
                .scene(scene)
                .contentType("TEXT")
                .editorMode("SOURCE")
                .subjectZh(subjectZh)
                .subjectEn(subjectZh)
                .contentZh(contentZh)
                .contentEn(contentEn)
                .variablesJson(variables)
                .inheritBrand(0)
                .footerEnabled(0)
                .unsubscribeEnabled(0)
                .build();
    }

    private static SeedTemplate inbox(String scene, String name,
                                      String subjectZh, String subjectEn,
                                      String contentZh, String contentEn, String variables) {
        return SeedTemplate.builder()
                .code("builtin.inbox." + scene.toLowerCase().replace('_', '-'))
                .name(name)
                .channel("INBOX")
                .scene(scene)
                .contentType("TEXT")
                .editorMode("SOURCE")
                .subjectZh(subjectZh)
                .subjectEn(subjectEn)
                .contentZh(contentZh)
                .contentEn(contentEn)
                .variablesJson(variables)
                .inheritBrand(0)
                .footerEnabled(0)
                .unsubscribeEnabled(0)
                .build();
    }

    public static List<SeedTemplate> builtinTemplates() {
        String codeVars = "[{\"name\":\"code\",\"description\":\"验证码\"},{\"name\":\"ttlMinutes\",\"description\":\"有效期（分钟）\"},{\"name\":\"username\",\"description\":\"用户名\"}]";
        return List.of(
                // ===== 邮件（zh-CN + en-US 文件） =====
                mail("REGISTER_VERIFY", "注册邮箱验证", "【{{platformName}}】请验证您的邮箱",
                        "[{{platformName}}] Verify your email", "register-verify",
                        "[{\"name\":\"username\",\"description\":\"用户名\"},{\"name\":\"code\",\"description\":\"验证码\"},{\"name\":\"verifyUrl\",\"description\":\"验证链接\"},{\"name\":\"ttlMinutes\",\"description\":\"有效期（分钟）\"}]", 0),
                mail("PASSWORD_RESET", "密码重置", "【{{platformName}}】重置您的密码",
                        "[{{platformName}}] Reset your password", "password-reset",
                        "[{\"name\":\"username\",\"description\":\"用户名\"},{\"name\":\"resetUrl\",\"description\":\"重置链接\"},{\"name\":\"code\",\"description\":\"验证码\"},{\"name\":\"ttlMinutes\",\"description\":\"有效期（分钟）\"}]", 0),
                mail("MFA_CODE", "多因素认证验证码", "【{{platformName}}】您的登录验证码",
                        "[{{platformName}}] Your sign-in code", "mfa-code", codeVars, 0),
                mail("MAGIC_LINK", "邮件链接登录", "【{{platformName}}】点击链接安全登录",
                        "[{{platformName}}] Sign in with this link", "magic-link",
                        "[{\"name\":\"username\",\"description\":\"用户名\"},{\"name\":\"loginUrl\",\"description\":\"登录链接\"},{\"name\":\"ttlMinutes\",\"description\":\"有效期（分钟）\"}]", 0),
                mail("PERMISSION_CHANGE", "权限变更通知", "【{{platformName}}】您的权限发生变更",
                        "[{{platformName}}] Your permissions have changed", "permission-change",
                        "[{\"name\":\"username\",\"description\":\"用户名\"},{\"name\":\"changeSummary\",\"description\":\"变更摘要\"},{\"name\":\"operator\",\"description\":\"操作人\"},{\"name\":\"consoleUrl\",\"description\":\"控制台链接\"}]", 0),
                mail("ACCESS_REVIEW", "访问权限复审", "【{{platformName}}】请完成权限复审",
                        "[{{platformName}}] Access review required", "access-review",
                        "[{\"name\":\"username\",\"description\":\"用户名\"},{\"name\":\"reviewName\",\"description\":\"复审任务名\"},{\"name\":\"deadline\",\"description\":\"截止时间\"},{\"name\":\"reviewUrl\",\"description\":\"复审链接\"}]", 0),
                mail("ANOMALY_LOGIN", "异常登录告警", "【{{platformName}}】检测到异常登录",
                        "[{{platformName}}] Unusual sign-in detected", "anomaly-login",
                        "[{\"name\":\"username\",\"description\":\"用户名\"},{\"name\":\"loginIp\",\"description\":\"登录 IP\"},{\"name\":\"loginLocation\",\"description\":\"登录地点\"},{\"name\":\"loginTime\",\"description\":\"登录时间\"},{\"name\":\"device\",\"description\":\"设备\"},{\"name\":\"consoleUrl\",\"description\":\"控制台链接\"}]", 0),
                mail("ALERT", "安全告警", "【{{platformName}}】安全告警：{{alertTitle}}",
                        "[{{platformName}}] Security alert: {{alertTitle}}", "alert",
                        "[{\"name\":\"alertTitle\",\"description\":\"告警标题\"},{\"name\":\"alertLevel\",\"description\":\"告警级别\"},{\"name\":\"alertDetail\",\"description\":\"告警详情\"},{\"name\":\"consoleUrl\",\"description\":\"控制台链接\"}]", 0),
                mail("DELEGATION", "委派通知", "【{{platformName}}】您收到一项权限委派",
                        "[{{platformName}}] You received a delegation", "delegation",
                        "[{\"name\":\"username\",\"description\":\"用户名\"},{\"name\":\"delegator\",\"description\":\"委派方\"},{\"name\":\"scope\",\"description\":\"委派范围\"},{\"name\":\"expireAt\",\"description\":\"到期时间\"},{\"name\":\"consoleUrl\",\"description\":\"控制台链接\"}]", 0),
                mail("WELCOME", "欢迎加入", "欢迎加入 {{platformName}}",
                        "Welcome to {{platformName}}", "welcome",
                        "[{\"name\":\"username\",\"description\":\"用户名\"},{\"name\":\"consoleUrl\",\"description\":\"控制台链接\"}]", 1),
                mail("NOTIFY", "通用通知", "【{{platformName}}】{{title}}",
                        "[{{platformName}}] {{title}}", "notify",
                        "[{\"name\":\"title\",\"description\":\"通知标题\"},{\"name\":\"body\",\"description\":\"通知正文\"},{\"name\":\"actionUrl\",\"description\":\"操作链接\"},{\"name\":\"actionText\",\"description\":\"按钮文案\"}]", 1),
                // ===== 短信 =====
                sms("REGISTER_VERIFY", "注册验证短信", "注册验证",
                        "【{{platformName}}】验证码 {{code}}，{{ttlMinutes}} 分钟内有效，请勿泄露。",
                        "[{{platformName}}] Your code is {{code}}, valid for {{ttlMinutes}} minutes.", codeVars),
                sms("PASSWORD_RESET", "密码重置短信", "密码重置",
                        "【{{platformName}}】您正在重置密码，验证码 {{code}}，{{ttlMinutes}} 分钟内有效。非本人操作请忽略。",
                        "[{{platformName}}] Password reset code: {{code}}, valid for {{ttlMinutes}} minutes.", codeVars),
                sms("MFA_CODE", "MFA 验证短信", "登录验证",
                        "【{{platformName}}】登录验证码 {{code}}，{{ttlMinutes}} 分钟内有效，请勿泄露。",
                        "[{{platformName}}] Sign-in code: {{code}}, valid for {{ttlMinutes}} minutes.", codeVars),
                sms("ANOMALY_LOGIN", "异常登录短信", "异常登录提醒",
                        "【{{platformName}}】您的账号于 {{loginTime}} 在 {{loginLocation}}（{{loginIp}}）登录，如非本人操作请立即修改密码。",
                        "[{{platformName}}] Sign-in from {{loginLocation}} ({{loginIp}}) at {{loginTime}}. If this was not you, change your password now.",
                        "[{\"name\":\"loginTime\",\"description\":\"登录时间\"},{\"name\":\"loginLocation\",\"description\":\"登录地点\"},{\"name\":\"loginIp\",\"description\":\"登录 IP\"}]"),
                sms("ALERT", "安全告警短信", "安全告警",
                        "【{{platformName}}】安全告警（{{alertLevel}}）：{{alertTitle}}。{{alertDetail}}",
                        "[{{platformName}}] Security alert ({{alertLevel}}): {{alertTitle}}. {{alertDetail}}",
                        "[{\"name\":\"alertTitle\",\"description\":\"告警标题\"},{\"name\":\"alertLevel\",\"description\":\"告警级别\"},{\"name\":\"alertDetail\",\"description\":\"告警详情\"}]"),
                // ===== 站内信 =====
                // 推送审批（INTERNAL provider）把已成文的标题与正文直接写进站内信，
                // 场景取 MFA_CODE 以便 MessageDeliverer.categoryOf 归入 SECURITY 而不是 NOTIFY
                inbox("MFA_CODE", "登录验证站内信", "{{title}}", "{{title}}",
                        "{{content}}", "{{content}}",
                        "[{\"name\":\"title\",\"description\":\"标题\"},{\"name\":\"content\",\"description\":\"正文\"}]"),
                inbox("PERMISSION_CHANGE", "权限变更站内信", "您的权限发生变更", "Your permissions changed",
                        "{{changeSummary}}\n操作人：{{operator}}", "{{changeSummary}}\nOperator: {{operator}}",
                        "[{\"name\":\"changeSummary\",\"description\":\"变更摘要\"},{\"name\":\"operator\",\"description\":\"操作人\"}]"),
                inbox("ACCESS_REVIEW", "权限复审站内信", "待办：权限复审", "Action required: access review",
                        "复审任务「{{reviewName}}」需在 {{deadline}} 前完成。",
                        "Please complete review \"{{reviewName}}\" before {{deadline}}.",
                        "[{\"name\":\"reviewName\",\"description\":\"复审任务名\"},{\"name\":\"deadline\",\"description\":\"截止时间\"}]"),
                inbox("ANOMALY_LOGIN", "异常登录站内信", "检测到异常登录", "Unusual sign-in detected",
                        "{{loginTime}} 来自 {{loginLocation}}（{{loginIp}}）的登录被判定为异常，如非本人操作请立即修改密码。",
                        "Unusual sign-in at {{loginTime}} from {{loginLocation}} ({{loginIp}}).",
                        "[{\"name\":\"loginTime\",\"description\":\"登录时间\"},{\"name\":\"loginLocation\",\"description\":\"登录地点\"},{\"name\":\"loginIp\",\"description\":\"登录 IP\"}]"),
                inbox("ALERT", "安全告警站内信", "{{alertTitle}}", "{{alertTitle}}",
                        "级别：{{alertLevel}}\n{{alertDetail}}", "Level: {{alertLevel}}\n{{alertDetail}}",
                        "[{\"name\":\"alertTitle\",\"description\":\"告警标题\"},{\"name\":\"alertLevel\",\"description\":\"级别\"},{\"name\":\"alertDetail\",\"description\":\"详情\"}]"),
                inbox("DELEGATION", "委派站内信", "您收到一项权限委派", "Delegation received",
                        "{{delegator}} 将「{{scope}}」委派给您，有效期至 {{expireAt}}。",
                        "{{delegator}} delegated \"{{scope}}\" to you until {{expireAt}}.",
                        "[{\"name\":\"delegator\",\"description\":\"委派方\"},{\"name\":\"scope\",\"description\":\"范围\"},{\"name\":\"expireAt\",\"description\":\"到期时间\"}]"),
                inbox("WELCOME", "欢迎站内信", "欢迎加入", "Welcome",
                        "您好 {{username}}，欢迎使用 {{platformName}}。",
                        "Hello {{username}}, welcome to {{platformName}}.",
                        "[{\"name\":\"username\",\"description\":\"用户名\"}]"),
                inbox("NOTIFY", "通用站内信", "{{title}}", "{{title}}",
                        "{{body}}", "{{body}}",
                        "[{\"name\":\"title\",\"description\":\"标题\"},{\"name\":\"body\",\"description\":\"正文\"}]"),
                // ===== Webhook 卡片 =====
                SeedTemplate.builder()
                        .code("builtin.webhook.notify-card")
                        .name("Webhook 通知卡片")
                        .channel("WEBHOOK")
                        .scene("NOTIFY")
                        .contentType("CARD")
                        .editorMode("SOURCE")
                        .subjectZh("{{title}}")
                        .subjectEn("{{title}}")
                        .contentZh("classpath:templates/notice/webhook-card.json")
                        .contentEn("classpath:templates/notice/webhook-card.json")
                        .variablesJson("[{\"name\":\"title\",\"description\":\"标题\"},{\"name\":\"body\",\"description\":\"正文\"},{\"name\":\"actionUrl\",\"description\":\"操作链接\"}]")
                        .inheritBrand(0)
                        .footerEnabled(0)
                        .unsubscribeEnabled(0)
                        .build());
    }

    /** 「渠道|场景」→ 编码，由 {@link #builtinTemplates()} 推导，保证与清单始终一致。 */
    private static final Map<String, String> BUILTIN_CODES = builtinTemplates().stream()
            .collect(Collectors.toUnmodifiableMap(
                    seed -> seed.getChannel() + '|' + seed.getScene(),
                    SeedTemplate::getCode,
                    (first, second) -> first));

    public static MsgTemplateEntity toEntity(SeedTemplate seed, Long tenantId) {
        MsgTemplateEntity entity = new MsgTemplateEntity();
        entity.setTenantId(tenantId);
        entity.setCode(seed.getCode());
        entity.setName(seed.getName());
        entity.setChannel(seed.getChannel());
        entity.setScene(seed.getScene());
        entity.setContentType(seed.getContentType());
        entity.setEditorMode(seed.getEditorMode());
        entity.setSubjectTemplate(seed.getSubjectZh());
        entity.setVariables(seed.getVariablesJson());
        entity.setDefaultLocale("zh-CN");
        entity.setInheritBrand(seed.getInheritBrand());
        entity.setFooterEnabled(seed.getFooterEnabled());
        entity.setUnsubscribeEnabled(seed.getUnsubscribeEnabled());
        entity.setCurrentVersion(1);
        entity.setSystemBuiltin(tenantId == 0L ? 1 : 0);
        entity.setStatus("ACTIVE");
        entity.setCreatedBy("system");
        entity.setUpdatedBy("system");
        return entity;
    }
}
