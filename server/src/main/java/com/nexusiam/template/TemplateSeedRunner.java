package com.nexusiam.template;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

/**
 * 启动时幂等注册平台内置消息模板（tenant_id=0），已存在的编码自动跳过。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class TemplateSeedRunner implements ApplicationRunner {

    private final TemplateService templateService;

    @Override
    public void run(ApplicationArguments args) {
        try {
            int seeded = templateService.seedIfAbsent(0L);
            if (seeded > 0) {
                log.info("内置消息模板初始化完成，新增 {} 个", seeded);
            }
        } catch (Exception e) {
            // 与 DataBootstrap 不同，此处刻意不让启动失败：内置模板只影响通知与找回密码等
            // 次要流程，核心认证不受影响，且模板可在控制台「品牌与登录体验 → 模板中心」手工补齐。
            // 因一个通知模板使整个 IAM 进入 CrashLoopBackOff，会把局部降级放大为全站不可用。
            // 但必须记录完整堆栈：只记 getMessage() 时，运维看到的现象是「用户收不到重置邮件」，
            // 无法判断是模板缺失、SMTP 未配置还是渲染报错。
            log.error("内置消息模板初始化失败，找回密码 / 邮箱验证码 / 通知邮件将无法渲染，"
                    + "请在控制台模板中心手工补齐或修复后重启: {}", e.getMessage(), e);
        }
    }
}
