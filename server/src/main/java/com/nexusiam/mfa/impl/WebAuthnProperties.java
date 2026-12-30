package com.nexusiam.mfa.impl;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

@Data
@Component
@ConfigurationProperties(prefix = "nexusiam.webauthn")
public class WebAuthnProperties {

    private String rpName = "NexusIAM";
    /**
     * 依赖域。留空时由 {@code nexusiam.base-url} 的主机名推导：多租户按
     * {@code {租户编码}.{基域}} 分入口时，基址主机正是这些子域的父域，
     * 主域注册的 Passkey 在子域同样可用。
     */
    private String rpId = "";
    private String attestationPreference = "none";
    /**
     * 刻意保持 preferred：改为 required 会使已注册的免 PIN 密钥立即校验失败。
     * 「未执行用户验证即不构成完成 MFA」由登录链路按断言中的 UV 位判定，不在 ceremony 上强制。
     */
    private String userVerificationPreference = "preferred";
    private long timeoutMillis = 120000;
    /** challenge 有效期（秒） */
    private int challengeTtlSeconds = 180;
    /** 允许的 Origin，为空时由 nexusiam.base-url 推导 */
    private List<String> allowedOrigins = new ArrayList<>();
    /** 是否要求 discoverable credential（Passkey 无用户名登录） */
    private boolean residentKeyPreferred = true;
    /** 计数器回退时是否直接拒绝认证 */
    private boolean rejectOnCounterRegression = false;
}
