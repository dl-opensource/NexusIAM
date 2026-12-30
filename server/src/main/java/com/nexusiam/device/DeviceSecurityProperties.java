package com.nexusiam.device;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 绑定 nexusiam.security 中与设备相关的配置项（可信设备 cookie 名、指纹 cookie 名）。
 */
@Data
@Component
@ConfigurationProperties(prefix = "nexusiam.security")
public class DeviceSecurityProperties {

    private String trustedDeviceCookie = "NEXUSIAM_TRUSTED_DEVICE";
    private String deviceFpCookie = "NEXUSIAM_DEVICE_FP";
    /** 前端上报指纹的请求头 */
    private String deviceFingerprintHeader = "X-Device-Fingerprint";
    /** 默认可信天数 */
    private int defaultTrustDays = 30;
    /** 可信天数上限 */
    private int maxTrustDays = 90;
    /** 可信设备 cookie 的 Domain，为空时使用当前请求域 */
    private String cookieDomain;
    private boolean cookieSecure = false;
}
