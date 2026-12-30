package com.nexusiam.notify.impl;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 通知发送参数，绑定 application.yml 中的 nexusiam.mail.*。
 */
@Data
@Component
@ConfigurationProperties(prefix = "nexusiam.mail")
public class NotifyProperties {

    /** 未匹配到租户级配置时使用的兜底服务商 */
    private String defaultProvider = "SMTP";
    /** 是否异步发送 */
    private boolean sendAsync = true;
    /** 全局每日发送上限，0 表示不限制 */
    private int dailyLimit = 0;
}
