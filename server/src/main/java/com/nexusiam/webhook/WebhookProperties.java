package com.nexusiam.webhook;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * Webhook 全局默认参数，绑定 application.yml 中的 nexusiam.webhook.*。
 */
@Data
@Component
@ConfigurationProperties(prefix = "nexusiam.webhook")
public class WebhookProperties {

    /** 失败后的最大重试次数 */
    private int maxRetries = 5;
    private int timeoutMs = 10000;
    /** SHA256 / SM3 */
    private String signatureAlgorithm = "SHA256";
    private String userAgent = "NexusIAM-Webhook/1.0";

    /**
     * 认领租约（秒）。领取后这条记录在租约内不会被别的节点再领；
     * 必须显著大于单条最坏耗时（{@code connectTimeout + readTimeout}，默认各 10 秒），
     * 否则会出现「还在发、租约已过期、另一个节点又发一次」。
     */
    private int claimLeaseSeconds = 180;
}
