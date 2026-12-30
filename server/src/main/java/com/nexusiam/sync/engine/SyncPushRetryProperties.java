package com.nexusiam.sync.engine;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 身份同步出站推送重试的全局参数，绑定 {@code nexusiam.sync-push-retry.*}。
 *
 * <p>与 {@code AppProvisioningProperties} 一样刻意<b>没有</b>总开关：要不要往外部系统推，
 * 是逐身份源的 {@code nxi_id_source.reverse_push_enabled} 与方向配置；
 * 在全局再放一个开关，等于让「界面上开着、实际上什么都没发生」多出第二种成因。</p>
 *
 * <p>下面都是<b>调度与重试</b>的参数：改了它们只会改变「多久推一次、失败几次放弃」，
 * 不会改变「推给谁」。退避与租约的口径由 {@link com.nexusiam.common.retry.OutboundRetryPolicy} 统一。</p>
 */
@Data
@Component
@ConfigurationProperties(prefix = "nexusiam.sync-push-retry")
public class SyncPushRetryProperties {

    /** 单条投递的最大尝试次数（含首次入队后的第一次重推）。用完置 DEAD，不再自动重试，等人工处理。 */
    private int maxAttempts = 5;

    /** 退避基数（秒）。第 n 次失败后等 {@code backoff * 2^(n-1)} 秒，上限 1 小时。 */
    private int backoffSeconds = 30;

    /** 单轮扫描最多领取多少条。乘以单条最坏耗时（连接 + 读超时）就是一轮的上界。 */
    private int batchSize = 50;

    /**
     * 认领租约（秒）。领取后这条记录在租约内不会被别的节点再领；
     * 必须显著大于单条最坏耗时，否则会出现「还在推、租约已过期、另一个节点又推一次」。
     */
    private int claimLeaseSeconds = 180;
}