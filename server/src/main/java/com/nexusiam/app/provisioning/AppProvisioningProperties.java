package com.nexusiam.app.provisioning;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 应用级 SCIM 开通（出站推送）的全局参数，绑定 {@code nexusiam.app-provisioning.*}。
 *
 * <p>这里刻意<b>没有</b>一个「开通总开关」。要不要给某个应用推送账号，是逐应用的
 * {@code nxi_app.provisioning_enabled}；在全局再放一个开关，等于让「界面上开着、实际上什么都没发生」
 * 多出第二种成因，而排障的人只会去查应用配置。</p>
 *
 * <p>下面都是<b>调度与重试</b>的参数：改了它们只会改变「多久推一次、失败几次放弃」，
 * 不会改变「推给谁」。</p>
 */
@Data
@Component
@ConfigurationProperties(prefix = "nexusiam.app-provisioning")
public class AppProvisioningProperties {

    /** 单条投递的最大尝试次数（含首次）。用完置 DEAD，不再自动重试，等人工重推。 */
    private int maxAttempts = 5;

    /** 退避基数（秒）。第 n 次失败后等 {@code backoff * 2^(n-1)} 秒，上限 1 小时。 */
    private int backoffSeconds = 30;

    /** 单轮扫描最多领取多少条。乘以单条最坏耗时（connect + read 超时）就是一轮的上界。 */
    private int batchSize = 50;

    /**
     * 认领租约（秒）。领取后这条记录在租约内不会被别的节点再领；
     * 必须显著大于单条最坏耗时（{@link ProvisioningConfig#MAX_TIMEOUT_MS} 60 秒），
     * 否则会出现「还在发、租约已过期、另一个节点又发一次」。
     */
    private int claimLeaseSeconds = 180;

    /** 单次「全量同步」最多入队多少用户。超过直接报错，不静默截断。 */
    private int maxUsersPerSync = 5000;

    /** 本地联调/测试时把出站压到毫秒级；生产用默认值即可。 */
    private int connectTimeoutMs = 5000;
}
