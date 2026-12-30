package com.nexusiam.captcha;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 绑定 {@code nexusiam.captcha.*}。yml 中未列出的项使用此处默认值，
 * 因此本模块无需任何配置即可工作。
 *
 * <p>此处仅控制出题方式，不控制哪些页面需要出题。后者由租户在控制台
 * {@code 登录页配置} 中按页面类型设置（{@code enableCaptcha} / {@code registerCaptcha}），
 * 存于 {@code nxi_login_page_config}。两级开关叠加：本文件的 {@link #enabled} 为运维总开关，
 * 租户配置为产品开关。</p>
 */
@Data
@Component
@ConfigurationProperties(prefix = "nexusiam.captcha")
public class CaptchaProperties {

    /**
     * 总开关。关闭后不再下发挑战，也不再校验票据。
     *
     * <p>该开关为运维提供不依赖数据库的应急入口：出图为同步 AWT 渲染，
     * 容量告急时需立即停止该 CPU 开销，修改环境变量重启比在控制台逐租户关闭开关更快。</p>
     */
    private boolean enabled = true;

    /** 挑战形态，取值见 {@link CaptchaMode}。配置不支持的值时告警并回落到算式。 */
    private String mode = CaptchaMode.MODE_ARITHMETIC;

    /**
     * 票据有效期（秒）。
     *
     * <p>默认 5 分钟，覆盖用户打开登录页后中断填写再返回的典型间隔；
     * 更长会使一次性票据在该时段内可反复尝试，与防暴力破解的目标冲突。</p>
     */
    private int ttlSeconds = 300;

    /** 图片宽度（像素）。渲染时自动缩放字号以保证题面不越界，仍受 {@code CaptchaService} 的上下限约束。 */
    private int width = 120;

    /** 图片高度（像素）。 */
    private int height = 40;

    /** 干扰线条数下限。 */
    private int noiseLinesMin = 3;

    /** 干扰线条数上限。上限为 6，超过该值会覆盖算式并导致人工识读失败。 */
    private int noiseLinesMax = 6;

    /**
     * 单 IP 每分钟下发图片数上限，{@code <= 0} 表示不限。
     *
     * <p>默认 60 而非个位数：企业出口普遍为 NAT，整个办公室共用一个公网 IP，
     * 按单人频率设定阈值会在早高峰拒绝同一出口的全部用户。总量另有租户级兜底。</p>
     */
    private int maxIssuesPerMinutePerIp = 60;

    /** 单租户每分钟下发图片数上限，{@code <= 0} 表示不限。 */
    private int maxIssuesPerMinutePerTenant = 600;
}
