package com.nexusiam.auth.oidc;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 绑定 {@code nexusiam.oidc.*}。yml 中未列出的项使用此处默认值。
 *
 * <p>{@code cleanupIntervalMillis} 只在这里给默认值供代码读取；调度注解上另有一份
 * {@code ${nexusiam.oidc.cleanup-interval-millis:3600000}} 占位符——{@code @Scheduled} 在
 * 注解求值阶段就要拿到字符串，那时本 Bean 还没注入，两处必须保持一致。</p>
 */
@Data
@Component
@ConfigurationProperties(prefix = "nexusiam.oidc")
public class OidcTokenProperties {

    /** 台账与流水的总闸。关掉后不写记录，{@code /userinfo} 的吊销校验也一并停用。 */
    private boolean enabled = true;

    /**
     * {@code /userinfo} 是否拒绝已吊销的访问令牌。
     *
     * <p>这是本功能里唯一一处会改变既有端点行为的安全控制，且查库失败时 fail closed，
     * 因此留一个运维逃生阀。关掉之后 introspection 仍然如实报告 {@code active:false}，
     * 只是自家 {@code /userinfo} 回到「只验签名与有效期」的原状。</p>
     */
    private boolean userinfoRevocationCheck = true;

    /**
     * 是否允许在控制台按需回显令牌明文。
     *
     * <p>与 {@link #userinfoRevocationCheck} 同属「会改变安全边界」的开关，不是半成品占位：
     * 明文回显把一个仍然有效的 Bearer 令牌交到管理员屏幕上，拿到它的人可以冒充该用户访问
     * 任意下游应用。{@code oidc-token:reveal} 已经把这个能力收得很窄（默认只有安全管理员与平台管理员），
     * 但有些部署场景——例如控制台外包给第三方运维——希望连这个能力本身都不存在。</p>
     *
     * <p>关掉之后：权限点仍然保留（避免角色绑定出现空洞），端点一律拒绝，
     * 台账与链路上的指纹、状态、时间戳不受影响。</p>
     */
    private boolean tokenRevealEnabled = true;

    /** 链路流水保留天数。一跳一行，量与协议调用次数成正比。 */
    private int eventRetentionDays = 30;

    /**
     * 令牌台账保留天数，且只清所有令牌均已过期的行。
     *
     * <p>必须不小于 {@link #authorizationRetentionDays}：台账是耐久记录，
     * {@code oauth2_authorization} 只是授权服务器的运行时状态。反过来的话，
     * SAS 的行还在、台账已经被清，管控页面上就会出现查不到归属的令牌。</p>
     */
    private int recordRetentionDays = 180;

    /**
     * {@code oauth2_authorization} 的物理清理阈值（天）。
     *
     * <p>判定条件刻意保守：六个 {@code *_expires_at} 列里至少一个非 NULL，且所有非 NULL 的都早于阈值。
     * 「至少一个非 NULL」排除掉只有 {@code state} 的同意态行——那张表没有 {@code created_at}，
     * 给不出这种行的年龄，删掉就会打断一次正在进行的授权。</p>
     */
    private int authorizationRetentionDays = 7;

    private long cleanupIntervalMillis = 3600000;

    private int cleanupBatchSize = 500;
}
