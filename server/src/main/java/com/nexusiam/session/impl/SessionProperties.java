package com.nexusiam.session.impl;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 绑定 nexusiam.session.*。yml 中未列出的项使用此处默认值。
 */
@Data
@Component
@ConfigurationProperties(prefix = "nexusiam.session")
public class SessionProperties {

    private int absoluteTimeoutMinutes = 480;
    private int idleTimeoutMinutes = 30;
    private int maxConcurrent = 5;
    /** KICK_OLDEST / REJECT_NEW / KICK_NEWEST */
    private String concurrentStrategy = ConcurrencyPolicy.STRATEGY_KICK_OLDEST;
    private boolean hijackDetection = true;
    private boolean sloEnabled = true;

    /** 单点登出模式：BACK_CHANNEL / FRONT_CHANNEL */
    private String sloMode = SingleLogoutService.MODE_BACK_CHANNEL;
    /** 勾选「记住我」时会话绝对时长的倍数 */
    private int rememberMeMultiplier = 7;
    /** 勾选「记住我」时的空闲超时分钟数 */
    private int rememberMeIdleTimeoutMinutes = 720;
    /** Back-Channel 登出令牌有效期（秒） */
    private int logoutTokenTtlSeconds = 120;
    /** Back-Channel 通知单个应用的超时（毫秒） */
    private int sloRequestTimeoutMillis = 3000;
    /** Front-Channel iframe 等待各应用登出的最长时间（毫秒） */
    private int sloFrontChannelTimeoutMillis = 5000;
    /** 被踢下线时是否通知用户 */
    private boolean notifyOnKick = true;
    /** Redis 活跃态相对数据库过期时间的额外留存（秒），便于事后排查 */
    private int redisTtlPaddingSeconds = 60;
    /** 过期会话清理任务的调度间隔（毫秒） */
    private long cleanupIntervalMillis = 60000;
    /** 清理任务单次处理条数上限 */
    private int cleanupBatchSize = 500;
    /** 在线统计缓存秒数 */
    private int onlineStatsCacheSeconds = 15;
    /** 劫持检测：IP 网段变化即视为可疑 */
    private boolean hijackRequireIpChange = true;
}
