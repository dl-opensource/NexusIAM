package com.nexusiam.ueba.support;

import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 一次登录观测。
 *
 * <p>实时检测刻意不从审计表读「刚刚发生的这次登录」：审计写入走
 * {@code @Async(EXECUTOR_AUDIT)}，事件监听器被触发时那一行很可能还没落库，
 * 读它会得到一个「查无此人」的假象并把正常登录判成新设备/新地点。
 * 因此本次观测的字段一律来自事件载荷与会话记录，审计表只用来提供<b>历史</b>。</p>
 */
@Data
@Builder
public class LoginObservation {

    private Long tenantId;

    /** 主体类型，自然人登录为 {@code USER}。 */
    private String subjectType;

    private Long subjectId;

    private String subjectName;

    private String ip;

    /** 国家/地区码，内网为 {@code LAN}，无法定位为 {@code UNKNOWN}。 */
    private String geoCountry;

    /** 地理位置的中文展示名，用于告警标题与解释文本。 */
    private String geoDisplay;

    private String deviceFingerprint;

    /** 会话标识，供 {@code TERMINATE_SESSION} 自动处置使用。 */
    private String sessionId;

    private LocalDateTime observedAt;

    /** 本次登录已有的风险评分，来自登录流程；为 null 表示登录时未评估。 */
    private Integer riskScore;

    /** 登录小时（0-23），由 {@link #observedAt} 推导。 */
    public int hour() {
        return observedAt == null ? LocalDateTime.now().getHour() : observedAt.getHour();
    }

    /** {@code LOGIN_HOUR} 维度的桶键，形如 {@code H07}，补零保证字典序与时间序一致。 */
    public String hourBucket() {
        return String.format("H%02d", hour());
    }
}
