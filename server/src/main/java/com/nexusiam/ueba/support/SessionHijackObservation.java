package com.nexusiam.ueba.support;

import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 一次「疑似会话劫持」观测。
 *
 * <p>判定不在本模块做。{@code SessionService.detectHijack} 在每次会话续期时已比对
 * 「来源 IP 跨网段」与「设备指纹变化」，两个条件同时成立才发出 {@code session.hijack_suspected}
 * 事件。因此这个载体承载的是<b>已成立的结论及其依据</b>，UEBA 只把它转成可解释、可通知、
 * 可处置的告警。再判一次会把同一条判据实现两遍，两处不一致时告警与实际处置会相互矛盾。</p>
 *
 * <p>字段一律取自事件载荷，不回查 {@code nxi_session}：事件异步消费，执行时会话通常已被强制终止
 * 并改写成 REVOKED，回查只能读到处置之后的状态，丢失劫持发生时的现场信息。</p>
 *
 * <p>与 {@link LoginObservation} 分成两个类，因为语义不同：会话劫持发生在登录<b>之后</b>的续期时刻，
 * 把它的字段并入「本次登录的设备/地点」会使每个字段名指向错误的时间点。</p>
 */
@Data
@Builder
public class SessionHijackObservation {

    /** 观测所属租户。必须由调用方显式给出，理由同 {@link AnomalyFinding#getTenantId()}。 */
    private Long tenantId;

    private Long subjectId;

    /** 事件载荷里带的登录名；为空时检测器回查一次 {@code nxi_user} 取显示名。 */
    private String subjectName;

    private String sessionId;

    /** 会话建立时记录的来源 IP。 */
    private String originalIp;

    /** 本次续期携带的来源 IP，也是 {@code BLOCK_IP} 自动处置应当作用的对象。 */
    private String currentIp;

    /** 两个 IP 各自的国家/地区码，由同一套推导得出，口径必须一致。 */
    private String originalCountry;
    private String currentCountry;

    /** 两个 IP 各自的网段标识。「跨网段」正是判据本身，缺了它解释文本就无从核对。 */
    private String originalSegment;
    private String currentSegment;

    private String originalDeviceFingerprint;
    private String currentDeviceFingerprint;

    /** 会话建立时间，用于说明「这个会话已经活了多久」。 */
    private LocalDateTime sessionLoginAt;

    private LocalDateTime observedAt;
}
