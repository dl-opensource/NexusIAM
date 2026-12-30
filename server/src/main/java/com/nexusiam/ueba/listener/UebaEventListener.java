package com.nexusiam.ueba.listener;

import com.nexusiam.audit.AuditRecord;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.risk.impl.GeoLocationService;
import com.nexusiam.session.spi.SessionPort;
import com.nexusiam.ueba.service.AnomalyDetectionService;
import com.nexusiam.ueba.support.AuditHistoryReader;
import com.nexusiam.ueba.support.LoginObservation;
import com.nexusiam.ueba.support.SessionHijackObservation;
import com.nexusiam.ueba.support.UebaAsyncConfig;
import com.nexusiam.ueba.support.UebaConstants;
import com.nexusiam.ueba.support.UebaProperties;
import com.nexusiam.ueba.vo.AlertVO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/**
 * 身份事件 → 实时异常检测的接线。
 *
 * <p>这是 {@link AnomalyDetectionService#detectLogin} 与
 * {@link AnomalyDetectionService#detectSessionHijack} 唯一的调用方：检测引擎本身不订阅事件，
 * 是为了让它保持「给我一个观测、还你一组告警」的纯函数形态，便于单测与手动触发复用。</p>
 *
 * <p><b>只监听两类事件。</b></p>
 *
 * <p>登录成功驱动五项实时检测。登录失败刻意不接进来，原因是这五项没有一项能对着失败登录成立：
 * NEW_GEO / NEW_DEVICE / ANOMALY_HOUR / IMPOSSIBLE_TRAVEL 判定的是「这个人真的来了，但他不该在这个时间
 * 从这个地点用这台设备来」，一次没成功的尝试既拿不到会话，也无法据此建基线；
 * DORMANT_ACCOUNT 判定的是「长期静默之后的那一次<b>成功</b>登录」，把失败也算进去会让
 * 一个每天被扫号的死账号永远判不成休眠。失败登录的聚集形态属于暴力破解，
 * 它天生是窗口聚合量，由夜间批量扫描的 {@code BRUTE_FORCE} 检测器负责。</p>
 *
 * <p>会话劫持迹象（{@code session.hijack_suspected}）驱动第六项。它由会话模块在续期时判定，
 * 命中即写 CRITICAL 审计并强制下线——处置本来就是即时的，缺的只是「安全控制台里看得见、
 * 有人收到通知」。之所以不做成批量扫描：那条种子规则的窗口只有 5 分钟，而扫描每晚只跑一次。</p>
 *
 * <p><b>只用一个 {@code @EventListener} 方法。</b>Spring 的事件多播器按方法参数类型匹配监听器，
 * 两个都声明 {@link IdentityEvent} 的方法会让<b>每一个</b>身份事件都往异步线程池投递两个任务，
 * 而总线上跑着的几十种事件里 UEBA 只关心两种。改成方法内分派后，不相关的事件连一次属性读取都不做。</p>
 *
 * <p><b>永不影响业务。</b>方法跑在 {@link UebaAsyncConfig#EXECUTOR_UEBA} 上而不是调用线程上，
 * 并且每条分派各套一层 {@code try/catch}：UEBA 的任何缺陷（基线脏数据、指纹解析失败、定位服务不可用）
 * 都只会在日志里留一行 WARN，认证结果、会话处置与响应时间都不受牵连。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class UebaEventListener {

    /** {@code LoginOrchestrator} 发布 LOGIN_SUCCESS 时写入的用户 ID 键。 */
    private static final String KEY_USER_ID = "userId";
    /** 同上，登录名，用于告警标题里的可读主体名。 */
    private static final String KEY_USERNAME = "username";
    /** 同上，来源 IP。 */
    private static final String KEY_IP = "ip";
    /** 同上，本次登录建立的会话 ID，用于回查设备指纹与后续 TERMINATE_SESSION 处置。 */
    private static final String KEY_SESSION_ID = "sessionId";

    /** {@code SessionService.onHijackSuspected} 发布事件时写入的键。 */
    private static final String KEY_ORIGINAL_IP = "originalIp";
    private static final String KEY_CURRENT_IP = "currentIp";
    private static final String KEY_ORIGINAL_SEGMENT = "originalSegment";
    private static final String KEY_CURRENT_SEGMENT = "currentSegment";
    private static final String KEY_ORIGINAL_FINGERPRINT = "originalDeviceFingerprint";
    private static final String KEY_CURRENT_FINGERPRINT = "deviceFingerprint";
    private static final String KEY_SESSION_LOGIN_AT = "sessionLoginAt";

    private final AnomalyDetectionService detectionService;
    private final AuditHistoryReader historyReader;
    private final GeoLocationService geoLocationService;
    private final UebaProperties properties;

    /**
     * 会话端口用 {@code ObjectProvider} 取：设备指纹只能从会话记录拿到
     * （LOGIN_SUCCESS 载荷里没有它），但会话模块不可用时实时检测仍应退化运行——
     * 缺失一次 NEW_DEVICE 判定优于整条登录链路因可选依赖而中断。
     */
    private final ObjectProvider<SessionPort> sessionPortProvider;

    /**
     * 身份事件的统一入口，按类型分派到两条实时检测链路。
     *
     * <p>先判事件类型再判开关，顺序是有意的：事件总线上跑着几十种事件，
     * 绝大多数连一次属性读取都不该为它们做。</p>
     */
    @Async(UebaAsyncConfig.EXECUTOR_UEBA)
    @EventListener
    public void onIdentityEvent(IdentityEvent event) {
        if (event == null) {
            return;
        }
        if (IdentityEvents.LOGIN_SUCCESS.equals(event.getEventType())) {
            onLoginSuccess(event);
        } else if (IdentityEvents.SESSION_HIJACK_SUSPECTED.equals(event.getEventType())) {
            onSessionHijackSuspected(event);
        }
    }

    private void onLoginSuccess(IdentityEvent event) {
        if (!properties.isEnabled() || !properties.isRealtimeDetectionEnabled()) {
            return;
        }
        try {
            LoginObservation observation = observe(event);
            if (observation == null) {
                return;
            }
            List<AlertVO> raised = detectionService.detectLogin(observation);
            if (raised != null && !raised.isEmpty()) {
                log.info("登录实时检测命中 tenantId={} subjectId={} 告警数={}",
                        observation.getTenantId(), observation.getSubjectId(), raised.size());
            }
        } catch (Exception e) {
            // 必须捕获：这里是登录链路的旁路，任何异常都不能冒泡到认证流程
            log.warn("UEBA 实时检测未能完成 tenantId={} eventId={}", event.getTenantId(), event.getEventId(), e);
        }
    }

    /**
     * 会话劫持迹象 → 告警。
     *
     * <p>处置已由会话模块完成（强制下线），这里只补「可见性」：一条带完整证据的
     * CRITICAL 告警，以及规则上配置的通知渠道。因此本方法失败的影响面仅限于少一条告警，
     * 同样必须捕获异常：它运行在会话续期的调用链上，冒泡会导致用户请求失败。</p>
     */
    private void onSessionHijackSuspected(IdentityEvent event) {
        if (!properties.isEnabled() || !properties.isRealtimeDetectionEnabled()) {
            return;
        }
        try {
            SessionHijackObservation observation = observeHijack(event);
            if (observation == null) {
                return;
            }
            AlertVO alert = detectionService.detectSessionHijack(observation);
            if (alert != null) {
                log.warn("会话劫持告警已产生 tenantId={} subjectId={} alertNo={}",
                        observation.getTenantId(), observation.getSubjectId(), alert.getAlertNo());
            }
        } catch (Exception e) {
            log.warn("UEBA 会话劫持检测未能完成 tenantId={} eventId={}",
                    event.getTenantId(), event.getEventId(), e);
        }
    }

    /**
     * 把会话劫持事件的载荷拼成一次观测。
     *
     * @return 缺租户或缺用户 ID 时返回 null（无法构造主体，告警会落到无主状态，因此不产出）
     */
    private SessionHijackObservation observeHijack(IdentityEvent event) {
        Long tenantId = event.getTenantId();
        Map<String, Object> payload = event.getPayload();
        Long userId = longOf(payload.get(KEY_USER_ID));
        if (tenantId == null || userId == null) {
            return null;
        }
        String originalIp = textOf(payload.get(KEY_ORIGINAL_IP));
        String currentIp = textOf(payload.get(KEY_CURRENT_IP));
        return SessionHijackObservation.builder()
                .tenantId(tenantId)
                .subjectId(userId)
                .subjectName(textOf(payload.get(KEY_USERNAME)))
                .sessionId(textOf(payload.get(KEY_SESSION_ID)))
                .originalIp(originalIp)
                .currentIp(currentIp)
                .originalCountry(countryOf(originalIp, tenantId))
                .currentCountry(countryOf(currentIp, tenantId))
                .originalSegment(textOf(payload.get(KEY_ORIGINAL_SEGMENT)))
                .currentSegment(textOf(payload.get(KEY_CURRENT_SEGMENT)))
                .originalDeviceFingerprint(textOf(payload.get(KEY_ORIGINAL_FINGERPRINT)))
                .currentDeviceFingerprint(textOf(payload.get(KEY_CURRENT_FINGERPRINT)))
                .sessionLoginAt(dateTimeOf(payload.get(KEY_SESSION_LOGIN_AT)))
                .observedAt(event.getOccurredAt() == null ? LocalDateTime.now() : event.getOccurredAt())
                .build();
    }

    /**
     * 把事件载荷拼成一次登录观测。
     *
     * @return 载荷里缺租户或缺用户 ID 时返回 null（系统级事件建不出主体，直接跳过）
     */
    private LoginObservation observe(IdentityEvent event) {
        Long tenantId = event.getTenantId();
        Map<String, Object> payload = event.getPayload();
        Long userId = longOf(payload.get(KEY_USER_ID));
        if (tenantId == null || userId == null) {
            return null;
        }
        String ip = textOf(payload.get(KEY_IP));
        String sessionId = textOf(payload.get(KEY_SESSION_ID));
        String country = countryOf(ip, tenantId);
        return LoginObservation.builder()
                .tenantId(tenantId)
                .subjectType(UebaConstants.SUBJECT_USER)
                .subjectId(userId)
                .subjectName(textOf(payload.get(KEY_USERNAME)))
                .ip(ip)
                .geoCountry(country)
                .geoDisplay(geoLocationService.ofCountry(country).display())
                .deviceFingerprint(fingerprintOf(sessionId))
                .sessionId(sessionId)
                .observedAt(event.getOccurredAt() == null ? LocalDateTime.now() : event.getOccurredAt())
                .build();
    }

    /**
     * 解析来源国家码，口径必须与基线完全一致。
     *
     * <p>基线的 {@code LOGIN_GEO} 桶键由 {@link AuditHistoryReader#countryOf} 从审计记录的 IP 推出来，
     * 这里若换一套推导（比如直接用 {@code GeoInfo.getCountry()} 而不做归一），
     * 同一个出口 IP 在基线里是 {@code CN}、在本次观测里是 {@code cn}，NEW_GEO 就会对每天上班的每个人天天告警。
     * 所以刻意构造一条只带 IP 的探针记录走同一个方法——登录成功的审计行本来也不写 {@code actor_geo}，
     * 走的正是这条 IP 回落分支。</p>
     *
     * <p>缓存传 null：一次登录只有一个 IP，建缓存没有意义；批量重建才需要跨记录复用。</p>
     */
    private String countryOf(String ip, long tenantId) {
        AuditRecord probe = new AuditRecord();
        probe.setActorIp(ip);
        return historyReader.countryOf(probe, tenantId, null);
    }

    /** 设备指纹只能从会话记录回查：LOGIN_SUCCESS 的事件载荷里没有它。 */
    private String fingerprintOf(String sessionId) {
        if (sessionId == null) {
            return null;
        }
        SessionPort sessions = sessionPortProvider.getIfAvailable();
        if (sessions == null) {
            return null;
        }
        SessionPort.SessionInfo info = sessions.find(sessionId);
        return info == null ? null : info.getDeviceFingerprint();
    }

    private static Long longOf(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value instanceof String text && !text.isBlank()) {
            try {
                return Long.parseLong(text.trim());
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    private static String textOf(Object value) {
        if (value == null) {
            return null;
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? null : text;
    }

    /** 载荷是 {@code Map<String,Object>}，取不出期望类型时返回 null，与本类其余取值工具一致。 */
    private static LocalDateTime dateTimeOf(Object value) {
        return value instanceof LocalDateTime time ? time : null;
    }
}
