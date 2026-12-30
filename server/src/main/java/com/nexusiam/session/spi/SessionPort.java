package com.nexusiam.session.spi;

import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 会话管理端口。负责会话生命周期、并发限制与单点登出。
 */
public interface SessionPort {

    // ==================== 下线原因词表（闭集） ====================
    //
    // nxi_session.logout_reason 只允许写入下面这些值。
    //
    // 整份词表放在端口上而不是留在 SessionEntity 里：调用方分布在 auth、sso/saml、
    // sso/cas、ueba 四个包里，它们依赖的是这个 SPI，看不到 session.impl 里的实体常量。
    // 词表只有一半可见时，各调用方会自行定义字面量——SAML_SLO、CAS_LOGOUT、CAS_RENEW、
    // CAS_TENANT_SWITCH、USER_LOGOUT、"ALERT:<告警号>" 均属于此类；而
    // SessionService.normalizeReason 对未识别的值一律回落成 USER，于是
    // 「UEBA 自动终止失陷账号的会话」在审计里被记成「用户自己点了退出」。
    //
    // 新增原因时必须同时改三处，漏一处会被 SessionReasonVocabularyTest 拦下：
    // 这里的常量与 REASONS、db/schema/03_mfa_session.sql 的列注释、
    // 控制台 SessionsPage 的中文标签表。

    /** 用户自助登出（控制台退出、门户退出）。 */
    String REASON_USER = "USER";

    /** 管理员在会话页强制下线，或账号被停用 / 离职处置。 */
    String REASON_ADMIN = "ADMIN";

    /** 空闲超时或绝对超时到期。 */
    String REASON_TIMEOUT = "TIMEOUT";

    /** 单点登出：SAML SLO、CAS 服务端登出、控制台发起的 SLO。 */
    String REASON_SLO = "SLO";

    /** 心跳时设备指纹 / IP 突变，判定疑似会话劫持后强制终止。 */
    String REASON_HIJACK = "HIJACK";

    /** 超出并发会话上限，最旧的一条被挤掉。 */
    String REASON_CONCURRENT = "CONCURRENT";

    /** 口令变更后强制下线；认证链路与口令变更事件监听器共用同一个字面量。 */
    String REASON_PASSWORD_CHANGED = "PASSWORD_CHANGED";

    /**
     * 应用发起的 RP-Initiated Logout（{@code /connect/logout}）导致的下线。
     *
     * <p>发起方在 {@code auth/oidc}，白名单在 {@code SessionService.normalizeReason}，
     * 两边必须共用同一个字面量——取值不一致会把「应用替用户登出」记成「用户自己点了退出」。</p>
     */
    String REASON_RP_LOGOUT = "RP_LOGOUT";

    /**
     * 协议要求重新认证而销毁旧会话：SAML {@code ForceAuthn="true"}、CAS {@code renew=true}。
     *
     * <p>刻意不折叠进 {@link #REASON_TIMEOUT} 或 {@link #REASON_USER}：这类下线既不是超时、
     * 也不是用户主动退出。该取值表明有应用要求了强制重新认证，是定位
     * 「登录后又被弹回登录页」循环的关键线索，折叠后即丢失该证据。</p>
     */
    String REASON_FORCE_AUTHN = "FORCE_AUTHN";

    /**
     * 跨租户访问被拒后销毁会话：会话所属租户与目标应用所属租户不一致。
     *
     * <p>这是一条安全信号而不是普通登出——它意味着有人拿着 A 租户的会话去访问 B 租户的应用。</p>
     */
    String REASON_TENANT_SWITCH = "TENANT_SWITCH";

    /**
     * UEBA 告警自动处置终止会话。
     *
     * <p>具体是哪一条告警触发的记在 {@code nxi_alert.auto_action_taken}（正向链），
     * 会话侧只记「因告警被终止」。把告警号拼进原因值（{@code "ALERT:UA20260917001"}）
     * 会使其掉出词表并被回落成 USER，两个方向的关联同时断开。</p>
     */
    String REASON_ALERT = "ALERT";

    /**
     * 下线原因的完整闭集，顺序即 {@code 03_mfa_session.sql} 列注释与控制台标签表的顺序。
     *
     * <p>用 {@link List} 而不是 {@link java.util.Set}：这份列表会被拼进「非法原因」的报错文案，
     * {@code Set.of} 的迭代顺序不确定，同一个请求在不同 JVM 上会给出顺序不同的提示。</p>
     */
    List<String> REASONS = List.of(REASON_USER, REASON_ADMIN, REASON_TIMEOUT, REASON_SLO, REASON_HIJACK,
            REASON_CONCURRENT, REASON_PASSWORD_CHANGED, REASON_RP_LOGOUT, REASON_FORCE_AUTHN,
            REASON_TENANT_SWITCH, REASON_ALERT);

    /**
     * 归一成词表里的写法。不属于词表（含 {@code null} 与空白）返回 {@code null}，
     * 由调用方决定该场景的默认值——端口不代为推断。
     */
    static String canonicalReason(String reason) {
        if (reason == null) {
            return null;
        }
        String value = reason.trim().toUpperCase();
        return REASONS.contains(value) ? value : null;
    }

    /** 是否属于词表内的原因。等价于 {@code canonicalReason(reason) != null}。 */
    static boolean isKnownReason(String reason) {
        return canonicalReason(reason) != null;
    }

    /** 认证成功后登记会话，返回会话记录（可能因并发限制导致旧会话被踢出）。 */
    SessionInfo register(RegisterRequest request);

    /** 心跳续期，同时做空闲超时与劫持检测。 */
    SessionInfo touch(String sessionId, String ip, String deviceFingerprint);

    /**
     * 终止单个会话。
     *
     * @param reason 必须取自 {@link #REASONS}。词表外的值会被 {@code SessionService.normalizeReason}
     *               回落成 {@code USER} 并记录 WARN，审计中将无法区分该会话的终止原因。
     */
    void revoke(String sessionId, String reason);

    /**
     * 吊销该用户名下的全部活跃会话。
     *
     * @param reason          同 {@link #revoke}，必须取自 {@link #REASONS}。
     * @param exceptSessionId 要保留的会话 ID；{@code null} 表示全部终止。
     *                        自助改密传当前会话，使用户改完口令仍在线，其他设备一律下线。
     */
    void revokeAllOfUser(Long tenantId, Long userId, String reason, String exceptSessionId);

    /**
     * 单点登出：通知所有已登录应用（Back-Channel / Front-Channel）。
     *
     * @param reason 同 {@link #revoke}，必须取自 {@link #REASONS}。
     */
    int singleLogout(String sessionId, String reason);

    List<SessionInfo> listActive(Long tenantId, SessionListFilter filter);

    SessionInfo find(String sessionId);

    @Data
    @Builder
    class RegisterRequest {
        private Long tenantId;
        private Long userId;
        private String principalName;
        private String principalType;
        private String httpSessionId;
        private String ip;
        private String userAgent;
        private String deviceFingerprint;
        private String authMethod;
        private String mfaUsed;
        private int riskScore;
        private String riskLevel;
        private Long appId;
        private boolean rememberMe;
    }

    @Data
    @Builder
    class SessionInfo {
        private String sessionId;
        private Long tenantId;
        private Long userId;
        private String principalName;
        private String principalType;
        private String ip;
        private String geoLocation;
        private String deviceFingerprint;
        private String deviceName;
        private String browser;
        private String os;
        private String userAgent;
        private String authMethod;
        private String mfaUsed;
        private String riskLevel;
        private boolean hijackSuspected;
        private LocalDateTime loginAt;
        private LocalDateTime lastAccessAt;
        private LocalDateTime absoluteExpireAt;
        private LocalDateTime idleExpireAt;
        private String status;
        private String logoutReason;
    }

    @Data
    @Builder
    class SessionListFilter {
        private Long userId;
        private String principalType;
        private String status;
        private String ip;
        private String riskLevel;
        private boolean onlyActive;
        private long pageNum;
        private long pageSize;
    }
}
