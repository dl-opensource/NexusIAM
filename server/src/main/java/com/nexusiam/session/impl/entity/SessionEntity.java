package com.nexusiam.session.impl.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import com.nexusiam.session.spi.SessionPort;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 会话注册表镜像。令牌活跃态在 Redis，此处提供可查询、可审计的持久化视图。
 * 该表没有 deleted 列，主键为业务侧生成的字符串 ID。
 */
@Data
@TableName("nxi_session")
public class SessionEntity implements Serializable {

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_EXPIRED = "EXPIRED";
    public static final String STATUS_REVOKED = "REVOKED";

    public static final String TYPE_WEB = "WEB";
    public static final String TYPE_API = "API";
    public static final String TYPE_PROTOCOL = "PROTOCOL";

    public static final String PRINCIPAL_USER = "USER";
    public static final String PRINCIPAL_SERVICE_ACCOUNT = "SERVICE_ACCOUNT";
    public static final String PRINCIPAL_AGENT = "AGENT";

    // 下线原因一律以 SessionPort 上的字面量为准，这里只做别名：调用方分布在 auth / sso / ueba 四个包，
    // 它们依赖的是 SPI 而不是本实体。保留这些名字以兼容 session.impl 内部与既有测试的大量引用。
    public static final String REASON_USER = SessionPort.REASON_USER;
    public static final String REASON_ADMIN = SessionPort.REASON_ADMIN;
    public static final String REASON_TIMEOUT = SessionPort.REASON_TIMEOUT;
    public static final String REASON_SLO = SessionPort.REASON_SLO;
    public static final String REASON_HIJACK = SessionPort.REASON_HIJACK;
    public static final String REASON_CONCURRENT = SessionPort.REASON_CONCURRENT;
    /** 口令变更后强制下线，运维要能直接看出会话为何被终止 */
    public static final String REASON_PASSWORD_CHANGED = SessionPort.REASON_PASSWORD_CHANGED;
    /** 应用发起 RP-Initiated Logout 导致的下线，发起方在 auth/oidc */
    public static final String REASON_RP_LOGOUT = SessionPort.REASON_RP_LOGOUT;
    /** 协议要求强制重新认证（SAML ForceAuthn / CAS renew）而销毁旧会话 */
    public static final String REASON_FORCE_AUTHN = SessionPort.REASON_FORCE_AUTHN;
    /** 跨租户访问被拒后销毁会话 */
    public static final String REASON_TENANT_SWITCH = SessionPort.REASON_TENANT_SWITCH;
    /** UEBA 告警自动处置终止会话 */
    public static final String REASON_ALERT = SessionPort.REASON_ALERT;

    @TableId(type = IdType.INPUT)
    private String id;
    private Long tenantId;
    private Long userId;
    private String principalName;
    private String principalType;
    private String sessionType;
    private String ip;
    private String geoLocation;
    private String deviceFp;
    private String deviceName;
    private String userAgent;
    private String browser;
    private String os;
    private String authMethod;
    private String mfaUsed;
    private String riskLevel;
    private Integer hijackSuspected;
    private LocalDateTime loginAt;
    private LocalDateTime lastAccessAt;
    private LocalDateTime absoluteExpireAt;
    private LocalDateTime idleExpireAt;
    private LocalDateTime logoutAt;
    private String logoutReason;
    private String status;
}
