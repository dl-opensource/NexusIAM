package com.nexusiam.session.impl;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.tenant.AppTenantDirectory;
import com.nexusiam.common.tenant.TenantFederationDirectory;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.config.AsyncConfig;
import com.nexusiam.device.DeviceService;
import com.nexusiam.device.entity.DeviceEntity;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.risk.impl.GeoLocationService;
import com.nexusiam.risk.impl.RiskScoring;
import com.nexusiam.session.impl.entity.SessionEntity;
import com.nexusiam.session.impl.mapper.SessionMapper;
import com.nexusiam.session.spi.SessionPort;
import com.nexusiam.session.spi.TokenRevocationPort;
import com.nexusiam.template.TemplateSeedData;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.session.Session;
import org.springframework.session.SessionRepository;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executor;

/**
 * SessionPort 实现。活跃态以 Redis 为准（带 TTL），nxi_session 作为可查询镜像同步维护。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SessionService implements SessionPort {

    private final SessionProperties properties;
    private final SessionMapper sessionMapper;
    private final SessionRedisStore redisStore;
    private final SessionPolicyService policyService;
    private final SingleLogoutService singleLogoutService;
    private final DeviceService deviceService;
    private final GeoLocationService geoLocationService;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final Optional<NotificationPort> notificationPort;
    /**
     * 会话处置时联动吊销 OIDC 令牌。用 {@code Optional} 而非硬依赖：{@code session} 包
     * 不依赖 {@code auth} 的任何类型，端口留在 {@code session.spi}、实现留在 {@code auth.oidc}，
     * 依赖方向不会反转。与本文件已有的 {@code notificationPort} 同一写法。
     */
    private final Optional<TokenRevocationPort> tokenRevocationPort;
    @Qualifier(AsyncConfig.EXECUTOR_AUDIT)
    private final Executor asyncExecutor;
    /** 会话终止必须连带删除 Spring Session，ObjectProvider 容忍实现缺席。 */
    private final ObjectProvider<SessionRepository<? extends Session>> sessionRepositoryProvider;
    /**
     * 跨租户联邦会话时长。两个端口都用 {@code ObjectProvider}：session 模块不硬依赖 app 与 identity，
     * 且实现缺席时行为与无联邦功能完全一致。写法与本文件已有的 {@code sessionRepositoryProvider} 相同。
     */
    private final ObjectProvider<AppTenantDirectory> appTenantDirectory;
    private final ObjectProvider<TenantFederationDirectory> federationDirectory;

    // ==================== register ====================

    @Override
    public SessionInfo register(RegisterRequest request) {
        RegisterRequest safe = request == null ? RegisterRequest.builder().build() : request;
        long tenantId = safe.getTenantId() == null ? 0L : safe.getTenantId();
        SessionPolicyService.EffectivePolicy policy = policyService.resolveEffective(
                tenantId, safe.getAppId(), safe.getUserId());

        applyConcurrencyLimit(tenantId, safe, policy);

        /** 传入的 deviceFingerprint 已是派生好的指纹（唯一调用方 LoginOrchestrator 在
         * completeLogin 中已派生），此处不得再次派生：deriveFingerprint 不是幂等的，
         * 再套一层会得到第二个值，而下面 observe 内部还会派生出第三个值。同一台
         * 浏览器将在 nxi_device 里落两行（登录时的 H1 与这里的 H3），会话里存的是 H2；
         * detectHijack 用会话里的 H2 与下次登录新算的 H1 比较永远不相等，IP 网段一变即误判劫持。
         * 设备在登录链路上已 observe 过，这里只按同一个指纹取出名称。
         */
        String fingerprint = safe.getDeviceFingerprint();
        DeviceEntity device = deviceService.findByFingerprint(tenantId, fingerprint);
        GeoLocationService.GeoInfo geo = geoLocationService.resolve(safe.getIp(), tenantId);

        LocalDateTime now = LocalDateTime.now();
        int absoluteMinutes = policy.getAbsoluteTimeoutMinutes();
        int idleMinutes = policy.getIdleTimeoutMinutes();
        if (safe.isRememberMe()) {
            Integer days = policy.getRememberMeDays();
            if (days == null) {
                // 配置档没有「记住我天数」列，沿用倍率：既有部署的记住我时长保持不变
                absoluteMinutes *= Math.max(1, properties.getRememberMeMultiplier());
                idleMinutes = Math.max(idleMinutes, properties.getRememberMeIdleTimeoutMinutes());
            } else if (days > 0) {
                absoluteMinutes = days * 1440;
                idleMinutes = Math.max(idleMinutes, properties.getRememberMeIdleTimeoutMinutes());
            }
            // days == 0 时两个分支都不进入：管理员显式关闭了本作用域的记住我，
            // 勾选后仍按普通会话时长，空闲窗口同样不抬升
        }
        Integer federationTtl = federationTtlSeconds(tenantId, safe.getAppId());
        if (federationTtl != null) {
            // 只收紧不放宽：联邦授权是 guest 租户对外来身份的上限，不该反过来延长 home 租户的策略。
            // 粒度是分钟（absolute_expire_at 由分钟算出），不足一分钟按一分钟；
            // 空闲窗口一并压到绝对时长以内，否则「联邦会话 1 小时」会被 30 分钟空闲后的续期突破
            absoluteMinutes = Math.min(absoluteMinutes, Math.max(1, federationTtl / 60));
            idleMinutes = Math.min(idleMinutes, absoluteMinutes);
        }

        SessionEntity entity = new SessionEntity();
        entity.setId(sessionIdOf(safe));
        entity.setTenantId(tenantId);
        entity.setUserId(safe.getUserId());
        entity.setPrincipalName(safe.getPrincipalName() == null
                ? (safe.getUserId() == null ? "anonymous" : "user:" + safe.getUserId()) : safe.getPrincipalName());
        entity.setPrincipalType(safe.getPrincipalType() == null
                ? SessionEntity.PRINCIPAL_USER : safe.getPrincipalType().toUpperCase());
        entity.setSessionType(SessionEntity.TYPE_WEB);
        entity.setIp(safe.getIp());
        entity.setGeoLocation(geo.display());
        entity.setDeviceFp(fingerprint);
        entity.setDeviceName(device == null ? null : device.getDeviceName());
        entity.setUserAgent(truncate(safe.getUserAgent(), 512));
        entity.setBrowser(IpUtils.userAgentBrowser(safe.getUserAgent()));
        entity.setOs(IpUtils.userAgentOs(safe.getUserAgent()));
        entity.setAuthMethod(safe.getAuthMethod());
        entity.setMfaUsed(safe.getMfaUsed());
        entity.setRiskLevel(safe.getRiskLevel() == null ? RiskScoring.LEVEL_LOW
                : RiskScoring.normalizeLevel(safe.getRiskLevel()));
        entity.setHijackSuspected(0);
        entity.setLoginAt(now);
        entity.setLastAccessAt(now);
        entity.setAbsoluteExpireAt(now.plusMinutes(Math.max(1, absoluteMinutes)));
        entity.setIdleExpireAt(now.plusMinutes(Math.max(1, idleMinutes)));
        entity.setStatus(SessionEntity.STATUS_ACTIVE);

        persist(entity);
        redisStore.put(entity, Duration.between(now, entity.getAbsoluteExpireAt()));
        if (safe.getAppId() != null) {
            redisStore.recordApp(entity.getId(), safe.getAppId());
        }

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("authMethod", entity.getAuthMethod());
        detail.put("mfaUsed", entity.getMfaUsed());
        detail.put("riskLevel", entity.getRiskLevel());
        detail.put("geo", entity.getGeoLocation());
        detail.put("rememberMe", safe.isRememberMe());
        detail.put("policySource", policy.getSource());
        audit(entity, IdentityEvents.SESSION_CREATED, "session.register", AuditResult.SUCCESS,
                AuditSeverity.INFO, detail, null, null);
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.SESSION_CREATED, tenantId)
                .with("sessionId", entity.getId())
                .with("userId", entity.getUserId())
                .with("principalName", entity.getPrincipalName())
                .with("ip", entity.getIp())
                .with("authMethod", entity.getAuthMethod())
                .with("mfaUsed", entity.getMfaUsed())
                .with("riskLevel", entity.getRiskLevel())
                .with("appId", safe.getAppId()));
        return toInfo(entity);
    }

    private String sessionIdOf(RegisterRequest request) {
        if (request.getHttpSessionId() != null && !request.getHttpSessionId().isBlank()) {
            String candidate = request.getHttpSessionId().trim();
            return candidate.length() > 64 ? CodecUtils.sha256Hex(candidate).substring(0, 64) : candidate;
        }
        return CodecUtils.uuid().replace("-", "");
    }

    private void persist(SessionEntity entity) {
        SessionEntity existing = sessionMapper.selectById(entity.getId());
        if (existing == null) {
            sessionMapper.insert(entity);
        } else {
            sessionMapper.updateById(entity);
        }
    }

    private void applyConcurrencyLimit(long tenantId, RegisterRequest request,
                                       SessionPolicyService.EffectivePolicy policy) {
        int max = policy.getMaxConcurrentSessions();
        if (max <= 0 || request.getUserId() == null) {
            return;
        }
        List<SessionEntity> active = activeSessionsOf(tenantId, request.getUserId());
        List<ConcurrencyPolicy.Candidate> candidates = new ArrayList<>();
        for (SessionEntity session : active) {
            candidates.add(ConcurrencyPolicy.Candidate.builder()
                    .sessionId(session.getId())
                    .lastAccessAt(session.getLastAccessAt())
                    .loginAt(session.getLoginAt())
                    .build());
        }
        ConcurrencyPolicy.Decision decision = ConcurrencyPolicy.decide(candidates,
                request.getHttpSessionId(), max, policy.getConcurrentStrategy());
        if (!decision.isAcceptNew()) {
            audit(request, tenantId, IdentityEvents.SESSION_CREATED, "session.register", AuditResult.FAILURE,
                    AuditSeverity.WARN, Map.of("reason", decision.getReason(),
                            "maxConcurrent", max, "strategy", decision.getStrategy()),
                    ErrorCode.SESSION_REVOKED.name(), decision.getReason());
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, decision.getReason());
        }
        for (String kicked : decision.getKickSessionIds()) {
            revoke(kicked, SessionEntity.REASON_CONCURRENT);
            notifyKicked(tenantId, request.getUserId(), request.getPrincipalName(), kicked, decision.getReason());
        }
    }

    private void notifyKicked(long tenantId, Long userId, String principalName, String sessionId, String reason) {
        if (!properties.isNotifyOnKick() || userId == null || notificationPort.isEmpty()) {
            return;
        }
        Map<String, Object> variables = new LinkedHashMap<>();
        // 通用站内信模板只接受 {{title}} 与 {{body}}，原因在此处组装成完整文案；
        // 原始字段一并保留，运维在发送日志中可直接看到会话与原因
        variables.put("title", "您的一个登录会话已下线");
        variables.put("body", "会话 " + sessionId + " 因" + kickReasonText(reason) + "被下线。"
                + "如非本人操作，请立即修改口令。");
        variables.put("sessionId", sessionId);
        variables.put("reason", reason);
        variables.put("occurredAt", LocalDateTime.now().toString());
        try {
            asyncExecutor.execute(() -> notificationPort.get().send(NotificationPort.SendRequest.builder()
                    .tenantId(tenantId)
                    .channel("INBOX")
                    // 模板码必须取自 TemplateSeedData 的内置清单：自造码（如 "session_kicked"）在模板表中不存在，
                    // 异常被下面 catch 降级为 debug 日志，并发登录挤下线时用户收不到任何提示
                    .templateCode(TemplateSeedData.builtinCode("INBOX", "NOTIFY"))
                    .scene("NOTIFY")
                    .recipientUserId(userId)
                    .recipientName(principalName)
                    .bizType("SESSION")
                    .bizId(sessionId)
                    .recordInbox(true)
                    .variables(variables)
                    .build()));
        } catch (Exception e) {
            log.debug("发送会话被踢通知失败: {}", e.getMessage());
        }
    }

    /** 下线原因 → 面向用户的说明文案。直接展示内部常量不构成有效说明。 */
    private static String kickReasonText(String reason) {
        if (reason == null) {
            return "安全策略";
        }
        return switch (reason) {
            case SessionEntity.REASON_CONCURRENT -> "超出同一账号的并发会话上限";
            case SessionEntity.REASON_HIJACK -> "疑似会话劫持";
            case SessionEntity.REASON_PASSWORD_CHANGED -> "口令已变更";
            case SessionEntity.REASON_ADMIN -> "管理员强制下线";
            case SessionEntity.REASON_SLO -> "单点登出";
            case SessionEntity.REASON_TIMEOUT -> "会话超时";
            default -> "安全策略";
        };
    }

    /**
     * 本次登录是否为跨租户联邦登录；是则返回该授权的会话 TTL 秒数，否则返回 null。
     *
     * <p>判定在登记会话时执行，而非在授权端点上执行。会话时长只有在这一刻可写：
     * {@code absolute_expire_at} 由分钟数算出并存进 Redis 与镜像表，事后修改已建立的会话
     * 会同时缩短用户在 home 租户其它应用上的登录。登录这一腿已携带 {@code appId}，
     * 目标应用在此处是确定的。</p>
     *
     * <p>同租户登录只增加一次 {@code nxi_app} 主键查询，查不到联邦授权则不修改任何时长。</p>
     */
    private Integer federationTtlSeconds(long tenantId, Long appId) {
        if (appId == null) {
            return null;
        }
        AppTenantDirectory apps = appTenantDirectory.getIfAvailable();
        TenantFederationDirectory federations = federationDirectory.getIfAvailable();
        if (apps == null || federations == null) {
            return null;
        }
        Long appTenant = apps.tenantIdOfApp(appId).orElse(null);
        if (appTenant == null || appTenant == tenantId) {
            return null;
        }
        return federations.active(tenantId, appTenant)
                .map(TenantFederationDirectory.FederationRef::sessionTtlSeconds)
                .filter(ttl -> ttl > 0)
                .orElse(null);
    }

    // ==================== touch ====================

    @Override
    public SessionInfo touch(String sessionId, String ip, String deviceFingerprint) {
        SessionEntity entity = loadActive(sessionId);
        if (entity == null) {
            throw new BizException(ErrorCode.SESSION_REVOKED, "会话不存在或已失效，请重新登录");
        }
        LocalDateTime now = LocalDateTime.now();
        if (isExpired(entity, now)) {
            markExpired(entity, now, SessionEntity.REASON_TIMEOUT);
            throw new BizException(ErrorCode.SESSION_REVOKED, "会话已超时，请重新登录");
        }

        String fingerprint = DeviceService.deriveFingerprint(deviceFingerprint, entity.getUserAgent(), ip);
        boolean hijackDetection = policyOf(entity).isHijackDetection();
        boolean hijacked = detectHijack(entity, ip, fingerprint, hijackDetection);

        int idleMinutes = idleMinutesOf(entity);
        entity.setLastAccessAt(now);
        entity.setIdleExpireAt(now.plusMinutes(Math.max(1, idleMinutes)));
        if (hijacked) {
            entity.setHijackSuspected(1);
            entity.setRiskLevel(RiskScoring.LEVEL_CRITICAL);
        }
        redisStore.touch(sessionId, entity.getLastAccessAt(), entity.getIdleExpireAt());
        if (hijacked) {
            redisStore.markHijack(sessionId);
        }
        sessionMapper.update(null, new LambdaUpdateWrapper<SessionEntity>()
                .eq(SessionEntity::getId, sessionId)
                .set(SessionEntity::getLastAccessAt, entity.getLastAccessAt())
                .set(SessionEntity::getIdleExpireAt, entity.getIdleExpireAt())
                .set(hijacked, SessionEntity::getHijackSuspected, 1)
                .set(hijacked, SessionEntity::getRiskLevel, RiskScoring.LEVEL_CRITICAL)
                .set(hijacked, SessionEntity::getIp, ip)
                .set(hijacked, SessionEntity::getDeviceFp, fingerprint));

        if (hijacked) {
            onHijackSuspected(entity, ip, fingerprint, hijackDetection);
        }
        return toInfo(entity);
    }

    /**
     * 会话建立之后取生效策略。劫持检测与单点登出都是会话级处置，必须跟随命中策略，
     * 而不是跟随 {@code nexusiam.session.*} 的全局开关，否则策略页上这两个开关不产生作用。
     */
    private SessionPolicyService.EffectivePolicy policyOf(SessionEntity entity) {
        return policyService.resolveForSession(entity.getTenantId(),
                redisStore.appsOf(entity.getId()), entity.getUserId());
    }

    private int idleMinutesOf(SessionEntity entity) {
        if (entity.getLastAccessAt() == null || entity.getIdleExpireAt() == null) {
            return properties.getIdleTimeoutMinutes();
        }
        /** 窗口长度只能从「上一次续期时刻 → 那次续期算出的空闲到期」反推，不能从 loginAt 起算。
         * register 里 lastAccessAt 与 idleExpireAt 同时写入，两者之差正好是策略解析出的空闲窗口
         * （含应用级覆盖与 rememberMe 抬升），之后每次 touch 都保持这个差值不变。
         * 从 loginAt 起算会把「已存活时长」当成「空闲窗口」：idle=30 分钟、连续活跃 10 小时后，
         * 单次空闲容忍变成 630 分钟，会话实际上永不超时。
         */
        long minutes = Duration.between(entity.getLastAccessAt(), entity.getIdleExpireAt()).toMinutes();
        return minutes <= 0 ? properties.getIdleTimeoutMinutes() : (int) minutes;
    }

    /** 劫持判定：IP 跨网段变化「且」设备指纹变化，两个条件同时满足才算可疑。 */
    private boolean detectHijack(SessionEntity entity, String ip, String fingerprint, boolean enabled) {
        if (!enabled || Integer.valueOf(1).equals(entity.getHijackSuspected())) {
            return false;
        }
        if (ip == null || ip.isBlank() || entity.getIp() == null || entity.getIp().isBlank()) {
            return false;
        }
        boolean ipChanged = properties.isHijackRequireIpChange()
                && !DeviceService.networkSegment(entity.getIp()).equals(DeviceService.networkSegment(ip));
        boolean fingerprintChanged = fingerprint != null && entity.getDeviceFp() != null
                && !fingerprint.equals(entity.getDeviceFp());
        return ipChanged && fingerprintChanged;
    }

    private void onHijackSuspected(SessionEntity entity, String ip, String fingerprint, boolean enabled) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("originalIp", entity.getIp());
        detail.put("currentIp", ip);
        detail.put("originalDeviceFp", entity.getDeviceFp());
        detail.put("currentDeviceFp", fingerprint);
        detail.put("originalSegment", DeviceService.networkSegment(entity.getIp()));
        detail.put("currentSegment", DeviceService.networkSegment(ip));
        audit(entity, IdentityEvents.SESSION_HIJACK_SUSPECTED, "session.hijack_check", AuditResult.FAILURE,
                AuditSeverity.CRITICAL, detail, ErrorCode.SESSION_REVOKED.name(), "疑似会话劫持：IP 跨网段且设备指纹同时变化");
        // 载荷携带判据本身（网段、原指纹）与会话上下文（建立时间、登录名、认证方式）。
        // 消费方是异步的，执行时本会话已被下面几行强制终止并改写成 REVOKED，
        // 回查只能读到处置之后的状态；而 UEBA 的告警解释与 Webhook 订阅方需要的是
        // 劫持发生时刻的状态。只新增键，不重命名已有的键——deviceFingerprint
        // 一直指本次续期带来的新指纹，改名会静默改变既有订阅方读到的语义。
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.SESSION_HIJACK_SUSPECTED, entity.getTenantId())
                .with("sessionId", entity.getId())
                .with("userId", entity.getUserId())
                .with("username", entity.getPrincipalName())
                .with("originalIp", entity.getIp())
                .with("currentIp", ip)
                .with("deviceFingerprint", fingerprint)
                .with("originalDeviceFingerprint", entity.getDeviceFp())
                .with("originalSegment", detail.get("originalSegment"))
                .with("currentSegment", detail.get("currentSegment"))
                .with("sessionLoginAt", entity.getLoginAt())
                .with("sessionType", entity.getSessionType())
                .with("authMethod", entity.getAuthMethod())
                .with("mfaUsed", entity.getMfaUsed()));
        if (enabled) {
            revokeInternal(entity, SessionEntity.REASON_HIJACK, false);
            throw new BizException(ErrorCode.SESSION_REVOKED, "检测到疑似会话劫持，会话已被强制终止");
        }
    }

    // ==================== revoke ====================

    @Override
    public void revoke(String sessionId, String reason) {
        SessionEntity entity = sessionMapper.selectById(sessionId);
        if (entity == null) {
            entity = redisStore.find(sessionId);
        }
        if (entity == null) {
            redisStore.remove(sessionId);
            deleteSpringSession(sessionId);
            return;
        }
        revokeInternal(entity, normalizeReason(reason), true);
    }

    @Override
    public void revokeAllOfUser(Long tenantId, Long userId, String reason, String exceptSessionId) {
        if (tenantId == null || userId == null) {
            return;
        }
        String normalized = normalizeReason(reason);
        List<SessionEntity> sessions = sessionMapper.selectList(new LambdaQueryWrapper<SessionEntity>()
                .eq(SessionEntity::getTenantId, tenantId)
                .eq(SessionEntity::getUserId, userId)
                .eq(SessionEntity::getStatus, SessionEntity.STATUS_ACTIVE));
        Set<String> handled = new HashSet<>();
        for (SessionEntity session : sessions) {
            if (session.getId().equals(exceptSessionId)) {
                continue;
            }
            revokeInternal(session, normalized, true);
            handled.add(session.getId());
        }
        // Redis 侧也要跳过同一条：revokeInternal 会清索引与缓存，保留的那条不能被一并删除，
        // 否则会话行仍为 ACTIVE 而缓存缺失，下一次心跳需回落 DB 重建，产生一次额外抖动。
        // 上面已处置过的同样跳过——这一轮只补「库里的行已不是 ACTIVE、Redis 索引仍存在」的那些，
        // 不跳过则每条会话多两次 Redis DEL。
        for (String sessionId : redisStore.sessionIdsOf(tenantId, userId)) {
            if (sessionId.equals(exceptSessionId) || handled.contains(sessionId)) {
                continue;
            }
            redisStore.remove(sessionId);
            deleteSpringSession(sessionId);
        }
        revokeTokensOfUser(tenantId, userId, normalized);
    }

    /**
     * 会话处置联动：吊销该用户名下仍然有效的全部 OIDC 令牌。
     *
     * <p>挂在这一层而不是 {@code revokeInternal}：后者在上面的循环里被逐会话调用，
     * 挂在那里会按会话数扇出 N 次全量令牌清扫。挂在这里，一次处置只扫一轮。</p>
     *
     * <p>{@link #revoke} 那条单会话路径不联动：用户自助登出走该路径，
     * 而控制台自身是一个 OIDC 客户端（{@code nexusiam-console}，PKCE），
     * 自助登出联动会吊销它自己的令牌；对只退出某一个应用的用户而言，
     * 吊销其全部应用的令牌超出必要范围。到达本方法的四个调用方——管理员强制下线、
     * 按用户批量下线、告警自动处置、口令变更后的其他会话下线——均为处置动作，因此无条件联动。</p>
     *
     * <p>不联动则处置不完整：仅终止会话时，应用持有的 refresh token 仍可无限续期，
     * 强制下线失陷账号并未切断其访问。</p>
     *
     * @return 被吊销的 OIDC 令牌条数；0 表示没有令牌可吊销或联动实现缺席
     */
    public int revokeTokensOfUser(Long tenantId, Long userId, String reason) {
        TokenRevocationPort port = tokenRevocationPort.orElse(null);
        if (port == null) {
            return 0;
        }
        try {
            int revoked = port.revokeAllOfUser(tenantId, userId,
                    TokenRevocationPort.SOURCE_SESSION_LINKED, "会话处置联动：" + reason, null);
            if (revoked > 0) {
                log.info("会话处置联动吊销 OIDC 令牌 {} 条: tenantId={}, userId={}, reason={}",
                        revoked, tenantId, userId, reason);
            }
            return revoked;
        } catch (RuntimeException e) {
            // 会话已经终止，这是既成事实。令牌尽可能吊销，
            // 未能吊销的留在台账上等下一次处置或管理员手工吊销，不得因此回滚会话吊销
            log.warn("会话处置联动吊销 OIDC 令牌失败，会话吊销不受影响: tenantId={}, userId={}, err={}",
                    tenantId, userId, e.getMessage());
            return 0;
        }
    }

    private void revokeInternal(SessionEntity entity, String reason, boolean singleLogout) {
        LocalDateTime now = LocalDateTime.now();
        boolean alreadyClosed = !SessionEntity.STATUS_ACTIVE.equals(entity.getStatus());
        entity.setStatus(SessionEntity.REASON_TIMEOUT.equals(reason)
                ? SessionEntity.STATUS_EXPIRED : SessionEntity.STATUS_REVOKED);
        entity.setLogoutAt(now);
        entity.setLogoutReason(reason);
        try {
            sessionMapper.update(null, new LambdaUpdateWrapper<SessionEntity>()
                    .eq(SessionEntity::getId, entity.getId())
                    .set(SessionEntity::getStatus, entity.getStatus())
                    .set(SessionEntity::getLogoutAt, now)
                    .set(SessionEntity::getLogoutReason, reason));
        } catch (Exception e) {
            log.debug("更新会话状态失败 {}: {}", entity.getId(), e.getMessage());
        }
        redisStore.removeFromIndex(entity.getTenantId(), entity.getUserId(), entity.getId());
        redisStore.remove(entity.getId());
        deleteSpringSession(entity.getId());
        if (singleLogout && policyOf(entity).isSloEnabled()) {
            try {
                singleLogoutService.logout(entity.getTenantId() == null ? 0L : entity.getTenantId(),
                        entity.getId(), subjectOf(entity), entity.getUserId(),
                        singleLogoutService.resolveTargets(entity.getTenantId() == null ? 0L : entity.getTenantId(),
                                entity.getId(), entity.getPrincipalName()));
            } catch (Exception e) {
                log.debug("会话 {} 单点登出失败: {}", entity.getId(), e.getMessage());
            }
        }
        if (!alreadyClosed) {
            Map<String, Object> detail = new LinkedHashMap<>();
            detail.put("reason", reason);
            audit(entity, IdentityEvents.SESSION_REVOKED, "session.revoke", AuditResult.SUCCESS,
                    AuditSeverity.INFO, detail, null, null);
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.SESSION_REVOKED, entity.getTenantId())
                    .with("sessionId", entity.getId())
                    .with("userId", entity.getUserId())
                    .with("reason", reason));
        }
    }

    private void markExpired(SessionEntity entity, LocalDateTime now, String reason) {
        entity.setStatus(SessionEntity.STATUS_EXPIRED);
        entity.setLogoutAt(now);
        entity.setLogoutReason(reason);
        try {
            sessionMapper.update(null, new LambdaUpdateWrapper<SessionEntity>()
                    .eq(SessionEntity::getId, entity.getId())
                    .eq(SessionEntity::getStatus, SessionEntity.STATUS_ACTIVE)
                    .set(SessionEntity::getStatus, SessionEntity.STATUS_EXPIRED)
                    .set(SessionEntity::getLogoutAt, now)
                    .set(SessionEntity::getLogoutReason, reason));
        } catch (Exception ignored) {
            // 并发标记失败不影响主流程
        }
        redisStore.removeFromIndex(entity.getTenantId(), entity.getUserId(), entity.getId());
        redisStore.remove(entity.getId());
        deleteSpringSession(entity.getId());
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.SESSION_EXPIRED, entity.getTenantId())
                .with("sessionId", entity.getId())
                .with("userId", entity.getUserId())
                .with("reason", reason));
    }

    /**
     * 会话终止要连带删除浏览器持有的那条 Spring Session：本类清的是 {@code nexusiam:session:<id>}，
     * 而 Spring Session 的键是 {@code nexusiam:session:sessions:<id>}，只清前者不构成下线。
     * {@code nxi_session.id} 即 {@code HttpSession.getId()}；删除失败只记日志，不回滚已生效的处置。
     */
    private void deleteSpringSession(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return;
        }
        SessionRepository<? extends Session> repository = sessionRepositoryProvider.getIfAvailable();
        if (repository == null) {
            log.warn("取不到 SessionRepository，Spring Session {} 未被清除，该浏览器仍持有已终止的会话", sessionId);
            return;
        }
        try {
            repository.deleteById(sessionId);
        } catch (RuntimeException e) {
            log.warn("删除 Spring Session 失败 sessionId={} err={}", sessionId, e.getMessage());
        }
    }

    // ==================== singleLogout ====================

    @Override
    public int singleLogout(String sessionId, String reason) {
        SessionEntity entity = sessionMapper.selectById(sessionId);
        if (entity == null) {
            entity = redisStore.find(sessionId);
        }
        if (entity == null) {
            return 0;
        }
        long tenantId = entity.getTenantId() == null ? 0L : entity.getTenantId();
        List<SingleLogoutService.LogoutTarget> targets = singleLogoutService.resolveTargets(
                tenantId, sessionId, entity.getPrincipalName());
        SingleLogoutService.SloResult result = singleLogoutService.logout(
                tenantId, sessionId, subjectOf(entity), entity.getUserId(), targets);
        revokeInternal(entity, normalizeReason(reason), false);
        return result.getNotifiedApps();
    }

    public SingleLogoutService.SloResult singleLogoutDetail(String sessionId, String reason) {
        SessionEntity entity = sessionMapper.selectById(sessionId);
        if (entity == null) {
            entity = redisStore.find(sessionId);
        }
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "会话不存在");
        }
        long tenantId = entity.getTenantId() == null ? 0L : entity.getTenantId();
        List<SingleLogoutService.LogoutTarget> targets = singleLogoutService.resolveTargets(
                tenantId, sessionId, entity.getPrincipalName());
        SingleLogoutService.SloResult result = singleLogoutService.logout(
                tenantId, sessionId, subjectOf(entity), entity.getUserId(), targets);
        revokeInternal(entity, normalizeReason(reason), false);
        return result;
    }

    /** 认证流程在 SSO 到某个应用时登记，SLO 依据该登记确定通知对象。 */
    public void recordAppLogin(String sessionId, Long appId) {
        redisStore.recordApp(sessionId, appId);
    }

    /**
     * ID 档的 sub，同时是机器凭证会话的兜底取值。
     *
     * <p>它不再恒等于登出令牌里的 {@code sub}：sub 来源按应用配置，
     * 写进每个 target 那张令牌的值由 {@code SingleLogoutService.subjectFor} 按该应用的来源解析。
     * 这里给的仍是数字主键，因为默认档即该值；机器凭证会话没有用户 id
     * （{@code subSource} 对其无从解析），只能退回 principalName。</p>
     */
    private static String subjectOf(SessionEntity entity) {
        return entity.getUserId() == null ? entity.getPrincipalName() : String.valueOf(entity.getUserId());
    }

    // ==================== query ====================

    @Override
    public List<SessionInfo> listActive(Long tenantId, SessionListFilter filter) {
        PageResult<SessionEntity> page = page(tenantId, filter);
        List<SessionInfo> result = new ArrayList<>();
        for (SessionEntity entity : page.getRecords()) {
            result.add(toInfo(entity));
        }
        return result;
    }

    public PageResult<SessionEntity> page(Long tenantId, SessionListFilter filter) {
        SessionListFilter safe = filter == null ? SessionListFilter.builder().build() : filter;
        LambdaQueryWrapper<SessionEntity> wrapper = new LambdaQueryWrapper<SessionEntity>()
                .eq(SessionEntity::getTenantId, tenantId == null ? 0L : tenantId);
        if (safe.getUserId() != null) {
            wrapper.eq(SessionEntity::getUserId, safe.getUserId());
        }
        if (safe.getPrincipalType() != null && !safe.getPrincipalType().isBlank()) {
            wrapper.eq(SessionEntity::getPrincipalType, safe.getPrincipalType().trim().toUpperCase());
        }
        if (safe.getIp() != null && !safe.getIp().isBlank()) {
            wrapper.eq(SessionEntity::getIp, safe.getIp().trim());
        }
        if (safe.getRiskLevel() != null && !safe.getRiskLevel().isBlank()) {
            wrapper.eq(SessionEntity::getRiskLevel, safe.getRiskLevel().trim().toUpperCase());
        }
        if (safe.isOnlyActive() || safe.getStatus() == null || safe.getStatus().isBlank()) {
            wrapper.eq(SessionEntity::getStatus, SessionEntity.STATUS_ACTIVE);
        } else {
            wrapper.eq(SessionEntity::getStatus, safe.getStatus().trim().toUpperCase());
        }
        Page<SessionEntity> page = sessionMapper.selectPage(
                new Page<>(safe.getPageNum() <= 0 ? 1 : safe.getPageNum(),
                        safe.getPageSize() <= 0 ? 20 : Math.min(safe.getPageSize(), 200)),
                wrapper.orderByDesc(SessionEntity::getLastAccessAt));
        return PageResult.of(page.getRecords(), page.getTotal(),
                safe.getPageNum() <= 0 ? 1 : safe.getPageNum(),
                safe.getPageSize() <= 0 ? 20 : Math.min(safe.getPageSize(), 200));
    }

    @Override
    public SessionInfo find(String sessionId) {
        SessionEntity entity = loadActive(sessionId);
        return entity == null ? null : toInfo(entity);
    }

    public SessionEntity findEntity(String sessionId) {
        return loadActive(sessionId);
    }

    private SessionEntity loadActive(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return null;
        }
        SessionEntity cached = redisStore.find(sessionId);
        if (cached != null) {
            return cached;
        }
        SessionEntity entity = sessionMapper.selectById(sessionId);
        if (entity == null || !SessionEntity.STATUS_ACTIVE.equals(entity.getStatus())) {
            return null;
        }
        if (isExpired(entity, LocalDateTime.now())) {
            markExpired(entity, LocalDateTime.now(), SessionEntity.REASON_TIMEOUT);
            return null;
        }
        // Redis 已过期但库里仍活跃：以库为准补写活跃态
        redisStore.put(entity, Duration.between(LocalDateTime.now(), entity.getAbsoluteExpireAt()));
        return entity;
    }

    private boolean isExpired(SessionEntity entity, LocalDateTime now) {
        return (entity.getAbsoluteExpireAt() != null && entity.getAbsoluteExpireAt().isBefore(now))
                || (entity.getIdleExpireAt() != null && entity.getIdleExpireAt().isBefore(now));
    }

    public List<SessionEntity> activeSessionsOf(long tenantId, Long userId) {
        if (userId == null) {
            return new ArrayList<>();
        }
        LocalDateTime now = LocalDateTime.now();
        return sessionMapper.selectList(new LambdaQueryWrapper<SessionEntity>()
                .eq(SessionEntity::getTenantId, tenantId)
                .eq(SessionEntity::getUserId, userId)
                .eq(SessionEntity::getStatus, SessionEntity.STATUS_ACTIVE)
                .gt(SessionEntity::getAbsoluteExpireAt, now)
                .gt(SessionEntity::getIdleExpireAt, now)
                .orderByAsc(SessionEntity::getLastAccessAt));
    }

    public Map<String, Object> onlineStats(long tenantId) {
        Map<String, Object> stats = new LinkedHashMap<>();
        Map<String, Object> raw = safeMap(sessionMapper.statsByTenant(tenantId));
        stats.put("activeSessions", number(raw.get("total")));
        stats.put("onlineUsers", sessionMapper.countOnlineUsers(tenantId));
        stats.put("criticalRiskSessions", number(raw.get("criticalCount")));
        stats.put("highRiskSessions", number(raw.get("highCount")));
        stats.put("hijackSuspectedSessions", number(raw.get("hijackCount")));
        stats.put("trustedDevices", deviceService.countTrusted(tenantId));
        stats.put("compliance", deviceService.complianceStats(tenantId));
        return stats;
    }

    public Map<String, Object> mySessionSummary(long tenantId, long userId) {
        List<SessionEntity> sessions = activeSessionsOf(tenantId, userId);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("activeCount", sessions.size());
        result.put("deviceCount", sessions.stream()
                .map(SessionEntity::getDeviceFp)
                .filter(fingerprint -> fingerprint != null && !fingerprint.isBlank())
                .distinct()
                .count());
        result.put("hijackSuspectedCount", sessions.stream()
                .filter(session -> Integer.valueOf(1).equals(session.getHijackSuspected()))
                .count());
        result.put("earliestExpireAt", sessions.stream()
                .map(SessionEntity::getAbsoluteExpireAt)
                .filter(java.util.Objects::nonNull)
                .min(LocalDateTime::compareTo)
                .orElse(null));
        result.put("sessions", sessions.stream().map(this::toInfo).toList());
        return result;
    }

    // ==================== 定时清理 ====================

    /** 由 SessionCleanupTask 在持有分布式锁时调用。 */
    public int expireStaleSessions() {
        LocalDateTime now = LocalDateTime.now();
        List<Map<String, Object>> stale = safeMaps(sessionMapper.selectStaleIds(now,
                Math.max(1, properties.getCleanupBatchSize())));
        for (Map<String, Object> row : stale) {
            Object id = row.get("id");
            if (id == null) {
                continue;
            }
            String sessionId = String.valueOf(id);
            Object tenant = row.get("tenant_id");
            Object user = row.get("user_id");
            if (tenant instanceof Number tenantNumber && user instanceof Number userNumber) {
                redisStore.removeFromIndex(tenantNumber.longValue(), userNumber.longValue(), sessionId);
            }
            redisStore.remove(sessionId);
            deleteSpringSession(sessionId);
        }
        int affected = sessionMapper.expireStale(now, Math.max(1, properties.getCleanupBatchSize()));
        if (affected > 0) {
            log.info("清理过期会话 {} 条", affected);
        }
        return affected;
    }

    // ==================== 转换 ====================

    public SessionInfo toInfo(SessionEntity entity) {
        if (entity == null) {
            return null;
        }
        return SessionInfo.builder()
                .sessionId(entity.getId())
                .tenantId(entity.getTenantId())
                .userId(entity.getUserId())
                .principalName(entity.getPrincipalName())
                .principalType(entity.getPrincipalType())
                .ip(entity.getIp())
                .geoLocation(entity.getGeoLocation())
                .deviceFingerprint(entity.getDeviceFp())
                .deviceName(entity.getDeviceName())
                .browser(entity.getBrowser())
                .os(entity.getOs())
                .userAgent(entity.getUserAgent())
                .authMethod(entity.getAuthMethod())
                .mfaUsed(entity.getMfaUsed())
                .riskLevel(entity.getRiskLevel())
                .hijackSuspected(Integer.valueOf(1).equals(entity.getHijackSuspected()))
                .loginAt(entity.getLoginAt())
                .lastAccessAt(entity.getLastAccessAt())
                .absoluteExpireAt(entity.getAbsoluteExpireAt())
                .idleExpireAt(entity.getIdleExpireAt())
                .status(entity.getStatus())
                .logoutReason(entity.getLogoutReason())
                .build();
    }

    private void audit(SessionEntity entity, String eventType, String action, AuditResult result,
                       AuditSeverity severity, Map<String, Object> detail, String errorCode, String errorMessage) {
        auditService.record(AuditEvent.builder()
                .tenantId(entity.getTenantId())
                .category(AuditCategory.SESSION)
                .eventType(eventType)
                .action(action)
                .result(result)
                .severity(severity)
                .actorType(entity.getPrincipalType() == null ? "USER" : entity.getPrincipalType())
                .actorId(entity.getUserId() == null ? null : String.valueOf(entity.getUserId()))
                .actorName(entity.getPrincipalName())
                .actorIp(entity.getIp())
                .actorGeo(entity.getGeoLocation())
                .actorDevice(entity.getDeviceFp())
                .actorUserAgent(entity.getUserAgent())
                .targetType("SESSION")
                .targetId(entity.getId())
                .targetName(entity.getId())
                .resource("session:" + entity.getId())
                .detail(detail)
                .errorCode(errorCode)
                .errorMessage(errorMessage)
                .build());
    }

    private void audit(RegisterRequest request, long tenantId, String eventType, String action, AuditResult result,
                       AuditSeverity severity, Map<String, Object> detail, String errorCode, String errorMessage) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.SESSION)
                .eventType(eventType)
                .action(action)
                .result(result)
                .severity(severity)
                .actorType(request.getPrincipalType() == null ? "USER" : request.getPrincipalType())
                .actorId(request.getUserId() == null ? null : String.valueOf(request.getUserId()))
                .actorName(request.getPrincipalName())
                .actorIp(request.getIp())
                .actorDevice(request.getDeviceFingerprint())
                .actorUserAgent(request.getUserAgent())
                .targetType("SESSION")
                .appId(request.getAppId())
                .resource("session:register")
                .detail(detail)
                .errorCode(errorCode)
                .errorMessage(errorMessage)
                .build());
    }

    /**
     * 把调用方给的下线原因收敛进 {@link SessionPort#REASONS} 闭集。
     *
     * <p>包可见而非 private，与 {@code SecurityConfig.releasesStandard} 一致：
     * 本方法是「词表外的值会被记成什么」的唯一裁决点，必须可由同包测试穷举覆盖。</p>
     *
     * <p><b>回落必须记录 WARN</b>：{@code default} 分支若静默把词表外的值改成 {@code USER}，
     * {@code SAML_SLO}、{@code CAS_LOGOUT}、{@code CAS_RENEW}、{@code "ALERT:<告警号>"}
     * 都会被记成用户自助登出，UEBA 自动终止失陷账号会话在会话列表中显示为「用户自己点了退出」，
     * 且没有任何日志指向拼写错误。两个入口（{@code SessionController} 的两个管理端点、
     * {@code LoginOrchestrator.logout}）均先自行校验，走到这条 WARN 只可能是代码中出现了新的自造字面量。</p>
     */
    static String normalizeReason(String reason) {
        String value = SessionPort.canonicalReason(reason);
        if (value != null) {
            return value;
        }
        if (reason == null || reason.isBlank()) {
            // 「未填」是合法输入：自助登出、心跳过期等路径不携带原因，默认即用户自助下线
            return SessionEntity.REASON_USER;
        }
        log.warn("未知的会话下线原因 {}，已回落成 {}；可选 {}。调用方必须改用 SessionPort.REASON_* 常量，"
                        + "否则运维在会话列表与审计里看不出这条会话为何被终止",
                reason, SessionEntity.REASON_USER, SessionPort.REASONS);
        return SessionEntity.REASON_USER;
    }

    private static Map<String, Object> safeMap(Map<String, Object> source) {
        return source == null ? Map.of() : source;
    }

    private static List<Map<String, Object>> safeMaps(List<Map<String, Object>> source) {
        return source == null ? List.of() : source;
    }

    private static long number(Object value) {
        return value instanceof Number number ? number.longValue() : 0L;
    }

    private static String truncate(String value, int max) {
        if (value == null || value.length() <= max) {
            return value;
        }
        return value.substring(0, max);
    }
}
