package com.nexusiam.risk.impl;

import com.nexusiam.common.util.IpUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.config.AsyncConfig;
import com.nexusiam.device.DeviceService;
import com.nexusiam.device.entity.DeviceEntity;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.mfa.impl.RedisKeys;
import com.nexusiam.mfa.impl.entity.AuthAttemptEntity;
import com.nexusiam.mfa.impl.mapper.AuthAttemptMapper;
import com.nexusiam.risk.impl.entity.IpReputationEntity;
import com.nexusiam.risk.impl.entity.RiskScoreEntity;
import com.nexusiam.risk.impl.mapper.RiskScoreMapper;
import com.nexusiam.risk.spi.RiskEnginePort;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executor;

/**
 * 自研风险评分引擎。因子权重与阈值默认来自 nexusiam.risk.*，租户级覆盖经
 * {@link RiskSettingsResolver} 从 nxi_system_config 叠加（运行时可调，无需重新部署）；
 * 评分快照异步写入 nxi_risk_score，factors 明细即可解释性来源。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class RiskEngineImpl implements RiskEnginePort {

    private static final String SUBJECT_USER = "USER";

    private final RiskProperties properties;
    private final RiskSettingsResolver settingsResolver;
    private final IpReputationService ipReputationService;
    private final GeoLocationService geoLocationService;
    private final AuthAttemptMapper authAttemptMapper;
    private final RiskScoreMapper riskScoreMapper;
    private final DeviceService deviceService;
    private final StringRedisTemplate redis;
    private final Optional<UserDirectoryPort> userDirectoryPort;
    @Qualifier(AsyncConfig.EXECUTOR_AUDIT)
    private final Executor asyncExecutor;

    // ==================== 信号采集 ====================

    @Data
    @Builder
    public static class RiskSignals {
        private String ip;
        private String deviceFingerprint;
        private String country;
        private String countryName;
        private String geoDisplay;
        private boolean newDevice;
        private boolean newIp;
        private boolean firstSeenCountry;
        private String lastCountry;
        private Double travelDistanceKm;
        private Long travelElapsedMinutes;
        private boolean impossibleTravel;
        private boolean proxy;
        private boolean vpn;
        private boolean tor;
        private boolean denyList;
        private boolean watchList;
        private boolean allowList;
        private int ipRiskDelta;
        private String ipListReason;
        private boolean oddHour;
        private int currentHour;
        private Set<Integer> usualHours;
        private int userFailureCount;
        private int ipFailureCount;
        private boolean failureBurst;
        private boolean dormantAccount;
        private Long dormantDays;
        private String complianceStatus;
        private boolean nonCompliantDevice;
        private boolean blockedDevice;
        private boolean trustedDevice;
        private boolean knownDevice;
    }

    public RiskSignals collect(RiskContext context) {
        RiskSignals.RiskSignalsBuilder builder = RiskSignals.builder()
                .ip(context.getIp())
                .deviceFingerprint(context.getDeviceFingerprint())
                .currentHour(LocalDateTime.now().getHour());

        GeoLocationService.GeoInfo geo = geoLocationService.resolve(context.getIp(), context.getTenantId());
        builder.country(geo.getCountry())
                .countryName(geo.getCountryName())
                .geoDisplay(geo.display());

        // ---- 设备 ----
        if (context.getDeviceFingerprint() != null && !context.getDeviceFingerprint().isBlank()) {
            DeviceService.DeviceSnapshot snapshot = deviceService.inspect(
                    context.getTenantId() == null ? 0L : context.getTenantId(),
                    context.getUserId(), context.getDeviceFingerprint());
            builder.newDevice(snapshot.isNewForUser())
                    .knownDevice(!snapshot.isNewForUser())
                    .blockedDevice(snapshot.isBlocked())
                    .complianceStatus(snapshot.getComplianceStatus())
                    .trustedDevice(snapshot.isTrusted() && context.isTrustedDeviceCookiePresent());
            builder.nonCompliantDevice(DeviceEntity.COMPLIANCE_NON_COMPLIANT.equals(snapshot.getComplianceStatus()));
        } else {
            builder.newDevice(true).complianceStatus(DeviceEntity.COMPLIANCE_UNKNOWN);
        }
        if (!context.isTrustedDeviceCookiePresent()) {
            builder.trustedDevice(false);
        }

        // ---- IP 信誉 ----
        IpReputationEntity reputation = ipReputationService.lookup(context.getIp(), context.getTenantId());
        if (reputation != null) {
            String type = reputation.getListType() == null ? "" : reputation.getListType().toUpperCase();
            builder.denyList(IpReputationEntity.LIST_DENY.equals(type))
                    .allowList(IpReputationEntity.LIST_ALLOW.equals(type))
                    .watchList(IpReputationEntity.LIST_WATCH.equals(type))
                    .proxy(Integer.valueOf(1).equals(reputation.getIsProxy()))
                    .vpn(Integer.valueOf(1).equals(reputation.getIsVpn()))
                    .tor(Integer.valueOf(1).equals(reputation.getIsTor()))
                    .ipRiskDelta(reputation.getRiskDelta() == null ? 0 : reputation.getRiskDelta())
                    .ipListReason(reputation.getReason());
            if (reputation.getGeoCountry() != null && !reputation.getGeoCountry().isBlank()) {
                builder.country(reputation.getGeoCountry().toUpperCase())
                        .countryName(GeoCatalog.nameOf(reputation.getGeoCountry()))
                        .geoDisplay(GeoCatalog.nameOf(reputation.getGeoCountry()));
            }
        }

        // ---- 历史行为 ----
        if (context.getUserId() != null) {
            LocalDateTime since = LocalDateTime.now().minusDays(properties.getHistoryWindowDays());
            List<String> knownIps = safeList(authAttemptMapper.selectKnownIps(context.getUserId(), since));
            List<String> knownCountries = safeList(authAttemptMapper.selectKnownCountries(context.getUserId(), since));
            builder.newIp(context.getIp() != null && !knownIps.contains(context.getIp()) && !knownIps.isEmpty());
            String country = builder.build().getCountry();
            boolean countryKnown = country != null && knownCountries.contains(country);
            builder.firstSeenCountry(!countryKnown && !knownCountries.isEmpty()
                    && country != null && !GeoLocationService.UNKNOWN.equals(country)
                    && !GeoLocationService.LAN.equals(country));

            Map<String, Object> last = safeMap(authAttemptMapper.selectLastSuccess(context.getUserId()));
            if (!last.isEmpty()) {
                Object lastCountry = last.get("country");
                Object ts = last.get("ts");
                if (lastCountry != null && ts instanceof LocalDateTime lastTime) {
                    String from = String.valueOf(lastCountry).toUpperCase();
                    builder.lastCountry(from);
                    double distance = GeoCatalog.distanceKm(from, country);
                    long minutes = Duration.between(lastTime, LocalDateTime.now()).toMinutes();
                    builder.travelDistanceKm(distance < 0 ? null : distance)
                            .travelElapsedMinutes(Math.max(minutes, 0));
                    if (distance > 0 && !GeoLocationService.LAN.equals(from)
                            && !GeoLocationService.LAN.equals(country)) {
                        builder.impossibleTravel(GeoCatalog.isImpossibleTravel(distance, Math.max(minutes, 0)));
                    }
                }
            }

            List<Map<String, Object>> histogram = safeMaps(
                    authAttemptMapper.selectHourHistogram(context.getUserId(), since));
            Set<Integer> usual = usualHours(histogram);
            builder.usualHours(usual);
            int samples = histogram.stream()
                    .mapToInt(row -> row.get("c") instanceof Number n ? n.intValue() : 0).sum();
            builder.oddHour(samples >= properties.getOddHourMinSamples()
                    && !usual.isEmpty() && !usual.contains(builder.build().getCurrentHour()));

            LocalDateTime burstSince = LocalDateTime.now().minusMinutes(properties.getFailureBurstWindowMinutes());
            int userFailures = authAttemptMapper.countUserFailures(context.getUserId(), burstSince);
            builder.userFailureCount(userFailures);
            builder.failureBurst(userFailures >= properties.getFailureBurstUserThreshold());

            LocalDateTime lastLoginAt = lastLoginAt(context, last);
            if (lastLoginAt != null) {
                long days = Duration.between(lastLoginAt, LocalDateTime.now()).toDays();
                builder.dormantDays(days);
                builder.dormantAccount(days >= properties.getDormantAccountDays());
            }
        }

        if (context.getIp() != null && !context.getIp().isBlank()) {
            LocalDateTime burstSince = LocalDateTime.now().minusMinutes(properties.getFailureBurstWindowMinutes());
            try {
                int ipFailures = authAttemptMapper.countIpFailures(context.getIp(), burstSince);
                builder.ipFailureCount(ipFailures);
                if (ipFailures >= properties.getFailureBurstIpThreshold()) {
                    builder.failureBurst(true);
                }
            } catch (Exception e) {
                log.debug("count ip failures failed: {}", e.getMessage());
            }
        }

        RiskSignals signals = builder.build();
        // Redis 中的实时 MFA 失败计数（尚未落库）也计入失败突发
        Integer pendingFailures = readPendingFailures(context.getTenantId(), context.getUserId());
        if (pendingFailures != null && pendingFailures >= properties.getFailureBurstUserThreshold()) {
            signals.setFailureBurst(true);
            signals.setUserFailureCount(signals.getUserFailureCount() + pendingFailures);
        }
        return signals;
    }

    private Integer readPendingFailures(Long tenantId, Long userId) {
        if (tenantId == null || userId == null) {
            return null;
        }
        try {
            String value = redis.opsForValue().get(RedisKeys.mfaFailure(tenantId, userId));
            return value == null ? null : Integer.valueOf(value);
        } catch (Exception e) {
            return null;
        }
    }

    private LocalDateTime lastLoginAt(RiskContext context, Map<String, Object> lastSuccess) {
        Object ts = lastSuccess.get("ts");
        if (ts instanceof LocalDateTime time) {
            return time;
        }
        if (context.getUserId() != null && context.getTenantId() != null) {
            Optional<UserPrincipal> principal = userDirectoryPort.flatMap(
                    port -> port.findById(context.getTenantId(), context.getUserId()));
            return principal.map(UserPrincipal::getLastLoginAt).orElse(null);
        }
        return null;
    }

    private Set<Integer> usualHours(List<Map<String, Object>> histogram) {
        Set<Integer> hours = new LinkedHashSet<>();
        int total = 0;
        Map<Integer, Integer> counts = new LinkedHashMap<>();
        for (Map<String, Object> row : histogram) {
            Object hour = row.get("h");
            Object count = row.get("c");
            if (hour instanceof Number h && count instanceof Number c) {
                counts.put(h.intValue(), c.intValue());
                total += c.intValue();
            }
        }
        if (total == 0) {
            return hours;
        }
        int minCount = Math.max(1, (int) Math.ceil(total * 0.05));
        for (Map.Entry<Integer, Integer> entry : counts.entrySet()) {
            if (entry.getValue() >= minCount) {
                hours.add(entry.getKey());
            }
        }
        return hours;
    }

    // ==================== 评分 ====================

    /** 纯计算：因子叠加 → 归一 → 等级 → 解释文本。可脱离数据库单元测试。 */
    public RiskAssessment score(RiskSignals signals) {
        return score(signals, null, (Long) null);
    }

    public RiskAssessment score(RiskSignals signals, Integer mfaThreshold) {
        return score(signals, mfaThreshold, (Long) null);
    }

    /**
     * 按租户生效设置评分：权重/阈值先取租户覆盖，未覆盖的键沿用部署默认。
     * tenantId 为 null（无租户上下文的直接调用）时仅使用部署默认。
     */
    public RiskAssessment score(RiskSignals signals, Integer mfaThreshold, Long tenantId) {
        return score(signals, mfaThreshold, settingsResolver.resolve(tenantId));
    }

    private RiskAssessment score(RiskSignals signals, Integer mfaThreshold,
                                 RiskSettingsResolver.EffectiveSettings settings) {
        List<RiskFactor> factors = new ArrayList<>();
        int raw = 0;

        if (signals.isDenyList()) {
            factors.add(RiskScoring.factor("IP_DENY_LIST", "IP 黑名单", settings.getVpnProxyWeight(),
                    "来源 IP 命中 DENY 名单" + reasonSuffix(signals.getIpListReason())));
            raw += settings.getVpnProxyWeight();
        } else if (signals.isWatchList()) {
            factors.add(RiskScoring.factor("IP_WATCH_LIST", "IP 观察名单", settings.getWatchListWeight(),
                    "来源 IP 命中 WATCH 名单" + reasonSuffix(signals.getIpListReason())));
            raw += settings.getWatchListWeight();
        } else if (signals.isAllowList()) {
            factors.add(RiskScoring.factor("IP_ALLOW_LIST", "IP 白名单", settings.getAllowListCredit(),
                    "来源 IP 命中 ALLOW 名单，予以减分"));
            raw += settings.getAllowListCredit();
        }

        if (signals.isProxy() || signals.isVpn() || signals.isTor()) {
            String kind = signals.isTor() ? "Tor 出口" : signals.isVpn() ? "VPN" : "代理";
            factors.add(RiskScoring.factor("VPN_PROXY", "VPN/代理/Tor", settings.getVpnProxyWeight(),
                    "来源 IP 被识别为" + kind));
            raw += settings.getVpnProxyWeight();
        }

        if (signals.isImpossibleTravel()) {
            factors.add(RiskScoring.factor("IMPOSSIBLE_TRAVEL", "不可能旅行", settings.getImpossibleTravelWeight(),
                    String.format("与上次登录地 %s 相距 %.0f 公里，间隔仅 %d 分钟，物理上不可达",
                            GeoCatalog.nameOf(signals.getLastCountry()),
                            signals.getTravelDistanceKm() == null ? 0 : signals.getTravelDistanceKm(),
                            signals.getTravelElapsedMinutes() == null ? 0 : signals.getTravelElapsedMinutes())));
            raw += settings.getImpossibleTravelWeight();
        }

        if (signals.isNewDevice()) {
            factors.add(RiskScoring.factor("NEW_DEVICE", "新设备", settings.getNewDeviceWeight(),
                    "本次登录来自该用户未使用过的设备"));
            raw += settings.getNewDeviceWeight();
        }

        if (signals.isNewIp()) {
            factors.add(RiskScoring.factor("NEW_IP", "新 IP", settings.getNewIpWeight(),
                    "来源 IP " + nullSafe(signals.getIp()) + " 在该用户历史登录中首次出现"));
            raw += settings.getNewIpWeight();
        }

        if (signals.isFirstSeenCountry()) {
            factors.add(RiskScoring.factor("FOREIGN_COUNTRY", "首次出现的地理位置", settings.getForeignCountryWeight(),
                    "地理位置 " + nullSafe(signals.getCountry()) + " 为该用户首次出现"));
            raw += settings.getForeignCountryWeight();
        }

        if (signals.isOddHour()) {
            factors.add(RiskScoring.factor("ODD_HOUR", "异常登录时段", settings.getOddHourWeight(),
                    "登录时间 " + signals.getCurrentHour() + " 时偏离该用户历史活跃时段"));
            raw += settings.getOddHourWeight();
        }

        if (signals.isFailureBurst()) {
            factors.add(RiskScoring.factor("FAILURE_BURST", "认证失败突发", settings.getFailureBurstWeight(),
                    String.format("近 %d 分钟内该用户失败 %d 次、该 IP 失败 %d 次",
                            properties.getFailureBurstWindowMinutes(),
                            signals.getUserFailureCount(), signals.getIpFailureCount())));
            raw += settings.getFailureBurstWeight();
        }

        if (signals.isDormantAccount()) {
            factors.add(RiskScoring.factor("DORMANT_ACCOUNT", "休眠账号", settings.getDormantAccountWeight(),
                    "该账号已 " + signals.getDormantDays() + " 天未成功登录"));
            raw += settings.getDormantAccountWeight();
        }

        if (signals.isNonCompliantDevice()) {
            factors.add(RiskScoring.factor("DEVICE_NON_COMPLIANT", "设备不合规", settings.getNonCompliantDeviceWeight(),
                    "设备合规状态为 NON_COMPLIANT"));
            raw += settings.getNonCompliantDeviceWeight();
        }

        if (signals.isBlockedDevice()) {
            factors.add(RiskScoring.factor("DEVICE_BLOCKED", "设备已拉黑", settings.getFailureBurstWeight(),
                    "该设备指纹已被管理员拉黑"));
            raw += settings.getFailureBurstWeight();
        }

        if (signals.isTrustedDevice()) {
            factors.add(RiskScoring.factor("TRUSTED_DEVICE", "可信设备", settings.getTrustedDeviceCredit(),
                    "命中有效期内的可信设备凭证，予以减分"));
            raw += settings.getTrustedDeviceCredit();
        }

        if (signals.getIpRiskDelta() != 0) {
            factors.add(RiskScoring.factor("IP_RISK_DELTA", "IP 信誉分值", signals.getIpRiskDelta(),
                    "IP 信誉库配置的 risk_delta"));
            raw += signals.getIpRiskDelta();
        }

        int score = RiskScoring.normalize(raw);
        String level = RiskScoring.level(score, settings.getMediumRiskThreshold(),
                settings.getHighRiskThreshold(), settings.getCriticalRiskThreshold());
        if (signals.isDenyList() || signals.isImpossibleTravel()) {
            score = Math.max(score, settings.getDenyListFloorScore());
            level = RiskScoring.LEVEL_CRITICAL;
        }
        if (signals.isBlockedDevice()) {
            score = Math.max(score, settings.getHighRiskThreshold());
            if (RiskScoring.LEVEL_LOW.equals(level) || RiskScoring.LEVEL_MEDIUM.equals(level)) {
                level = RiskScoring.LEVEL_HIGH;
            }
        }

        Map<String, Object> rawSignals = new LinkedHashMap<>();
        rawSignals.put("ip", signals.getIp());
        rawSignals.put("geo", signals.getGeoDisplay());
        rawSignals.put("country", signals.getCountry());
        rawSignals.put("deviceFingerprint", signals.getDeviceFingerprint());
        rawSignals.put("newDevice", signals.isNewDevice());
        rawSignals.put("newIp", signals.isNewIp());
        rawSignals.put("complianceStatus", signals.getComplianceStatus());
        rawSignals.put("trustedDevice", signals.isTrustedDevice());
        rawSignals.put("currentHour", signals.getCurrentHour());
        rawSignals.put("usualHours", signals.getUsualHours() == null ? List.of() : new ArrayList<>(signals.getUsualHours()));

        return RiskAssessment.builder()
                .score(score)
                .level(level)
                .factors(factors)
                .explainText(RiskScoring.explain(factors, score, level, mfaThreshold))
                .rawSignals(rawSignals)
                .build();
    }

    private String reasonSuffix(String reason) {
        return reason == null || reason.isBlank() ? "" : "（" + reason + "）";
    }

    private String nullSafe(String value) {
        return value == null ? "未知" : value;
    }

    // ==================== 端口实现 ====================

    @Override
    public RiskAssessment assess(RiskContext context) {
        RiskContext safe = context == null ? RiskContext.builder().build() : context;
        // 生效设置一次解析、贯穿本次评估：开关与权重/阈值必须来自同一份解析结果
        RiskSettingsResolver.EffectiveSettings settings = settingsResolver.resolve(safe.getTenantId());
        if (!settings.isEnabled()) {
            return RiskAssessment.builder()
                    .score(0)
                    .level(RiskScoring.LEVEL_LOW)
                    .factors(new ArrayList<>())
                    .explainText("风险引擎已关闭，按最低风险处理")
                    .rawSignals(new LinkedHashMap<>())
                    .build();
        }
        RiskSignals signals;
        try {
            signals = collect(safe);
        } catch (Exception e) {
            log.warn("collect risk signals failed, degrade to low risk: {}", e.getMessage());
            signals = RiskSignals.builder()
                    .ip(safe.getIp())
                    .deviceFingerprint(safe.getDeviceFingerprint())
                    .currentHour(LocalDateTime.now().getHour())
                    .build();
        }
        RiskAssessment assessment = score(signals, null, settings);
        snapshot(safe, assessment, signals);
        return assessment;
    }

    /** 供 /api/v1/risk/explain 使用：返回评分与命中因子，不落快照。 */
    public ExplainResult explain(RiskContext context, Integer mfaThreshold) {
        RiskSignals signals = collect(context);
        RiskAssessment assessment = score(signals, mfaThreshold, context.getTenantId());
        return ExplainResult.builder()
                .score(assessment.getScore())
                .level(assessment.getLevel())
                .factors(assessment.getFactors())
                .explainText(assessment.getExplainText())
                .signals(signals)
                .build();
    }

    /** 登录流程可直接调用：命中 DENY 名单则阻断。 */
    public boolean isIpBlocked(String ip) {
        return ipReputationService.isBlocked(ip);
    }

    public boolean isIpBlocked(String ip, Long tenantId) {
        return ipReputationService.isBlocked(ip, tenantId);
    }

    @Data
    @Builder
    public static class ExplainResult {
        private int score;
        private String level;
        private List<RiskFactor> factors;
        private String explainText;
        private RiskSignals signals;
    }

    private void snapshot(RiskContext context, RiskAssessment assessment, RiskSignals signals) {
        if (context.getUserId() == null) {
            return;
        }
        Runnable task = () -> {
            try {
                RiskScoreEntity entity = new RiskScoreEntity();
                entity.setTenantId(context.getTenantId() == null ? 0L : context.getTenantId());
                entity.setSubjectType(SUBJECT_USER);
                entity.setSubjectId(context.getUserId());
                entity.setEventId(null);
                entity.setScore(assessment.getScore());
                entity.setLevel(assessment.getLevel());
                entity.setFactors(JsonUtils.toJson(assessment.getFactors()));
                entity.setExplainText(truncate(assessment.getExplainText(), 1024));
                entity.setIp(context.getIp());
                entity.setGeo(signals.getGeoDisplay());
                entity.setDeviceFp(context.getDeviceFingerprint());
                riskScoreMapper.insert(entity);
            } catch (Exception e) {
                log.debug("write risk score snapshot failed: {}", e.getMessage());
            }
        };
        if (properties.isSnapshotAsync()) {
            try {
                asyncExecutor.execute(task);
                return;
            } catch (Exception e) {
                log.debug("submit risk snapshot task failed: {}", e.getMessage());
            }
        }
        task.run();
    }

    /** 失败计数写入 Redis，供后续评分与告警使用。 */
    public void recordFailure(Long tenantId, Long userId, int windowMinutes) {
        if (tenantId == null || userId == null) {
            return;
        }
        try {
            String key = RedisKeys.mfaFailure(tenantId, userId);
            Long count = redis.opsForValue().increment(key);
            if (count != null && count == 1L) {
                redis.expire(key, Duration.ofMinutes(windowMinutes <= 0
                        ? properties.getFailureBurstWindowMinutes() : windowMinutes));
            }
        } catch (Exception e) {
            log.debug("record mfa failure counter failed: {}", e.getMessage());
        }
    }

    public void clearFailure(Long tenantId, Long userId) {
        if (tenantId == null || userId == null) {
            return;
        }
        try {
            redis.delete(RedisKeys.mfaFailure(tenantId, userId));
        } catch (Exception ignored) {
            // 计数清理失败不影响主流程
        }
    }

    private String truncate(String value, int max) {
        if (value == null || value.length() <= max) {
            return value;
        }
        return value.substring(0, max);
    }

    private List<String> safeList(List<String> source) {
        return source == null ? List.of() : source;
    }

    private List<Map<String, Object>> safeMaps(List<Map<String, Object>> source) {
        return source == null ? List.of() : source;
    }

    private Map<String, Object> safeMap(Map<String, Object> source) {
        return source == null ? Map.of() : source;
    }

    /** 历史评分快照分页查询（nxi_risk_score 无 deleted 列，租户隔离显式处理）。 */
    public com.nexusiam.common.api.PageResult<RiskScoreEntity> pageScores(long tenantId, Long subjectId,
                                                                         String level, String ip,
                                                                         long pageNum, long pageSize) {
        com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper<RiskScoreEntity> wrapper =
                new com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper<RiskScoreEntity>()
                        .eq(RiskScoreEntity::getTenantId, tenantId);
        if (subjectId != null) {
            wrapper.eq(RiskScoreEntity::getSubjectId, subjectId);
        }
        if (level != null && !level.isBlank()) {
            wrapper.eq(RiskScoreEntity::getLevel, level.trim().toUpperCase());
        }
        if (ip != null && !ip.isBlank()) {
            wrapper.eq(RiskScoreEntity::getIp, ip.trim());
        }
        long size = Math.max(1, Math.min(pageSize, 200));
        com.baomidou.mybatisplus.extension.plugins.pagination.Page<RiskScoreEntity> page =
                riskScoreMapper.selectPage(
                        new com.baomidou.mybatisplus.extension.plugins.pagination.Page<>(
                                Math.max(1, pageNum), size),
                        wrapper.orderByDesc(RiskScoreEntity::getId));
        return com.nexusiam.common.api.PageResult.of(page.getRecords(), page.getTotal(),
                Math.max(1, pageNum), size);
    }

    /** 供认证尝试记录复用的地理信息。 */
    public AuthAttemptGeo resolveGeo(String ip, Long tenantId) {
        GeoLocationService.GeoInfo geo = geoLocationService.resolve(ip, tenantId);
        return new AuthAttemptGeo(geo.getCountry(), geo.getRegion(), geo.getCity(), geo.display());
    }

    public record AuthAttemptGeo(String country, String region, String city, String display) {
    }

    static Set<String> dedupe(List<String> values) {
        return values == null ? Set.of() : new HashSet<>(values);
    }

    static boolean isValidIp(String ip) {
        return IpUtils.isValidIp(ip);
    }
}
