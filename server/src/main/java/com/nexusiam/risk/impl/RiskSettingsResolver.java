package com.nexusiam.risk.impl;

import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.audit.AuditService;
import com.nexusiam.brand.impl.system.SystemConfigService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.util.JsonUtils;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.Function;

/**
 * 风险评分模型的租户级生效设置解析器：引擎与 GET /weights 共用同一份解析结果。
 *
 * <p>以 {@link RiskProperties}（YAML/env 的 {@code nexusiam.risk.*}，即部署默认）为基础，
 * 叠加租户存于 {@code nxi_system_config} 的 JSON 覆盖文档（键 {@value #CONFIG_KEY}，
 * 分组 {@value #CONFIG_GROUP}），得到本租户实际生效的权重、阈值与引擎开关。
 * 不新建表、不加列：完全复用 {@link SystemConfigService} 的既有机制，包括其
 * 租户级覆盖平台级的回退顺序与 30 秒本地缓存。save/delete 会立即清缓存，
 * 因此写入即时可见，本类不叠加自身缓存。</p>
 *
 * <p><b>读取失败一律降级，不向认证链路抛异常。</b>存储值缺失、JSON 损坏、类型不符
 * （字符串/布尔/小数/超 int 的长整型）、超出取值范围时，该键回退部署默认；
 * 叠加后的阈值若违反 medium &lt; high &lt; critical，三个阈值整体回退默认，
 * 否则一个非法文档会使全租户的登录被静默判为 LOW。评分位于登录路径上，
 * 此处抛异常会中断整个租户的登录。</p>
 *
 * <p><b>租户隔离是显式的。</b>resolve/update 仅接受调用方传入的 tenantId，
 * 不读 TenantContext（调度/回调线程没有上下文，effectiveTenantId 会抛异常）。
 * tenantId 为 null 时直接返回部署默认，不访问配置表。</p>
 *
 * <p>写入语义是<b>整份替换</b>：请求体中出现的键成为覆盖，未出现的键恢复部署默认，
 * 空文档（{}）表示全部恢复默认。校验在写入时执行：范围、减分符号、保底分范围、
 * 阈值顺序，任何一条不通过都抛 {@code BAD_REQUEST} 的中文 BizException，不落库。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class RiskSettingsResolver {

    /** nxi_system_config 的键名，沿用 domain.verify.skip 一类的小写点分约定 */
    public static final String CONFIG_KEY = "risk.model.overrides";
    public static final String CONFIG_GROUP = "risk";

    private static final String CONFIG_DESCRIPTION =
            "风险评分模型租户级覆盖（权重/阈值/引擎开关）；未包含的键沿用部署默认 nexusiam.risk.*";

    private final RiskProperties properties;
    private final SystemConfigService systemConfigService;
    private final AuditService auditService;

    /** 一个可调整数键：存储键名、合法区间、生效值写入器、请求体读取器、中文名（用于报错）。 */
    private record IntKey(String key, int min, int max,
                          BiConsumer<EffectiveSettings, Integer> setter,
                          Function<WeightsUpdateRequest, Integer> getter,
                          String label) {
    }

    /** 减分项（credit）合法区间为 -100..0：负数=降低风险分，正数会使减分变为加分。 */
    private static final List<IntKey> INT_KEYS = List.of(
            new IntKey("newDevice", 0, 100, EffectiveSettings::setNewDeviceWeight,
                    WeightsUpdateRequest::getNewDevice, "新设备权重"),
            new IntKey("newIp", 0, 100, EffectiveSettings::setNewIpWeight,
                    WeightsUpdateRequest::getNewIp, "新 IP 权重"),
            new IntKey("foreignCountry", 0, 100, EffectiveSettings::setForeignCountryWeight,
                    WeightsUpdateRequest::getForeignCountry, "境外国家权重"),
            new IntKey("impossibleTravel", 0, 100, EffectiveSettings::setImpossibleTravelWeight,
                    WeightsUpdateRequest::getImpossibleTravel, "不可能旅行权重"),
            new IntKey("vpnProxy", 0, 100, EffectiveSettings::setVpnProxyWeight,
                    WeightsUpdateRequest::getVpnProxy, "VPN/代理权重"),
            new IntKey("oddHour", 0, 100, EffectiveSettings::setOddHourWeight,
                    WeightsUpdateRequest::getOddHour, "异常时段权重"),
            new IntKey("failureBurst", 0, 100, EffectiveSettings::setFailureBurstWeight,
                    WeightsUpdateRequest::getFailureBurst, "失败突发权重"),
            new IntKey("dormantAccount", 0, 100, EffectiveSettings::setDormantAccountWeight,
                    WeightsUpdateRequest::getDormantAccount, "休眠账号权重"),
            new IntKey("nonCompliantDevice", 0, 100, EffectiveSettings::setNonCompliantDeviceWeight,
                    WeightsUpdateRequest::getNonCompliantDevice, "非合规设备权重"),
            new IntKey("watchList", 0, 100, EffectiveSettings::setWatchListWeight,
                    WeightsUpdateRequest::getWatchList, "WATCH 名单权重"),
            new IntKey("trustedDeviceCredit", -100, 0, EffectiveSettings::setTrustedDeviceCredit,
                    WeightsUpdateRequest::getTrustedDeviceCredit, "可信设备减分"),
            new IntKey("allowListCredit", -100, 0, EffectiveSettings::setAllowListCredit,
                    WeightsUpdateRequest::getAllowListCredit, "ALLOW 名单减分"),
            new IntKey("denyListFloorScore", 0, 100, EffectiveSettings::setDenyListFloorScore,
                    WeightsUpdateRequest::getDenyListFloorScore, "DENY 名单保底分"));

    /** 引擎实际使用的生效设置：部署默认与租户覆盖叠加后的结果。 */
    @Data
    @Builder
    public static class EffectiveSettings {
        private boolean enabled;
        private int newDeviceWeight;
        private int newIpWeight;
        private int foreignCountryWeight;
        private int impossibleTravelWeight;
        private int vpnProxyWeight;
        private int oddHourWeight;
        private int failureBurstWeight;
        private int dormantAccountWeight;
        private int nonCompliantDeviceWeight;
        private int watchListWeight;
        private int trustedDeviceCredit;
        private int allowListCredit;
        private int denyListFloorScore;
        private int mediumRiskThreshold;
        private int highRiskThreshold;
        private int criticalRiskThreshold;
        /** 被租户显式覆盖且通过校验的键（阈值用 thresholds.medium 一类点分路径） */
        @Builder.Default
        private Set<String> overridden = new LinkedHashSet<>();
    }

    /** PUT /weights 请求体：出现的键即覆盖，null/缺失即沿用部署默认；{} 为全部恢复默认。 */
    @Data
    public static class WeightsUpdateRequest {
        private Integer newDevice;
        private Integer newIp;
        private Integer foreignCountry;
        private Integer impossibleTravel;
        private Integer vpnProxy;
        private Integer oddHour;
        private Integer failureBurst;
        private Integer dormantAccount;
        private Integer nonCompliantDevice;
        private Integer watchList;
        /** 可信设备减分，-100..0，负数=降低风险分 */
        private Integer trustedDeviceCredit;
        /** ALLOW 名单减分，-100..0，负数=降低风险分 */
        private Integer allowListCredit;
        /** 命中 DENY 名单时的最低风险分，0..100 */
        private Integer denyListFloorScore;
        private Thresholds thresholds;
        private Boolean enabled;

        @Data
        public static class Thresholds {
            private Integer medium;
            private Integer high;
            private Integer critical;
        }
    }

    // ==================== 读取 ====================

    /** 部署默认（YAML/env），不含任何租户覆盖。 */
    public EffectiveSettings defaults() {
        return EffectiveSettings.builder()
                .enabled(properties.isEnabled())
                .newDeviceWeight(properties.getNewDeviceWeight())
                .newIpWeight(properties.getNewIpWeight())
                .foreignCountryWeight(properties.getForeignCountryWeight())
                .impossibleTravelWeight(properties.getImpossibleTravelWeight())
                .vpnProxyWeight(properties.getVpnProxyWeight())
                .oddHourWeight(properties.getOddHourWeight())
                .failureBurstWeight(properties.getFailureBurstWeight())
                .dormantAccountWeight(properties.getDormantAccountWeight())
                .nonCompliantDeviceWeight(properties.getNonCompliantDeviceWeight())
                .watchListWeight(properties.getWatchListWeight())
                .trustedDeviceCredit(properties.getTrustedDeviceCredit())
                .allowListCredit(properties.getAllowListCredit())
                .denyListFloorScore(properties.getDenyListFloorScore())
                .mediumRiskThreshold(properties.getMediumRiskThreshold())
                .highRiskThreshold(properties.getHighRiskThreshold())
                .criticalRiskThreshold(properties.getCriticalRiskThreshold())
                .overridden(new LinkedHashSet<>())
                .build();
    }

    /**
     * 解析某租户的生效设置。任何读取/解析失败都回退部署默认，不向上抛异常：
     * 调用方位于认证链路，此处异常会中断整个租户的登录。
     */
    public EffectiveSettings resolve(Long tenantId) {
        if (tenantId == null) {
            return defaults();
        }
        try {
            String raw = systemConfigService.getString(tenantId, CONFIG_KEY, null);
            return merge(JsonUtils.toMap(raw));
        } catch (Exception e) {
            log.warn("read risk model overrides failed, tenant={}, fallback to defaults: {}",
                    tenantId, e.getMessage());
            return defaults();
        }
    }

    /**
     * 将覆盖文档叠加到部署默认上。逐键校验：类型必须是 JSON 整数且在合法区间，
     * 否则该键回退默认；阈值叠加后必须仍满足 medium &lt; high &lt; critical，
     * 否则三个阈值整体回退（非法顺序会使所有登录静默判为 LOW）。
     */
    private EffectiveSettings merge(Map<String, Object> doc) {
        EffectiveSettings settings = defaults();
        Set<String> overridden = new LinkedHashSet<>();
        if (doc != null && !doc.isEmpty()) {
            for (IntKey intKey : INT_KEYS) {
                Object raw = doc.get(intKey.key());
                Integer value = intInRange(raw, intKey.min(), intKey.max());
                if (value != null) {
                    intKey.setter().accept(settings, value);
                    overridden.add(intKey.key());
                } else if (raw != null) {
                    log.warn("risk override {} invalid ({}), fallback to deployment default",
                            intKey.key(), raw);
                }
            }
            if (doc.get("enabled") instanceof Boolean enabled) {
                settings.setEnabled(enabled);
                overridden.add("enabled");
            } else if (doc.get("enabled") != null) {
                log.warn("risk override enabled invalid ({}), fallback to deployment default",
                        doc.get("enabled"));
            }
            mergeThresholds(doc.get("thresholds"), settings, overridden);
        }
        settings.setOverridden(overridden);
        return settings;
    }

    private void mergeThresholds(Object rawThresholds, EffectiveSettings settings, Set<String> overridden) {
        Map<?, ?> map = rawThresholds instanceof Map<?, ?> m ? m : Map.of();
        Integer medium = intInRange(map.get("medium"), 0, 100);
        Integer high = intInRange(map.get("high"), 0, 100);
        Integer critical = intInRange(map.get("critical"), 0, 100);
        if (medium == null && high == null && critical == null) {
            return;
        }
        int effectiveMedium = medium != null ? medium : properties.getMediumRiskThreshold();
        int effectiveHigh = high != null ? high : properties.getHighRiskThreshold();
        int effectiveCritical = critical != null ? critical : properties.getCriticalRiskThreshold();
        if (!(effectiveMedium < effectiveHigh && effectiveHigh < effectiveCritical)) {
            log.warn("stored risk thresholds violate medium<high<critical ({}<{}<{}), "
                    + "fall back to deployment defaults", effectiveMedium, effectiveHigh, effectiveCritical);
            return;
        }
        if (medium != null) {
            settings.setMediumRiskThreshold(medium);
            overridden.add("thresholds.medium");
        }
        if (high != null) {
            settings.setHighRiskThreshold(high);
            overridden.add("thresholds.high");
        }
        if (critical != null) {
            settings.setCriticalRiskThreshold(critical);
            overridden.add("thresholds.critical");
        }
    }

    /** 仅接受 JSON 整数（Jackson 对 int 范围内的整数字面量返回 Integer）；字符串/布尔/小数/长整型一律视为非法值。 */
    private static Integer intInRange(Object value, int min, int max) {
        if (!(value instanceof Integer i)) {
            return null;
        }
        return i >= min && i <= max ? i : null;
    }

    // ==================== 视图 ====================

    /**
     * GET /weights 的既有响应形状（键与顺序保持不变）：
     * 13 个权重、嵌套 thresholds 与 enabled。控制台既有页面按这些键取值。
     */
    public Map<String, Object> weightsMap(EffectiveSettings settings) {
        Map<String, Object> weights = new LinkedHashMap<>();
        weights.put("newDevice", settings.getNewDeviceWeight());
        weights.put("newIp", settings.getNewIpWeight());
        weights.put("foreignCountry", settings.getForeignCountryWeight());
        weights.put("impossibleTravel", settings.getImpossibleTravelWeight());
        weights.put("vpnProxy", settings.getVpnProxyWeight());
        weights.put("oddHour", settings.getOddHourWeight());
        weights.put("failureBurst", settings.getFailureBurstWeight());
        weights.put("dormantAccount", settings.getDormantAccountWeight());
        weights.put("nonCompliantDevice", settings.getNonCompliantDeviceWeight());
        weights.put("watchList", settings.getWatchListWeight());
        weights.put("trustedDeviceCredit", settings.getTrustedDeviceCredit());
        weights.put("allowListCredit", settings.getAllowListCredit());
        weights.put("denyListFloorScore", settings.getDenyListFloorScore());
        Map<String, Object> thresholds = new LinkedHashMap<>();
        thresholds.put("medium", settings.getMediumRiskThreshold());
        thresholds.put("high", settings.getHighRiskThreshold());
        thresholds.put("critical", settings.getCriticalRiskThreshold());
        weights.put("thresholds", thresholds);
        weights.put("enabled", settings.isEnabled());
        return weights;
    }

    /** 部署默认视图，形状与 weightsMap 相同，供控制台对照租户覆盖值与出厂值。 */
    public Map<String, Object> defaultsMap() {
        return weightsMap(defaults());
    }

    /** 仅包含被显式覆盖且通过校验的键，形状与 weightsMap 相同（缺失的键即未覆盖）。 */
    public Map<String, Object> overridesMap(EffectiveSettings settings) {
        Map<String, Object> all = weightsMap(settings);
        Set<String> overridden = settings.getOverridden();
        Map<String, Object> result = new LinkedHashMap<>();
        for (IntKey intKey : INT_KEYS) {
            if (overridden.contains(intKey.key())) {
                result.put(intKey.key(), all.get(intKey.key()));
            }
        }
        Map<String, Object> thresholds = new LinkedHashMap<>();
        @SuppressWarnings("unchecked")
        Map<String, Object> allThresholds = (Map<String, Object>) all.get("thresholds");
        for (String level : List.of("medium", "high", "critical")) {
            if (overridden.contains("thresholds." + level)) {
                thresholds.put(level, allThresholds.get(level));
            }
        }
        if (!thresholds.isEmpty()) {
            result.put("thresholds", thresholds);
        }
        if (overridden.contains("enabled")) {
            result.put("enabled", settings.isEnabled());
        }
        return result;
    }

    // ==================== 写入 ====================

    /**
     * 校验并保存租户级覆盖（整份替换语义），写审计（旧生效值 → 新生效值），返回保存后的生效设置。
     * 校验不通过抛 BAD_REQUEST，不落库；持久化通过 SystemConfigService，其 save/delete 会立即
     * 清除配置缓存，引擎下一次评分即使用新值。
     */
    public EffectiveSettings update(Long tenantId, WeightsUpdateRequest request) {
        if (tenantId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "缺少租户上下文，无法保存风险评分模型覆盖");
        }
        WeightsUpdateRequest req = request == null ? new WeightsUpdateRequest() : request;
        Map<String, Object> doc = validatedDocument(req);

        EffectiveSettings before = resolve(tenantId);
        Long id = systemConfigService.idOf(tenantId, CONFIG_KEY);
        if (doc.isEmpty()) {
            // 全部恢复默认：删除覆盖行，使读取自然回退部署默认（而非存入一份 "{}"）
            if (id != null) {
                systemConfigService.delete(tenantId, id);
            }
        } else {
            SystemConfigService.SaveRequest save = new SystemConfigService.SaveRequest();
            save.setId(id);
            save.setConfigGroup(CONFIG_GROUP);
            save.setConfigKey(CONFIG_KEY);
            save.setConfigValue(JsonUtils.toJson(doc));
            save.setValueType("JSON");
            save.setDescription(CONFIG_DESCRIPTION);
            systemConfigService.save(tenantId, save);
        }
        EffectiveSettings after = merge(doc);

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("configKey", CONFIG_KEY);
        detail.put("overridden", after.getOverridden());
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.CONFIG)
                .eventType(IdentityEvents.CONFIG_CHANGED)
                .action("risk.weights.update")
                .result(AuditResult.SUCCESS)
                // 评分模型直接决定认证强度，与 MFA 策略改动同级，按 WARN 留痕
                .severity(AuditSeverity.WARN)
                .targetType("RISK_MODEL")
                .targetId(CONFIG_KEY)
                .targetName("风险评分模型")
                .resource("risk-model:" + tenantId)
                .detail(detail)
                .beforeValue(weightsMap(before))
                .afterValue(weightsMap(after))
                .build());
        return after;
    }

    /** 逐键校验请求体并生成覆盖文档：范围/符号不符、阈值顺序不符均直接拒绝。 */
    private Map<String, Object> validatedDocument(WeightsUpdateRequest req) {
        Map<String, Object> doc = new LinkedHashMap<>();
        for (IntKey intKey : INT_KEYS) {
            Integer value = intKey.getter().apply(req);
            if (value == null) {
                continue;
            }
            if (value < intKey.min() || value > intKey.max()) {
                throw new BizException(ErrorCode.BAD_REQUEST, rangeMessage(intKey));
            }
            doc.put(intKey.key(), value);
        }
        WeightsUpdateRequest.Thresholds thresholds = req.getThresholds();
        Integer medium = thresholds == null ? null : thresholds.getMedium();
        Integer high = thresholds == null ? null : thresholds.getHigh();
        Integer critical = thresholds == null ? null : thresholds.getCritical();
        requireThresholdRange(medium, "MEDIUM 阈值");
        requireThresholdRange(high, "HIGH 阈值");
        requireThresholdRange(critical, "CRITICAL 阈值");
        int effectiveMedium = medium != null ? medium : properties.getMediumRiskThreshold();
        int effectiveHigh = high != null ? high : properties.getHighRiskThreshold();
        int effectiveCritical = critical != null ? critical : properties.getCriticalRiskThreshold();
        if (!(effectiveMedium < effectiveHigh && effectiveHigh < effectiveCritical)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "等级阈值必须满足 medium < high < critical，按本次提交生效值将是 "
                            + effectiveMedium + " / " + effectiveHigh + " / " + effectiveCritical);
        }
        Map<String, Object> thresholdDoc = new LinkedHashMap<>();
        if (medium != null) {
            thresholdDoc.put("medium", medium);
        }
        if (high != null) {
            thresholdDoc.put("high", high);
        }
        if (critical != null) {
            thresholdDoc.put("critical", critical);
        }
        if (!thresholdDoc.isEmpty()) {
            doc.put("thresholds", thresholdDoc);
        }
        if (req.getEnabled() != null) {
            doc.put("enabled", req.getEnabled());
        }
        return doc;
    }

    private static void requireThresholdRange(Integer value, String label) {
        if (value != null && (value < 0 || value > 100)) {
            throw new BizException(ErrorCode.BAD_REQUEST, label + "必须在 0 到 100 之间");
        }
    }

    private static String rangeMessage(IntKey intKey) {
        if (intKey.min() < 0) {
            return intKey.label() + "必须为 " + intKey.min() + " 到 " + intKey.max()
                    + " 之间的负值或 0（负数=降低风险分），不允许正数";
        }
        return intKey.label() + "必须在 " + intKey.min() + " 到 " + intKey.max() + " 之间";
    }
}