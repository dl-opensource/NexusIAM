package com.nexusiam.ueba.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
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
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.ueba.dto.AlertRuleQuery;
import com.nexusiam.ueba.dto.AlertRuleSaveRequest;
import com.nexusiam.ueba.entity.AlertRuleEntity;
import com.nexusiam.ueba.mapper.AlertRuleMapper;
import com.nexusiam.ueba.support.UebaConstants;
import com.nexusiam.ueba.support.UebaProperties;
import com.nexusiam.ueba.vo.AlertRuleVO;
import com.nexusiam.ueba.vo.DetectionTypeVO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 告警规则管理。
 *
 * <p>规则的可见性模型与密码策略一致：<b>租户规则 + 平台内置规则</b>同时生效，
 * 租户可以用同 {@code code} 的规则覆盖平台默认（包括把 {@code enabled} 置 0 来停用某项检测），
 * 但平台规则本身对租户只读。这样既保证开箱即用，又不会使租户被平台默认值固定。</p>
 *
 * <p>{@code enabled} 与 {@code status} 在表里是两列且语义重叠，这是历史设计。
 * 本服务把「生效」定义为 {@code enabled = 1 且 status = ACTIVE}，并在保存时让两者保持同步：
 * 只认其中一列时，运维直接改库修改另一列会产生「界面显示启用、检测器不执行」的不一致状态。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AlertRuleService {

    private final AlertRuleMapper ruleMapper;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final UebaProperties properties;

    /** 各检测类型认识的阈值键。写错键名会被明确拒绝——静默忽略等于让规则变成摆设。 */
    private static final Map<String, List<String>> ALLOWED_THRESHOLD_KEYS = Map.ofEntries(
            Map.entry(UebaConstants.DT_BRUTE_FORCE,
                    List.of(UebaConstants.TH_USER_FAILURES, UebaConstants.TH_IP_FAILURES)),
            Map.entry(UebaConstants.DT_IMPOSSIBLE_TRAVEL,
                    List.of(UebaConstants.TH_MIN_DISTANCE_KM)),
            Map.entry(UebaConstants.DT_NEW_GEO,
                    List.of(UebaConstants.TH_MIN_SAMPLES)),
            Map.entry(UebaConstants.DT_NEW_DEVICE,
                    List.of(UebaConstants.TH_MIN_SAMPLES)),
            Map.entry(UebaConstants.DT_ANOMALY_HOUR,
                    List.of(UebaConstants.TH_MIN_SAMPLES)),
            Map.entry(UebaConstants.DT_FREQ_DEVIATION,
                    List.of(UebaConstants.TH_SIGMA, UebaConstants.TH_MIN_SAMPLES)),
            Map.entry(UebaConstants.DT_DORMANT_ACCOUNT,
                    List.of(UebaConstants.TH_DORMANT_DAYS)),
            Map.entry(UebaConstants.DT_PRIVILEGE_ESCALATION,
                    List.of(UebaConstants.TH_SENSITIVE_ROLES, UebaConstants.TH_GRANT_COUNT)),
            Map.entry(UebaConstants.DT_BULK_EXPORT,
                    List.of(UebaConstants.TH_EXPORT_COUNT, UebaConstants.TH_EXPORT_ROWS)),
            Map.entry(UebaConstants.DT_AGENT_ANOMALY,
                    List.of(UebaConstants.TH_AGENT_SIGMA, UebaConstants.TH_MIN_SAMPLES)),
            // 刻意留空：判据（IP 跨网段 + 设备指纹同时变化）由会话模块的 nexusiam.session.hijack-*
            // 决定，UEBA 只把已成立的结论转成告警，不重复判定，因此这里没有任何可调阈值。
            // 显式登记空列表而不是靠 getOrDefault 兜底，是为了让读代码的人分清「故意没有」和「忘了加」。
            Map.entry(UebaConstants.DT_SESSION_HIJACK, List.of()));

    // ============================== 查询 ==============================

    public PageResult<AlertRuleVO> page(long tenantId, AlertRuleQuery query) {
        List<Long> scope = tenantScope(tenantId, !query.isOnlyOwn());
        String keyword = query.getKeyword();
        LambdaQueryWrapper<AlertRuleEntity> wrapper = new LambdaQueryWrapper<AlertRuleEntity>()
                .in(AlertRuleEntity::getTenantId, scope)
                .eq(trimmed(query.getCategory()) != null, AlertRuleEntity::getCategory,
                        upper(query.getCategory()))
                .eq(trimmed(query.getDetectionType()) != null, AlertRuleEntity::getDetectionType,
                        upper(query.getDetectionType()))
                .eq(trimmed(query.getSeverity()) != null, AlertRuleEntity::getSeverity,
                        upper(query.getSeverity()))
                .eq(trimmed(query.getStatus()) != null, AlertRuleEntity::getStatus,
                        upper(query.getStatus()))
                .eq(query.getEnabled() != null, AlertRuleEntity::getEnabled,
                        query.getEnabled() == null ? null : (query.getEnabled() ? 1 : 0))
                .and(keyword != null, w -> w
                        .like(AlertRuleEntity::getCode, keyword).or()
                        .like(AlertRuleEntity::getName, keyword).or()
                        .like(AlertRuleEntity::getDescription, keyword))
                // 平台规则排前面：租户通常先看「默认给我开了什么」，再看自己改了什么
                .orderByAsc(AlertRuleEntity::getTenantId)
                .orderByDesc(AlertRuleEntity::getEnabled)
                .orderByAsc(AlertRuleEntity::getCode);
        Page<AlertRuleEntity> page = ruleMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper);
        List<String> overriddenCodes = overriddenCodes(tenantId);
        return PageResult.of(page.getRecords().stream()
                        .map(entity -> AlertRuleVO.from(entity,
                                isPlatform(entity.getTenantId()) && overriddenCodes.contains(entity.getCode())))
                        .toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    public AlertRuleVO get(long tenantId, Long id) {
        AlertRuleEntity entity = require(tenantId, id);
        return AlertRuleVO.from(entity, isPlatform(entity.getTenantId())
                && overriddenCodes(tenantId).contains(entity.getCode()));
    }

    /**
     * 当前租户实际生效的规则，按检测类型去重（租户规则覆盖同编码的平台规则）。
     *
     * <p>检测器每轮扫描都会调用它，因此这里做的是「一次查全、内存合并」，
     * 而不是每个检测类型查一次库——十个检测类型就是二十次查询，扫描将因数据库往返而严重延迟。</p>
     */
    public List<AlertRuleEntity> effectiveRules(long tenantId) {
        List<AlertRuleEntity> all = ruleMapper.selectList(new LambdaQueryWrapper<AlertRuleEntity>()
                .in(AlertRuleEntity::getTenantId, tenantScope(tenantId, true))
                .eq(AlertRuleEntity::getEnabled, 1)
                .eq(AlertRuleEntity::getStatus, UebaConstants.RULE_STATUS_ACTIVE));
        // 平台规则先入表，租户规则后入表并覆盖同编码项，LinkedHashMap 保证顺序稳定可预期
        Map<String, AlertRuleEntity> byCode = new LinkedHashMap<>();
        for (AlertRuleEntity rule : all) {
            if (isPlatform(rule.getTenantId())) {
                byCode.putIfAbsent(rule.getCode(), rule);
            }
        }
        for (AlertRuleEntity rule : all) {
            if (!isPlatform(rule.getTenantId())) {
                byCode.put(rule.getCode(), rule);
            }
        }
        return new ArrayList<>(byCode.values());
    }

    /**
     * 取某个检测类型当前生效的规则，没有则返回 null。
     *
     * <p>返回 null 是「该检测被租户关掉了或从未配置」的正常表达，
     * 检测器据此直接跳过，而不是用一个硬编码的默认规则去替代租户的显式决定。</p>
     */
    public AlertRuleEntity ruleFor(long tenantId, String detectionType) {
        if (detectionType == null) {
            return null;
        }
        String wanted = detectionType.trim().toUpperCase();
        AlertRuleEntity platformFallback = null;
        for (AlertRuleEntity rule : effectiveRules(tenantId)) {
            if (!wanted.equals(upper(rule.getDetectionType()))) {
                continue;
            }
            if (!isPlatform(rule.getTenantId())) {
                return rule;
            }
            platformFallback = rule;
        }
        return platformFallback;
    }

    /** 检测类型目录，驱动前端的规则配置表单。 */
    public List<DetectionTypeVO> catalog() {
        return List.of(
                DetectionTypeVO.builder()
                        .detectionType(UebaConstants.DT_BRUTE_FORCE)
                        .label(DetectionTypeVO.labelOf(UebaConstants.DT_BRUTE_FORCE))
                        .description("窗口内同一账号或同一来源 IP 的登录失败次数超过阈值即告警")
                        .category(UebaConstants.RULE_CATEGORY_THRESHOLD)
                        .severity(UebaConstants.SEVERITY_HIGH)
                        .windowMinutes(10)
                        .autoAction(UebaConstants.ACTION_REQUIRE_MFA)
                        .baselineRequired(false)
                        .realtime(false)
                        .thresholds(List.of(
                                hint(UebaConstants.TH_USER_FAILURES, "单账号失败次数上限", "INT",
                                        properties.getBruteForceUserThreshold()),
                                hint(UebaConstants.TH_IP_FAILURES, "单 IP 失败次数上限", "INT",
                                        properties.getBruteForceIpThreshold())))
                        .build(),
                DetectionTypeVO.builder()
                        .detectionType(UebaConstants.DT_IMPOSSIBLE_TRAVEL)
                        .label(DetectionTypeVO.labelOf(UebaConstants.DT_IMPOSSIBLE_TRAVEL))
                        .description("相邻两次成功登录的地理距离与时间间隔之比超过民航巡航速度，判定为凭证被盗用")
                        .category(UebaConstants.RULE_CATEGORY_UEBA)
                        .severity(UebaConstants.SEVERITY_CRITICAL)
                        .windowMinutes(60)
                        .autoAction(UebaConstants.ACTION_TERMINATE_SESSION)
                        .baselineRequired(false)
                        .realtime(true)
                        .thresholds(List.of(
                                hint(UebaConstants.TH_MIN_DISTANCE_KM, "最小地理距离(公里)", "DOUBLE",
                                        properties.getImpossibleTravelMinDistanceKm())))
                        .build(),
                DetectionTypeVO.builder()
                        .detectionType(UebaConstants.DT_NEW_GEO)
                        .label(DetectionTypeVO.labelOf(UebaConstants.DT_NEW_GEO))
                        .description("登录地点的国家/地区在该主体的基线里从未出现过")
                        .category(UebaConstants.RULE_CATEGORY_UEBA)
                        .severity(UebaConstants.SEVERITY_MEDIUM)
                        .windowMinutes(60)
                        .autoAction(UebaConstants.ACTION_REQUIRE_MFA)
                        .baselineRequired(true)
                        .realtime(true)
                        .thresholds(List.of(
                                hint(UebaConstants.TH_MIN_SAMPLES, "最少历史样本数", "INT",
                                        properties.getMinSamplesForBaseline())))
                        .build(),
                DetectionTypeVO.builder()
                        .detectionType(UebaConstants.DT_NEW_DEVICE)
                        .label(DetectionTypeVO.labelOf(UebaConstants.DT_NEW_DEVICE))
                        .description("登录设备指纹在该主体的基线里从未出现过")
                        .category(UebaConstants.RULE_CATEGORY_UEBA)
                        .severity(UebaConstants.SEVERITY_LOW)
                        .windowMinutes(60)
                        .autoAction(UebaConstants.ACTION_NONE)
                        .baselineRequired(true)
                        .realtime(true)
                        .thresholds(List.of(
                                hint(UebaConstants.TH_MIN_SAMPLES, "最少历史样本数", "INT",
                                        properties.getMinSamplesForBaseline())))
                        .build(),
                DetectionTypeVO.builder()
                        .detectionType(UebaConstants.DT_ANOMALY_HOUR)
                        .label(DetectionTypeVO.labelOf(UebaConstants.DT_ANOMALY_HOUR))
                        .description("登录时刻落在该主体历史登录时段基线之外")
                        .category(UebaConstants.RULE_CATEGORY_UEBA)
                        .severity(UebaConstants.SEVERITY_MEDIUM)
                        .windowMinutes(60)
                        .autoAction(UebaConstants.ACTION_REQUIRE_MFA)
                        .baselineRequired(true)
                        .realtime(true)
                        .thresholds(List.of(
                                hint(UebaConstants.TH_MIN_SAMPLES, "最少历史样本数", "INT",
                                        properties.getMinSamplesForBaseline())))
                        .build(),
                DetectionTypeVO.builder()
                        .detectionType(UebaConstants.DT_FREQ_DEVIATION)
                        .label(DetectionTypeVO.labelOf(UebaConstants.DT_FREQ_DEVIATION))
                        .description("当日访问次数偏离基线均值超过 N 个标准差（3σ 判据）")
                        .category(UebaConstants.RULE_CATEGORY_UEBA)
                        .severity(UebaConstants.SEVERITY_MEDIUM)
                        .windowMinutes(1440)
                        .autoAction(UebaConstants.ACTION_NONE)
                        .baselineRequired(true)
                        .realtime(false)
                        .thresholds(List.of(
                                hint(UebaConstants.TH_SIGMA, "标准差倍数", "DOUBLE",
                                        properties.getSigmaThreshold()),
                                hint(UebaConstants.TH_MIN_SAMPLES, "最少历史样本数", "INT",
                                        properties.getMinSamplesForBaseline())))
                        .build(),
                DetectionTypeVO.builder()
                        .detectionType(UebaConstants.DT_PRIVILEGE_ESCALATION)
                        .label(DetectionTypeVO.labelOf(UebaConstants.DT_PRIVILEGE_ESCALATION))
                        .description("窗口内发生敏感角色授予，或授权变更条数超过阈值")
                        .category(UebaConstants.RULE_CATEGORY_PATTERN)
                        .severity(UebaConstants.SEVERITY_HIGH)
                        .windowMinutes(1440)
                        .autoAction(UebaConstants.ACTION_NONE)
                        .baselineRequired(false)
                        .realtime(false)
                        .thresholds(List.of(
                                hint(UebaConstants.TH_SENSITIVE_ROLES, "敏感角色编码", "STRING_LIST",
                                        properties.getSensitiveRoleCodes()),
                                hint(UebaConstants.TH_GRANT_COUNT, "授权变更条数上限", "INT",
                                        properties.getPrivilegeGrantCountThreshold())))
                        .build(),
                DetectionTypeVO.builder()
                        .detectionType(UebaConstants.DT_DORMANT_ACCOUNT)
                        .label(DetectionTypeVO.labelOf(UebaConstants.DT_DORMANT_ACCOUNT))
                        .description("静默超过 N 天的账号突然成功登录")
                        .category(UebaConstants.RULE_CATEGORY_PATTERN)
                        .severity(UebaConstants.SEVERITY_MEDIUM)
                        .windowMinutes(1440)
                        .autoAction(UebaConstants.ACTION_NONE)
                        .baselineRequired(false)
                        .realtime(true)
                        .thresholds(List.of(
                                hint(UebaConstants.TH_DORMANT_DAYS, "休眠判定天数", "INT",
                                        properties.getDormantAccountDays())))
                        .build(),
                DetectionTypeVO.builder()
                        .detectionType(UebaConstants.DT_BULK_EXPORT)
                        .label(DetectionTypeVO.labelOf(UebaConstants.DT_BULK_EXPORT))
                        .description("窗口内导出类操作条数超过阈值，或单次导出记录数超过阈值")
                        .category(UebaConstants.RULE_CATEGORY_PATTERN)
                        .severity(UebaConstants.SEVERITY_HIGH)
                        .windowMinutes(1440)
                        .autoAction(UebaConstants.ACTION_NONE)
                        .baselineRequired(false)
                        .realtime(false)
                        .thresholds(List.of(
                                hint(UebaConstants.TH_EXPORT_COUNT, "导出操作条数上限", "INT",
                                        properties.getBulkExportCountThreshold()),
                                hint(UebaConstants.TH_EXPORT_ROWS, "单次导出行数上限", "INT",
                                        properties.getBulkExportRowsThreshold())))
                        .build(),
                DetectionTypeVO.builder()
                        .detectionType(UebaConstants.DT_AGENT_ANOMALY)
                        .label(DetectionTypeVO.labelOf(UebaConstants.DT_AGENT_ANOMALY))
                        .description("Agent 工具调用次数偏离其工具使用基线超过 N 个标准差")
                        .category(UebaConstants.RULE_CATEGORY_UEBA)
                        .severity(UebaConstants.SEVERITY_HIGH)
                        .windowMinutes(60)
                        .autoAction(UebaConstants.ACTION_NONE)
                        .baselineRequired(true)
                        .realtime(false)
                        .thresholds(List.of(
                                hint(UebaConstants.TH_AGENT_SIGMA, "工具调用标准差倍数", "DOUBLE",
                                        properties.getSigmaThreshold()),
                                hint(UebaConstants.TH_MIN_SAMPLES, "最少历史样本数", "INT",
                                        properties.getMinSamplesForBaseline())))
                        .build(),
                DetectionTypeVO.builder()
                        .detectionType(UebaConstants.DT_SESSION_HIJACK)
                        .label(DetectionTypeVO.labelOf(UebaConstants.DT_SESSION_HIJACK))
                        .description("已建立的会话在续期时来源 IP 跨网段且设备指纹同时变化，判定为会话令牌外泄")
                        .category(UebaConstants.RULE_CATEGORY_UEBA)
                        .severity(UebaConstants.SEVERITY_CRITICAL)
                        .windowMinutes(5)
                        .autoAction(UebaConstants.ACTION_TERMINATE_SESSION)
                        .baselineRequired(false)
                        .realtime(true)
                        // thresholds 留空（走 VO 的默认值）：本项没有可调阈值，判据由
                        // nexusiam.session.hijack-* 决定。这里能配的是严重度、通知渠道、
                        // 冷却期与自动处置动作，而不是判定条件。
                        .build());
    }

    /** 某个检测类型认识的阈值键，供保存校验使用。 */
    public List<String> allowedThresholdKeys(String detectionType) {
        return ALLOWED_THRESHOLD_KEYS.getOrDefault(upper(detectionType), List.of());
    }

    // ============================== 变更 ==============================

    @Transactional(rollbackFor = Exception.class)
    public Long create(long tenantId, AlertRuleSaveRequest request, String operator) {
        String code = request.getCode().trim();
        Long exists = ruleMapper.selectCount(new LambdaQueryWrapper<AlertRuleEntity>()
                .eq(AlertRuleEntity::getTenantId, tenantId)
                .eq(AlertRuleEntity::getCode, code));
        if (exists != null && exists > 0) {
            throw new BizException(ErrorCode.CONFLICT, "规则编码已存在：" + code);
        }
        AlertRuleEntity entity = new AlertRuleEntity();
        entity.setTenantId(tenantId);
        entity.setCode(code);
        apply(entity, request);
        entity.setCreatedBy(operator);
        ruleMapper.insert(entity);
        audit(tenantId, "alert_rule.created", entity.getId(), entity.getName(), AuditResult.SUCCESS,
                detailOf(entity, "created"));
        publish(tenantId, "created", entity);
        return entity.getId();
    }

    @Transactional(rollbackFor = Exception.class)
    public void update(long tenantId, Long id, AlertRuleSaveRequest request) {
        AlertRuleEntity entity = requireMutable(tenantId, id);
        String code = request.getCode().trim();
        if (!code.equals(entity.getCode())) {
            Long exists = ruleMapper.selectCount(new LambdaQueryWrapper<AlertRuleEntity>()
                    .eq(AlertRuleEntity::getTenantId, tenantId)
                    .eq(AlertRuleEntity::getCode, code)
                    .ne(AlertRuleEntity::getId, id));
            if (exists != null && exists > 0) {
                throw new BizException(ErrorCode.CONFLICT, "规则编码已存在：" + code);
            }
            entity.setCode(code);
        }
        AlertRuleEntity before = copyOf(entity);
        apply(entity, request);
        ruleMapper.updateById(entity);
        Map<String, Object> detail = detailOf(entity, "updated");
        detail.put("before", snapshot(before));
        audit(tenantId, "alert_rule.updated", id, entity.getName(), AuditResult.SUCCESS, detail);
        publish(tenantId, "updated", entity);
    }

    @Transactional(rollbackFor = Exception.class)
    public void changeEnabled(long tenantId, Long id, boolean enabled) {
        AlertRuleEntity entity = requireMutable(tenantId, id);
        entity.setEnabled(enabled ? 1 : 0);
        entity.setStatus(enabled ? UebaConstants.RULE_STATUS_ACTIVE : UebaConstants.RULE_STATUS_DISABLED);
        ruleMapper.updateById(entity);
        audit(tenantId, enabled ? "alert_rule.enabled" : "alert_rule.disabled", id, entity.getName(),
                AuditResult.SUCCESS, detailOf(entity, enabled ? "enabled" : "disabled"));
        publish(tenantId, enabled ? "enabled" : "disabled", entity);
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(long tenantId, Long id) {
        AlertRuleEntity entity = requireMutable(tenantId, id);
        ruleMapper.deleteById(id);
        audit(tenantId, "alert_rule.deleted", id, entity.getName(), AuditResult.SUCCESS,
                detailOf(entity, "deleted"));
        publish(tenantId, "deleted", entity);
    }

    // ============================== 内部实现 ==============================

    /** 把请求映射到实体，同时完成阈值键校验与 enabled/status 同步。 */
    private void apply(AlertRuleEntity entity, AlertRuleSaveRequest request) {
        entity.setName(request.getName().trim());
        entity.setDescription(request.getDescription());
        entity.setCategory(defaultIfBlank(upper(request.getCategory()), UebaConstants.RULE_CATEGORY_UEBA));
        entity.setDetectionType(upper(request.getDetectionType()));
        entity.setConditionExpr(request.getConditionExpr());
        entity.setThreshold(validateThreshold(entity.getDetectionType(), request.getThreshold()));
        entity.setWindowMinutes(request.getWindowMinutes() == null ? 60 : request.getWindowMinutes());
        entity.setSeverity(defaultIfBlank(upper(request.getSeverity()), UebaConstants.SEVERITY_MEDIUM));
        entity.setChannels(defaultIfBlank(AlertRuleVO.join(request.getChannels()), UebaConstants.CHANNEL_INBOX));
        entity.setNotifyUserIds(AlertRuleVO.joinLongs(request.getNotifyUserIds()));
        entity.setNotifyRoleCodes(AlertRuleVO.join(request.getNotifyRoleCodes()));
        entity.setWebhookId(request.getWebhookId());
        entity.setAutoAction(defaultIfBlank(upper(request.getAutoAction()), UebaConstants.ACTION_NONE));
        entity.setCooldownMinutes(request.getCooldownMinutes() == null ? 60 : request.getCooldownMinutes());
        entity.setAiExplainEnabled(boolFlag(request.getAiExplainEnabled(), true));
        boolean enabled = request.getEnabled() == null || request.getEnabled();
        // status 与 enabled 必须同步，否则会出现「界面显示启用、检测器不执行」的不一致状态：
        // 请求里显式给了 DISABLED 就一律停用，否则由 enabled 决定
        boolean disabled = UebaConstants.RULE_STATUS_DISABLED.equals(upper(request.getStatus())) || !enabled;
        entity.setEnabled(disabled ? 0 : 1);
        entity.setStatus(disabled ? UebaConstants.RULE_STATUS_DISABLED : UebaConstants.RULE_STATUS_ACTIVE);
        // WEBHOOK 渠道允许 webhookId 为空：此时告警走事件总线，由订阅方按 eventType 自行匹配
    }

    /** 校验阈值 JSON 的键是否被该检测类型认识，并把结果序列化落库。 */
    private String validateThreshold(String detectionType, Map<String, Object> threshold) {
        if (threshold == null || threshold.isEmpty()) {
            return null;
        }
        List<String> allowed = allowedThresholdKeys(detectionType);
        List<String> unknown = new ArrayList<>();
        for (String key : threshold.keySet()) {
            if (key == null || key.isBlank()) {
                unknown.add("(空键)");
            } else if (!allowed.contains(key.trim())) {
                unknown.add(key.trim());
            }
        }
        if (!unknown.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "检测类型 " + detectionType + " 不支持阈值键 " + unknown
                            + "，可用键为 " + allowed + "；写错键名会让规则静默失效，因此这里直接拒绝");
        }
        String json = JsonUtils.toJson(threshold);
        if (json == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "阈值无法序列化为 JSON，请检查取值类型");
        }
        return json;
    }

    private AlertRuleEntity require(long tenantId, Long id) {
        if (id == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "规则 ID 不能为空");
        }
        AlertRuleEntity entity = ruleMapper.selectOne(new LambdaQueryWrapper<AlertRuleEntity>()
                .eq(AlertRuleEntity::getId, id)
                .in(AlertRuleEntity::getTenantId, tenantScope(tenantId, true)));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "告警规则不存在：" + id);
        }
        return entity;
    }

    private AlertRuleEntity requireMutable(long tenantId, Long id) {
        AlertRuleEntity entity = require(tenantId, id);
        if (isPlatform(entity.getTenantId())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "平台内置规则不可修改；如需调整，请创建一条同编码（" + entity.getCode() + "）的租户规则来覆盖它");
        }
        return entity;
    }

    private List<String> overriddenCodes(long tenantId) {
        if (tenantId == TenantContext.PLATFORM_TENANT_ID) {
            return List.of();
        }
        List<AlertRuleEntity> own = ruleMapper.selectList(new LambdaQueryWrapper<AlertRuleEntity>()
                .select(AlertRuleEntity::getCode)
                .eq(AlertRuleEntity::getTenantId, tenantId));
        return own.stream().map(AlertRuleEntity::getCode).filter(java.util.Objects::nonNull).toList();
    }

    /** 租户可见范围：本租户 + 平台内置。 */
    private List<Long> tenantScope(long tenantId, boolean includePlatform) {
        if (!includePlatform || tenantId == TenantContext.PLATFORM_TENANT_ID) {
            return List.of(tenantId);
        }
        return List.of(TenantContext.PLATFORM_TENANT_ID, tenantId);
    }

    private boolean isPlatform(Long tenantId) {
        return tenantId != null && tenantId == TenantContext.PLATFORM_TENANT_ID;
    }

    private void audit(long tenantId, String eventType, Long targetId, String targetName,
                       AuditResult result, Map<String, Object> detail) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.SYSTEM)
                .eventType(eventType)
                .action(eventType.substring(eventType.indexOf('.') + 1))
                .result(result)
                .severity(result == AuditResult.SUCCESS ? AuditSeverity.INFO : AuditSeverity.WARN)
                .targetType(UebaConstants.TARGET_TYPE_ALERT_RULE)
                .targetId(targetId == null ? null : String.valueOf(targetId))
                .targetName(targetName)
                .resource(UebaConstants.RESOURCE_ALERT_RULES)
                .occurredAt(LocalDateTime.now())
                .build();
        if (detail != null) {
            detail.forEach(event::addDetail);
        }
        auditService.record(event);
    }

    /**
     * 发布规则变更事件。
     *
     * <p>{@code IdentityEvents} 里没有 {@code alert_rule.*} 常量，因此复用
     * {@link IdentityEvents#CONFIG_CHANGED} 并用载荷里的 {@code resource} 区分，
     * 与身份源模块的做法保持一致，Webhook 订阅方按 {@code eventType + data.resource} 过滤即可。</p>
     */
    private void publish(long tenantId, String action, AlertRuleEntity entity) {
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.CONFIG_CHANGED, tenantId)
                .with("resource", "alert_rule")
                .with("action", action)
                .with("ruleId", entity.getId())
                .with("ruleCode", entity.getCode())
                .with("detectionType", entity.getDetectionType())
                .with("severity", entity.getSeverity())
                .with("enabled", entity.getEnabled()));
    }

    private Map<String, Object> detailOf(AlertRuleEntity entity, String action) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("action", action);
        detail.put("ruleCode", entity.getCode());
        detail.put("detectionType", entity.getDetectionType());
        detail.put("severity", entity.getSeverity());
        detail.put("enabled", entity.getEnabled());
        return detail;
    }

    private Map<String, Object> snapshot(AlertRuleEntity entity) {
        Map<String, Object> snapshot = new LinkedHashMap<>();
        snapshot.put("code", entity.getCode());
        snapshot.put("name", entity.getName());
        snapshot.put("detectionType", entity.getDetectionType());
        snapshot.put("threshold", entity.getThreshold());
        snapshot.put("windowMinutes", entity.getWindowMinutes());
        snapshot.put("severity", entity.getSeverity());
        snapshot.put("channels", entity.getChannels());
        snapshot.put("autoAction", entity.getAutoAction());
        snapshot.put("cooldownMinutes", entity.getCooldownMinutes());
        snapshot.put("enabled", entity.getEnabled());
        snapshot.put("status", entity.getStatus());
        return snapshot;
    }

    private AlertRuleEntity copyOf(AlertRuleEntity source) {
        AlertRuleEntity copy = new AlertRuleEntity();
        copy.setId(source.getId());
        copy.setTenantId(source.getTenantId());
        copy.setCode(source.getCode());
        copy.setName(source.getName());
        copy.setDetectionType(source.getDetectionType());
        copy.setThreshold(source.getThreshold());
        copy.setWindowMinutes(source.getWindowMinutes());
        copy.setSeverity(source.getSeverity());
        copy.setChannels(source.getChannels());
        copy.setAutoAction(source.getAutoAction());
        copy.setCooldownMinutes(source.getCooldownMinutes());
        copy.setEnabled(source.getEnabled());
        copy.setStatus(source.getStatus());
        return copy;
    }

    private DetectionTypeVO.ThresholdHint hint(String key, String label, String type, Object defaultValue) {
        return DetectionTypeVO.ThresholdHint.builder()
                .key(key).label(label).type(type).defaultValue(defaultValue).build();
    }

    private String upper(String value) {
        return value == null || value.isBlank() ? null : value.trim().toUpperCase();
    }

    private String trimmed(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private String defaultIfBlank(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value;
    }

    private Integer boolFlag(Boolean value, boolean defaultValue) {
        return (value == null ? defaultValue : value) ? 1 : 0;
    }
}
