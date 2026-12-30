package com.nexusiam.sso.cas.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.service.AppService;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sso.cas.dto.ProtocolBridgeQuery;
import com.nexusiam.sso.cas.dto.ProtocolBridgeSaveRequest;
import com.nexusiam.sso.cas.entity.ProtocolBridgeRecord;
import com.nexusiam.sso.cas.mapper.ProtocolBridgeMapper;
import com.nexusiam.sso.cas.vo.ProtocolBridgeVO;
import com.nexusiam.sso.cas.vo.UpstreamIdpOptionVO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 协议转换网关：管理侧 CRUD 与运行时 claim 改名。
 *
 * <p>运行时语义——下游应用只认一种协议（例如 CAS），身份却来自另一种协议的上游身份源
 * （例如 OIDC）。{@link #mapClaims} 按 {@code claim_mapping} 把上游 claim 改名为下游期望的
 * 属性名。<b>没有匹配到桥接规则时原样返回</b>：透传是安全默认，静默丢属性才是 bug。</p>
 *
 * <p>上游身份源表 nxi_upstream_idp 的 Entity/Mapper 由联邦模块负责，本类刻意用
 * JdbcTemplate 直接读，避免两个模块注册同名 typeAlias 互相踩。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ProtocolBridgeService {

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_DISABLED = "DISABLED";

    private static final Set<String> STATUSES = Set.of(STATUS_ACTIVE, STATUS_DISABLED);
    private static final int PROTOCOL_MAX_LENGTH = 16;

    private static final String IDP_COLUMNS = "id, code, name, type, status";
    private static final String IDP_FIND_SQL =
            "SELECT " + IDP_COLUMNS + " FROM nxi_upstream_idp WHERE tenant_id = ? AND id = ? AND deleted = 0";
    private static final String IDP_LIST_SQL =
            "SELECT " + IDP_COLUMNS + " FROM nxi_upstream_idp WHERE tenant_id = ? AND deleted = 0 "
                    + "ORDER BY sort_no ASC, id ASC";
    private static final String IDP_LIST_BY_IDS_SQL =
            "SELECT " + IDP_COLUMNS + " FROM nxi_upstream_idp WHERE tenant_id = ? AND deleted = 0 AND id IN (%s)";

    private final ProtocolBridgeMapper bridgeMapper;
    private final AppService appService;
    private final AppMapper appMapper;
    private final AuditService auditService;
    private final JdbcTemplate jdbcTemplate;

    // ============================== 查询 ==============================

    public PageResult<ProtocolBridgeVO> page(ProtocolBridgeQuery query) {
        ProtocolBridgeQuery condition = query == null ? new ProtocolBridgeQuery() : query;
        long tenantId = resolveTenantScope(condition.getTenantId());
        String keyword = condition.getKeyword();
        LambdaQueryWrapper<ProtocolBridgeRecord> wrapper = new LambdaQueryWrapper<ProtocolBridgeRecord>()
                .eq(ProtocolBridgeRecord::getTenantId, tenantId)
                .eq(condition.getAppId() != null, ProtocolBridgeRecord::getAppId, condition.getAppId())
                .eq(condition.getUpstreamIdpId() != null,
                        ProtocolBridgeRecord::getUpstreamIdpId, condition.getUpstreamIdpId())
                .eq(hasText(condition.getDownstreamProtocol()),
                        ProtocolBridgeRecord::getDownstreamProtocol, upper(condition.getDownstreamProtocol()))
                .eq(hasText(condition.getUpstreamProtocol()),
                        ProtocolBridgeRecord::getUpstreamProtocol, upper(condition.getUpstreamProtocol()))
                .eq(hasText(condition.getStatus()), ProtocolBridgeRecord::getStatus, upper(condition.getStatus()))
                .and(keyword != null, w -> w.like(ProtocolBridgeRecord::getName, keyword))
                .orderByDesc(ProtocolBridgeRecord::getId);
        IPage<ProtocolBridgeRecord> page = bridgeMapper.selectPage(
                Page.of(condition.getPageNum(), condition.getPageSize()), wrapper);
        List<ProtocolBridgeVO> records = page.getRecords().stream().map(ProtocolBridgeVO::from).toList();
        enrich(tenantId, records);
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public ProtocolBridgeVO detail(Long id) {
        ProtocolBridgeRecord record = require(id);
        ProtocolBridgeVO vo = ProtocolBridgeVO.from(record);
        enrich(record.getTenantId(), List.of(vo));
        return vo;
    }

    public ProtocolBridgeRecord require(Long id) {
        ProtocolBridgeRecord record = id == null ? null : bridgeMapper.selectById(id);
        if (record == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "协议转换网关规则不存在: " + id);
        }
        SecurityUtils.requireSameTenant(record.getTenantId());
        return record;
    }

    /** 上游身份源下拉数据，供前端配置桥接规则时选择。 */
    public List<UpstreamIdpOptionVO> upstreamOptions() {
        long tenantId = TenantContext.tenantId();
        return jdbcTemplate.query(IDP_LIST_SQL, (rs, rowNum) -> UpstreamIdpOptionVO.builder()
                .id(rs.getLong("id"))
                .code(rs.getString("code"))
                .name(rs.getString("name"))
                .type(rs.getString("type"))
                .status(rs.getString("status"))
                .build(), tenantId);
    }

    public UpstreamIdpOptionVO findUpstreamIdp(long tenantId, Long id) {
        if (id == null) {
            return null;
        }
        List<UpstreamIdpOptionVO> found = jdbcTemplate.query(IDP_FIND_SQL, (rs, rowNum) ->
                UpstreamIdpOptionVO.builder()
                        .id(rs.getLong("id"))
                        .code(rs.getString("code"))
                        .name(rs.getString("name"))
                        .type(rs.getString("type"))
                        .status(rs.getString("status"))
                        .build(), tenantId, id);
        return found.isEmpty() ? null : found.get(0);
    }

    // ============================== 变更 ==============================

    @Transactional(rollbackFor = Exception.class)
    public ProtocolBridgeVO create(ProtocolBridgeSaveRequest request) {
        long tenantId = TenantContext.tenantId();
        AppEntity app = requireApp(request.getAppId());
        UpstreamIdpOptionVO idp = requireUpstreamIdp(tenantId, request.getUpstreamIdpId());
        if (findRule(tenantId, app.getId(), idp.getId()) != null) {
            throw new BizException(ErrorCode.CONFLICT,
                    "该应用与上游身份源之间已存在桥接规则，请直接修改");
        }
        ProtocolBridgeRecord entity = new ProtocolBridgeRecord();
        entity.setTenantId(tenantId);
        entity.setName(request.getName().trim());
        entity.setAppId(app.getId());
        entity.setUpstreamIdpId(idp.getId());
        entity.setDownstreamProtocol(normalizeProtocol(request.getDownstreamProtocol(), "下游协议", "CAS"));
        entity.setUpstreamProtocol(normalizeProtocol(
                hasText(request.getUpstreamProtocol()) ? request.getUpstreamProtocol() : idp.getType(),
                "上游协议", idp.getType()));
        entity.setClaimMapping(serializeClaimMapping(request.getClaimMapping()));
        entity.setStatus(normalizeStatus(request.getStatus(), STATUS_ACTIVE));
        entity.setDeleted(0);
        bridgeMapper.insert(entity);
        ProtocolBridgeRecord saved = bridgeMapper.selectById(entity.getId());
        audit(saved, "protocol_bridge.created", "create", null, ProtocolBridgeVO.from(saved));
        return detail(saved.getId());
    }

    @Transactional(rollbackFor = Exception.class)
    public ProtocolBridgeVO update(Long id, ProtocolBridgeSaveRequest request) {
        ProtocolBridgeRecord existing = require(id);
        long tenantId = existing.getTenantId();
        AppEntity app = requireApp(request.getAppId());
        SecurityUtils.requireSameTenant(app.getTenantId());
        UpstreamIdpOptionVO idp = requireUpstreamIdp(tenantId, request.getUpstreamIdpId());
        ProtocolBridgeRecord duplicate = findRule(tenantId, app.getId(), idp.getId());
        if (duplicate != null && !duplicate.getId().equals(existing.getId())) {
            throw new BizException(ErrorCode.CONFLICT, "该应用与上游身份源之间已存在桥接规则");
        }
        ProtocolBridgeVO before = ProtocolBridgeVO.from(existing);

        existing.setName(request.getName().trim());
        existing.setAppId(app.getId());
        existing.setUpstreamIdpId(idp.getId());
        existing.setDownstreamProtocol(normalizeProtocol(
                request.getDownstreamProtocol(), "下游协议", existing.getDownstreamProtocol()));
        existing.setUpstreamProtocol(normalizeProtocol(
                hasText(request.getUpstreamProtocol()) ? request.getUpstreamProtocol() : idp.getType(),
                "上游协议", existing.getUpstreamProtocol()));
        existing.setClaimMapping(serializeClaimMapping(request.getClaimMapping()));
        existing.setStatus(normalizeStatus(request.getStatus(), existing.getStatus()));
        bridgeMapper.updateById(existing);
        ProtocolBridgeRecord saved = bridgeMapper.selectById(id);
        audit(saved, "protocol_bridge.updated", "update", before, ProtocolBridgeVO.from(saved));
        return detail(id);
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long id) {
        ProtocolBridgeRecord existing = require(id);
        ProtocolBridgeVO before = ProtocolBridgeVO.from(existing);
        bridgeMapper.deleteById(id);
        audit(existing, "protocol_bridge.deleted", "delete", before, null);
    }

    public ProtocolBridgeRecord findRule(long tenantId, Long appId, Long upstreamIdpId) {
        if (appId == null || upstreamIdpId == null) {
            return null;
        }
        return bridgeMapper.selectOne(new LambdaQueryWrapper<ProtocolBridgeRecord>()
                .eq(ProtocolBridgeRecord::getTenantId, tenantId)
                .eq(ProtocolBridgeRecord::getAppId, appId)
                .eq(ProtocolBridgeRecord::getUpstreamIdpId, upstreamIdpId)
                .orderByDesc(ProtocolBridgeRecord::getId)
                .last("LIMIT 1"));
    }

    // ============================== 运行时 claim 改名 ==============================

    /**
     * 按桥接规则把上游 claim 改名为下游期望的属性名。
     *
     * <p>规则缺失、映射为空、或 appId/upstreamIdpId 未知时<b>原样返回入参</b>——
     * 透传是安全默认，静默丢属性会让下游应用拿到不完整的身份。</p>
     *
     * <p>映射写法：{@code {"下游属性名":"上游claim名"}}；
     * 值为数组时按顺序取第一个非空候选；值为对象时支持 {@code source}/{@code sources}/{@code default}。
     * 未出现在映射源里的上游 claim 会原样保留。</p>
     *
     * @param upstreamClaims 上游身份源给出的 claim，null 视为空
     * @return 改名后的属性，永不返回 null
     */
    public Map<String, Object> mapClaims(long tenantId, Long appId, Long upstreamIdpId,
                                         Map<String, Object> upstreamClaims) {
        Map<String, Object> claims = upstreamClaims == null ? Map.of() : upstreamClaims;
        if (appId == null || upstreamIdpId == null) {
            return claims;
        }
        ProtocolBridgeRecord rule = bridgeMapper.selectOne(new LambdaQueryWrapper<ProtocolBridgeRecord>()
                .eq(ProtocolBridgeRecord::getTenantId, tenantId)
                .eq(ProtocolBridgeRecord::getAppId, appId)
                .eq(ProtocolBridgeRecord::getUpstreamIdpId, upstreamIdpId)
                .eq(ProtocolBridgeRecord::getStatus, STATUS_ACTIVE)
                .orderByDesc(ProtocolBridgeRecord::getId)
                .last("LIMIT 1"));
        if (rule == null) {
            return claims;
        }
        return applyMapping(rule, claims);
    }

    /**
     * CAS 属性释放入口：会话里通常没有记录身份究竟来自哪个上游身份源，
     * 因此按 (租户, 下游应用) 找启用中的桥接规则；命中一条就套用，
     * 命中多条时取 downstream_protocol=CAS 的那条，仍无法确定则取最新一条并在日志中说明。
     * 没有规则时原样返回。
     */
    public Map<String, Object> mapClaimsForApp(long tenantId, Long appId, Map<String, Object> upstreamClaims) {
        Map<String, Object> claims = upstreamClaims == null ? Map.of() : upstreamClaims;
        if (appId == null) {
            return claims;
        }
        List<ProtocolBridgeRecord> rules = bridgeMapper.selectList(new LambdaQueryWrapper<ProtocolBridgeRecord>()
                .eq(ProtocolBridgeRecord::getTenantId, tenantId)
                .eq(ProtocolBridgeRecord::getAppId, appId)
                .eq(ProtocolBridgeRecord::getStatus, STATUS_ACTIVE)
                .orderByDesc(ProtocolBridgeRecord::getId));
        if (rules.isEmpty()) {
            return claims;
        }
        ProtocolBridgeRecord chosen = rules.get(0);
        for (ProtocolBridgeRecord candidate : rules) {
            if ("CAS".equalsIgnoreCase(candidate.getDownstreamProtocol())) {
                chosen = candidate;
                break;
            }
        }
        if (rules.size() > 1) {
            log.debug("应用 {} 命中 {} 条启用中的桥接规则，选用 id={}", appId, rules.size(), chosen.getId());
        }
        return applyMapping(chosen, claims);
    }

    /**
     * 本租户启用中的桥接规则会产出的属性名，也就是 {@code claim_mapping} 里的目标名。
     *
     * <p>改名之后的目标名会成为 CAS 属性释放白名单里合法的「源属性名」：
     * {@code mapClaimsForApp} 先把属性表改名，{@code releaseAttributes} 再按白名单取值。
     * 这些名字既不在 {@code CasProtocolService.RELEASABLE_FIELDS} 里，也不是扩展字段键，
     * 所以保存期校验必须把它们算进可用词表，否则一份运行时本来跑得通的配置
     * 会在下一次编辑保存时被拒 —— 而管理员看不出自己哪里写错了。</p>
     */
    public Set<String> bridgedClaimNames(long tenantId) {
        List<ProtocolBridgeRecord> rules = bridgeMapper.selectList(new LambdaQueryWrapper<ProtocolBridgeRecord>()
                .select(ProtocolBridgeRecord::getClaimMapping)
                .eq(ProtocolBridgeRecord::getTenantId, tenantId)
                .eq(ProtocolBridgeRecord::getStatus, STATUS_ACTIVE));
        Set<String> names = new LinkedHashSet<>();
        for (ProtocolBridgeRecord rule : rules) {
            for (String target : JsonUtils.toMap(rule.getClaimMapping()).keySet()) {
                if (hasText(target)) {
                    names.add(target.trim());
                }
            }
        }
        return names;
    }

    private Map<String, Object> applyMapping(ProtocolBridgeRecord rule, Map<String, Object> claims) {
        Map<String, Object> mapping = JsonUtils.toMap(rule.getClaimMapping());
        if (mapping.isEmpty()) {
            return claims;
        }
        Map<String, Object> result = new LinkedHashMap<>();
        Set<String> consumed = new HashSet<>();
        for (Map.Entry<String, Object> entry : mapping.entrySet()) {
            String target = entry.getKey();
            if (!hasText(target)) {
                continue;
            }
            List<String> sources = sourceNames(entry.getValue(), target.trim());
            Object value = null;
            for (String source : sources) {
                consumed.add(source);
                if (claims.containsKey(source) && claims.get(source) != null) {
                    value = claims.get(source);
                    break;
                }
            }
            if (value == null) {
                value = defaultValue(entry.getValue());
            }
            if (value != null) {
                result.put(target.trim(), value);
            }
        }
        // 未被映射消费的上游 claim 原样保留，避免静默丢属性
        for (Map.Entry<String, Object> entry : claims.entrySet()) {
            String key = entry.getKey();
            if (key == null || consumed.contains(key) || result.containsKey(key)) {
                continue;
            }
            if (entry.getValue() != null) {
                result.put(key, entry.getValue());
            }
        }
        return result;
    }

    @SuppressWarnings("unchecked")
    private List<String> sourceNames(Object spec, String fallbackTarget) {
        List<String> names = new ArrayList<>();
        if (spec == null) {
            names.add(fallbackTarget);
            return names;
        }
        if (spec instanceof String s) {
            names.add(s.isBlank() ? fallbackTarget : s.trim());
            return names;
        }
        if (spec instanceof Collection<?> collection) {
            for (Object item : collection) {
                if (item != null && hasText(String.valueOf(item))) {
                    names.add(String.valueOf(item).trim());
                }
            }
            if (names.isEmpty()) {
                names.add(fallbackTarget);
            }
            return names;
        }
        if (spec instanceof Map<?, ?> map) {
            Object source = map.get("source");
            if (source != null && hasText(String.valueOf(source))) {
                names.add(String.valueOf(source).trim());
            }
            Object sources = map.get("sources");
            if (sources instanceof Collection<?> collection) {
                for (Object item : collection) {
                    if (item != null && hasText(String.valueOf(item))) {
                        names.add(String.valueOf(item).trim());
                    }
                }
            }
            if (names.isEmpty()) {
                names.add(fallbackTarget);
            }
            return names;
        }
        names.add(String.valueOf(spec));
        return names;
    }

    private Object defaultValue(Object spec) {
        if (spec instanceof Map<?, ?> map) {
            return map.get("default");
        }
        return null;
    }

    // ============================== 校验与装配 ==============================

    private AppEntity requireApp(Long appId) {
        if (appId == null) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "下游应用不能为空");
        }
        // AppService.require 内部已做存在性与同租户校验
        return appService.require(appId);
    }

    /** 展示用查询：应用被删掉时返回 null，只让名称留空，不影响列表可用性。 */
    private AppEntity findApp(long tenantId, Long appId) {
        if (appId == null) {
            return null;
        }
        return appMapper.selectOne(new LambdaQueryWrapper<AppEntity>()
                .eq(AppEntity::getTenantId, tenantId)
                .eq(AppEntity::getId, appId)
                .last("LIMIT 1"));
    }

    private UpstreamIdpOptionVO requireUpstreamIdp(long tenantId, Long upstreamIdpId) {
        if (upstreamIdpId == null) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "上游身份源不能为空");
        }
        UpstreamIdpOptionVO idp = findUpstreamIdp(tenantId, upstreamIdpId);
        if (idp == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "上游身份源不存在: " + upstreamIdpId);
        }
        return idp;
    }

    private void enrich(long tenantId, List<ProtocolBridgeVO> records) {
        if (records == null || records.isEmpty()) {
            return;
        }
        Set<Long> appIds = new HashSet<>();
        Set<Long> idpIds = new HashSet<>();
        for (ProtocolBridgeVO vo : records) {
            if (vo.getAppId() != null) {
                appIds.add(vo.getAppId());
            }
            if (vo.getUpstreamIdpId() != null) {
                idpIds.add(vo.getUpstreamIdpId());
            }
        }
        Map<Long, AppEntity> apps = new LinkedHashMap<>();
        for (Long appId : appIds) {
            AppEntity app = findApp(tenantId, appId);
            if (app != null) {
                apps.put(appId, app);
            }
        }
        Map<Long, UpstreamIdpOptionVO> idps = new LinkedHashMap<>();
        if (!idpIds.isEmpty()) {
            String placeholders = String.join(",", idpIds.stream().map(x -> "?").toList());
            Object[] args = new Object[idpIds.size() + 1];
            args[0] = tenantId;
            int index = 1;
            for (Long idpId : idpIds) {
                args[index++] = idpId;
            }
            String sql = String.format(IDP_LIST_BY_IDS_SQL, placeholders);
            for (UpstreamIdpOptionVO option : jdbcTemplate.query(sql, (rs, rowNum) -> UpstreamIdpOptionVO.builder()
                    .id(rs.getLong("id"))
                    .code(rs.getString("code"))
                    .name(rs.getString("name"))
                    .type(rs.getString("type"))
                    .status(rs.getString("status"))
                    .build(), args)) {
                idps.put(option.getId(), option);
            }
        }
        for (ProtocolBridgeVO vo : records) {
            AppEntity app = apps.get(vo.getAppId());
            if (app != null) {
                vo.setAppName(app.getName());
                vo.setAppProtocol(app.getProtocol());
            }
            UpstreamIdpOptionVO idp = idps.get(vo.getUpstreamIdpId());
            if (idp != null) {
                vo.setUpstreamIdpCode(idp.getCode());
                vo.setUpstreamIdpName(idp.getName());
            }
        }
    }

    private String normalizeProtocol(String value, String label, String fallback) {
        String normalized = upper(value);
        if (normalized == null) {
            normalized = upper(fallback);
        }
        if (normalized == null) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, label + "不能为空");
        }
        if (normalized.length() > PROTOCOL_MAX_LENGTH) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    label + "长度不能超过 " + PROTOCOL_MAX_LENGTH + " 字符: " + normalized);
        }
        return normalized;
    }

    private String normalizeStatus(String value, String fallback) {
        String normalized = upper(value);
        if (normalized == null) {
            return hasText(fallback) ? fallback : STATUS_ACTIVE;
        }
        if (!STATUSES.contains(normalized)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "状态只能是 ACTIVE / DISABLED，当前为 " + normalized);
        }
        return normalized;
    }

    /** claim_mapping 原样存取，只做形状校验：必须是对象，且键为非空字符串。 */
    private String serializeClaimMapping(Object raw) {
        if (raw == null) {
            return null;
        }
        if (!(raw instanceof Map<?, ?> map)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "claimMapping 必须是 JSON 对象，形如 {\"下游属性名\":\"上游claim名\"}");
        }
        Map<String, Object> normalized = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            if (entry.getKey() == null) {
                continue;
            }
            String target = String.valueOf(entry.getKey()).trim();
            if (target.isEmpty()) {
                continue;
            }
            if (target.length() > 128) {
                throw new BizException(ErrorCode.VALIDATION_FAILED, "claim 映射的目标属性名过长: " + target);
            }
            Object spec = entry.getValue();
            if (spec == null || spec instanceof String || spec instanceof Collection
                    || spec instanceof Map) {
                normalized.put(target, spec);
                continue;
            }
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "claim 映射值只能是字符串、字符串数组或 {source/default} 对象，" + target + " 的值不合法");
        }
        return JsonUtils.toJson(normalized);
    }

    private long resolveTenantScope(Long requested) {
        long current = TenantContext.tenantId();
        if (requested == null || requested == current) {
            return current;
        }
        if (!SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
        return requested;
    }

    private void audit(ProtocolBridgeRecord record, String eventType, String action,
                       Object before, Object after) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(record.getTenantId())
                .category(AuditCategory.CONFIG)
                .eventType(eventType)
                .action(action)
                .result(AuditResult.SUCCESS)
                .severity(AuditSeverity.INFO)
                .actorType("USER")
                .actorId(SecurityUtils.currentUserId() == null ? null : String.valueOf(SecurityUtils.currentUserId()))
                .actorName(SecurityUtils.currentUsername())
                .actorIp(TenantContext.ip())
                .targetType("PROTOCOL_BRIDGE")
                .targetId(String.valueOf(record.getId()))
                .targetName(record.getName())
                .appId(record.getAppId())
                .resource("protocol-bridge")
                .beforeValue(before)
                .afterValue(after)
                .build();
        event.addDetail("upstreamIdpId", record.getUpstreamIdpId());
        event.addDetail("downstreamProtocol", record.getDownstreamProtocol());
        event.addDetail("upstreamProtocol", record.getUpstreamProtocol());
        auditService.record(event);
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String upper(String value) {
        return hasText(value) ? value.trim().toUpperCase(Locale.ROOT) : null;
    }
}
