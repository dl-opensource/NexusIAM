package com.nexusiam.policy.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.authz.spi.AuthzRequest;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.TraceContext;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.policy.dsl.DslError;
import com.nexusiam.policy.dsl.DslRenderer;
import com.nexusiam.policy.dsl.PolicyJsonConverter;
import com.nexusiam.policy.dsl.PolicyParser;
import com.nexusiam.policy.dsl.PolicySyntaxException;
import com.nexusiam.policy.dsl.ast.Node;
import com.nexusiam.policy.dsl.ast.PolicyDocument;
import com.nexusiam.policy.dto.AuthzDecisionRequest;
import com.nexusiam.policy.dto.PolicyConvertRequest;
import com.nexusiam.policy.dto.PolicyConvertResult;
import com.nexusiam.policy.dto.PolicyDefinitionJson;
import com.nexusiam.policy.dto.PolicyDiffVO;
import com.nexusiam.policy.dto.PolicyExportBundle;
import com.nexusiam.policy.dto.PolicyImportResult;
import com.nexusiam.policy.dto.PolicyQuery;
import com.nexusiam.policy.dto.PolicySimulateRequest;
import com.nexusiam.policy.dto.PolicySimulateResult;
import com.nexusiam.policy.dto.PolicyUpsertRequest;
import com.nexusiam.policy.dto.PolicyVO;
import com.nexusiam.policy.dto.PolicyValidateRequest;
import com.nexusiam.policy.dto.PolicyValidateResult;
import com.nexusiam.policy.dto.PolicyVersionVO;
import com.nexusiam.policy.engine.CompiledPolicy;
import com.nexusiam.policy.engine.PolicyCache;
import com.nexusiam.policy.engine.PolicyCompiler;
import com.nexusiam.policy.engine.PolicyDecisionResult;
import com.nexusiam.policy.engine.PolicyEngine;
import com.nexusiam.policy.entity.PolicyEntity;
import com.nexusiam.policy.entity.PolicyVersionEntity;
import com.nexusiam.policy.mapper.PolicyMapper;
import com.nexusiam.policy.mapper.PolicyVersionMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 策略生命周期管理：CRUD、版本化、回滚、Diff、校验、试跑、导入导出。
 *
 * <p>存储约定：每条策略同时保存 DSL 正文（definition）与等价的结构化定义
 * （definition_json），二者由 {@link PolicyJsonConverter} 保证互转等价，
 * 因此管理员在可视化编辑器改完能看到等价 DSL，用 DSL 写完也能回填可视化编辑器。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PolicyService {

    private static final int SCOPE_MAX_LENGTH = 255;
    private static final int FACTORS_MAX_LENGTH = 128;

    private final PolicyMapper policyMapper;
    private final PolicyVersionMapper versionMapper;
    private final PolicyCache policyCache;
    private final PolicyEngine policyEngine;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;

    // ============================== 检索 ==============================

    public PageResult<PolicyVO> page(PolicyQuery query) {
        Long tenantId = SecurityUtils.currentTenantId();
        LambdaQueryWrapper<PolicyEntity> wrapper = new LambdaQueryWrapper<>();
        if (query.isIncludePlatform() && tenantId != null && tenantId != 0L) {
            wrapper.in(PolicyEntity::getTenantId, List.of(tenantId, 0L));
        } else {
            wrapper.eq(PolicyEntity::getTenantId, tenantId == null ? 0L : tenantId);
        }
        if (notBlank(query.getCode())) {
            wrapper.eq(PolicyEntity::getCode, query.getCode().trim());
        }
        if (notBlank(query.getName())) {
            wrapper.like(PolicyEntity::getName, query.getName().trim());
        }
        if (notBlank(query.getModel())) {
            wrapper.eq(PolicyEntity::getModel, query.getModel().trim().toUpperCase());
        }
        if (notBlank(query.getDefinitionType())) {
            wrapper.eq(PolicyEntity::getDefinitionType, query.getDefinitionType().trim().toUpperCase());
        }
        if (notBlank(query.getEffectOnMatch())) {
            wrapper.eq(PolicyEntity::getEffectOnMatch, query.getEffectOnMatch().trim().toUpperCase());
        }
        if (query.getEnabled() != null) {
            wrapper.eq(PolicyEntity::getEnabled, query.getEnabled() ? 1 : 0);
        }
        if (query.getDryRun() != null) {
            wrapper.eq(PolicyEntity::getDryRun, query.getDryRun() ? 1 : 0);
        }
        if (query.getSystemBuiltin() != null) {
            wrapper.eq(PolicyEntity::getSystemBuiltin, query.getSystemBuiltin() ? 1 : 0);
        }
        if (notBlank(query.getKeyword())) {
            String like = query.getKeyword();
            wrapper.and(w -> w.like(PolicyEntity::getCode, like)
                    .or().like(PolicyEntity::getName, like)
                    .or().like(PolicyEntity::getDescription, like)
                    .or().like(PolicyEntity::getDefinition, like));
        }
        applySort(wrapper, query);

        Page<PolicyEntity> page = new Page<>(query.getPageNum(), query.getPageSize());
        Page<PolicyEntity> result = policyMapper.selectPage(page, wrapper);
        List<PolicyVO> records = new ArrayList<>(result.getRecords().size());
        for (PolicyEntity entity : result.getRecords()) {
            records.add(toVO(entity));
        }
        return PageResult.of(records, result.getTotal(), query.getPageNum(), query.getPageSize());
    }

    private void applySort(LambdaQueryWrapper<PolicyEntity> wrapper, PolicyQuery query) {
        String sortBy = query.getSortBy();
        boolean asc = query.isAsc();
        if (notBlank(sortBy)) {
            switch (sortBy.trim().toLowerCase()) {
                case "priority" -> wrapper.orderBy(true, asc, PolicyEntity::getPriority);
                case "code" -> wrapper.orderBy(true, asc, PolicyEntity::getCode);
                case "name" -> wrapper.orderBy(true, asc, PolicyEntity::getName);
                case "current_version", "version" -> wrapper.orderBy(true, asc, PolicyEntity::getCurrentVersion);
                case "created_at" -> wrapper.orderBy(true, asc, PolicyEntity::getCreatedAt);
                case "updated_at" -> wrapper.orderBy(true, asc, PolicyEntity::getUpdatedAt);
                default -> wrapper.orderBy(true, asc, PolicyEntity::getPriority);
            }
            return;
        }
        wrapper.orderByAsc(PolicyEntity::getPriority).orderByDesc(PolicyEntity::getUpdatedAt);
    }

    public PolicyVO detail(Long id) {
        return toVO(requireEntity(id, false));
    }

    public PolicyEntity requireEntity(Long id, boolean forWrite) {
        PolicyEntity entity = id == null ? null : policyMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "策略不存在：" + id);
        }
        if (forWrite) {
            SecurityUtils.requireSameTenant(entity.getTenantId());
        } else if (entity.getTenantId() != null && entity.getTenantId() != 0L) {
            SecurityUtils.requireSameTenant(entity.getTenantId());
        }
        return entity;
    }

    // ============================== 写入 ==============================

    @Transactional(rollbackFor = Exception.class)
    public PolicyVO create(PolicyUpsertRequest request, Long tenantIdOverride, boolean builtin) {
        Long tenantId = tenantIdOverride != null ? tenantIdOverride : SecurityUtils.currentTenantId();
        if (tenantId == null) {
            tenantId = 0L;
        }
        if (policyMapper.selectByCode(tenantId, request.getCode().trim()) != null) {
            throw new BizException(ErrorCode.CONFLICT, "策略编码已存在：" + request.getCode());
        }
        Resolved resolved = resolveDefinition(request);

        PolicyEntity entity = new PolicyEntity();
        entity.setTenantId(tenantId);
        entity.setCode(request.getCode().trim());
        entity.setName(request.getName().trim());
        entity.setDescription(request.getDescription());
        entity.setModel(normalizeModel(request.getModel(), resolved.document()));
        entity.setDefinitionType(resolved.definitionType());
        entity.setDefinition(resolved.dsl());
        entity.setDefinitionJson(JsonUtils.toJson(resolved.json()));
        entity.setResourceScope(resolved.resourceScope());
        entity.setActionScope(resolved.actionScope());
        entity.setPriority(resolved.priority());
        entity.setEffectOnMatch(resolved.effect());
        entity.setStepUpFactors(resolved.stepUpFactors());
        entity.setEnabled(Boolean.FALSE.equals(request.getEnabled()) ? 0 : 1);
        entity.setDryRun(Boolean.TRUE.equals(request.getDryRun()) ? 1 : 0);
        entity.setCurrentVersion(1);
        entity.setSystemBuiltin(builtin ? 1 : 0);
        entity.setCreatedBy(SecurityUtils.currentUsername());
        entity.setUpdatedBy(SecurityUtils.currentUsername());
        policyMapper.insert(entity);

        snapshot(entity, null, firstNonBlank(request.getChangeSummary(), "初始版本"));
        policyCache.invalidate(tenantId);

        audit(IdentityEvents.POLICY_CREATED, "CREATE", entity, AuditResult.SUCCESS, null,
                AuditSeverity.INFO, Map.of("version", 1));
        publish(IdentityEvents.POLICY_CREATED, entity);
        return toVO(entity);
    }

    @Transactional(rollbackFor = Exception.class)
    public PolicyVO update(Long id, PolicyUpsertRequest request) {
        PolicyEntity entity = requireEntity(id, true);
        Resolved resolved = resolveDefinition(request);
        String previous = entity.getDefinition();

        if (request.getCode() != null && !request.getCode().trim().equals(entity.getCode())) {
            String newCode = request.getCode().trim();
            PolicyEntity conflict = policyMapper.selectByCode(entity.getTenantId(), newCode);
            if (conflict != null && !conflict.getId().equals(entity.getId())) {
                throw new BizException(ErrorCode.CONFLICT, "策略编码已存在：" + newCode);
            }
            entity.setCode(newCode);
        }
        entity.setName(request.getName().trim());
        entity.setDescription(request.getDescription());
        entity.setModel(normalizeModel(request.getModel(), resolved.document()));
        entity.setDefinitionType(resolved.definitionType());
        entity.setDefinition(resolved.dsl());
        entity.setDefinitionJson(JsonUtils.toJson(resolved.json()));
        entity.setResourceScope(resolved.resourceScope());
        entity.setActionScope(resolved.actionScope());
        entity.setPriority(resolved.priority());
        entity.setEffectOnMatch(resolved.effect());
        entity.setStepUpFactors(resolved.stepUpFactors());
        if (request.getEnabled() != null) {
            entity.setEnabled(request.getEnabled() ? 1 : 0);
        }
        if (request.getDryRun() != null) {
            entity.setDryRun(request.getDryRun() ? 1 : 0);
        }
        entity.setCurrentVersion(entity.getCurrentVersion() == null ? 1 : entity.getCurrentVersion() + 1);
        entity.setUpdatedBy(SecurityUtils.currentUsername());
        policyMapper.updateById(entity);

        LineDiff.Result diff = LineDiff.diff(previous, entity.getDefinition());
        snapshot(entity, previous, firstNonBlank(request.getChangeSummary(), autoSummary(diff)));
        policyCache.invalidate(entity.getTenantId());

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("version", entity.getCurrentVersion());
        detail.put("added", diff.getAdded());
        detail.put("removed", diff.getRemoved());
        audit(IdentityEvents.POLICY_UPDATED, "UPDATE", entity, AuditResult.SUCCESS, null,
                AuditSeverity.INFO, detail);
        publish(IdentityEvents.POLICY_UPDATED, entity);
        return toVO(entity);
    }

    @Transactional(rollbackFor = Exception.class)
    public PolicyVO setEnabled(Long id, boolean enabled, String reason) {
        PolicyEntity entity = requireEntity(id, true);
        entity.setEnabled(enabled ? 1 : 0);
        entity.setUpdatedBy(SecurityUtils.currentUsername());
        policyMapper.updateById(entity);
        policyCache.invalidate(entity.getTenantId());
        audit(enabled ? IdentityEvents.POLICY_PUBLISHED : IdentityEvents.POLICY_UPDATED,
                enabled ? "ENABLE" : "DISABLE", entity, AuditResult.SUCCESS, reason,
                enabled ? AuditSeverity.INFO : AuditSeverity.WARN,
                Map.of("enabled", enabled));
        publish(enabled ? IdentityEvents.POLICY_PUBLISHED : IdentityEvents.POLICY_UPDATED, entity);
        return toVO(entity);
    }

    @Transactional(rollbackFor = Exception.class)
    public PolicyVO setDryRun(Long id, boolean dryRun) {
        PolicyEntity entity = requireEntity(id, true);
        entity.setDryRun(dryRun ? 1 : 0);
        entity.setUpdatedBy(SecurityUtils.currentUsername());
        policyMapper.updateById(entity);
        policyCache.invalidate(entity.getTenantId());
        audit(IdentityEvents.POLICY_UPDATED, dryRun ? "DRY_RUN_ON" : "DRY_RUN_OFF", entity,
                AuditResult.SUCCESS, null, AuditSeverity.INFO, Map.of("dryRun", dryRun));
        publish(IdentityEvents.POLICY_UPDATED, entity);
        return toVO(entity);
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long id) {
        PolicyEntity entity = requireEntity(id, true);
        if (entity.getSystemBuiltin() != null && entity.getSystemBuiltin() == 1) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "系统内置策略不允许删除，可改为停用");
        }
        policyMapper.deleteById(id);
        policyCache.invalidate(entity.getTenantId());
        audit(IdentityEvents.POLICY_UPDATED, "DELETE", entity, AuditResult.SUCCESS, null,
                AuditSeverity.WARN, Map.of("code", entity.getCode()));
        publish(IdentityEvents.POLICY_UPDATED, entity);
    }

    // ============================== 版本 ==============================

    /**
     * 版本列表（倒序）：只返回表格所需的元信息，正文与行级 diff 一律不带。
     *
     * <p>一个被反复调整的策略可累积上百个版本，而每个版本同时存有整份 DSL 正文和最长 60000
     * 字符的 diff（见 {@code snapshot} 的截断上限）。全量返回会使版本面板每次打开传输数 MB，
     * 而列表并不展示正文。查看内容走 {@link #version(Long, Integer)}、比较差异走 {@link #diff}，
     * 两者均按需取单个版本，列表因此只保留元信息。</p>
     */
    public List<PolicyVersionVO> versions(Long policyId) {
        PolicyEntity entity = requireEntity(policyId, false);
        LambdaQueryWrapper<PolicyVersionEntity> wrapper = new LambdaQueryWrapper<>();
        wrapper.eq(PolicyVersionEntity::getPolicyId, entity.getId())
                .orderByDesc(PolicyVersionEntity::getVersion);
        List<PolicyVersionVO> result = new ArrayList<>();
        for (PolicyVersionEntity version : versionMapper.selectList(wrapper)) {
            result.add(toVersionVO(version, entity, false));
        }
        return result;
    }

    public PolicyVersionVO version(Long policyId, Integer version) {
        PolicyEntity entity = requireEntity(policyId, false);
        PolicyVersionEntity found = versionMapper.selectByPolicyAndVersion(entity.getId(), version);
        if (found == null) {
            throw new BizException(ErrorCode.POLICY_VERSION_NOT_FOUND,
                    "策略 " + entity.getCode() + " 不存在版本 v" + version);
        }
        return toVersionVO(found, entity, true);
    }

    public PolicyDiffVO diff(Long policyId, Integer fromVersion, Integer toVersion) {
        PolicyEntity entity = requireEntity(policyId, false);
        String from = bodyOf(entity, fromVersion);
        String to = bodyOf(entity, toVersion);
        LineDiff.Result result = LineDiff.diff(from, to);

        PolicyDiffVO vo = new PolicyDiffVO();
        vo.setPolicyId(entity.getId());
        vo.setPolicyCode(entity.getCode());
        vo.setFromVersion(fromVersion);
        vo.setToVersion(toVersion);
        vo.setDiff(result.getText());
        vo.setAdded(result.getAdded());
        vo.setRemoved(result.getRemoved());
        vo.setChanged(result.isChanged());
        vo.setSummary(result.getSummary());
        vo.setFromDefinition(from);
        vo.setToDefinition(to);
        return vo;
    }

    private String bodyOf(PolicyEntity entity, Integer version) {
        if (version == null) {
            return entity.getDefinition();
        }
        if (version == 0) {
            return "";
        }
        if (entity.getCurrentVersion() != null && entity.getCurrentVersion().equals(version)) {
            return entity.getDefinition();
        }
        PolicyVersionEntity found = versionMapper.selectByPolicyAndVersion(entity.getId(), version);
        if (found == null) {
            throw new BizException(ErrorCode.POLICY_VERSION_NOT_FOUND,
                    "策略 " + entity.getCode() + " 不存在版本 v" + version);
        }
        return found.getDefinition();
    }

    @Transactional(rollbackFor = Exception.class)
    public PolicyVO rollback(Long policyId, Integer targetVersion, String summary) {
        PolicyEntity entity = requireEntity(policyId, true);
        if (targetVersion == null || targetVersion <= 0) {
            throw new BizException(ErrorCode.BAD_REQUEST, "targetVersion 必须是大于 0 的版本号");
        }
        PolicyVersionEntity target = versionMapper.selectByPolicyAndVersion(entity.getId(), targetVersion);
        if (target == null) {
            throw new BizException(ErrorCode.POLICY_VERSION_NOT_FOUND,
                    "策略 " + entity.getCode() + " 不存在版本 v" + targetVersion);
        }
        String previous = entity.getDefinition();
        PolicyUpsertRequest restore = new PolicyUpsertRequest();
        restore.setCode(entity.getCode());
        restore.setName(entity.getName());
        restore.setDescription(entity.getDescription());
        restore.setModel(entity.getModel());
        restore.setDefinitionType(PolicyCompiler.TYPE_DSL);
        restore.setDefinition(target.getDefinition());
        restore.setChangeSummary(firstNonBlank(summary, "回滚至 v" + targetVersion));
        restore.setValidate(true);

        Resolved resolved;
        try {
            resolved = resolveDefinition(restore);
        } catch (BizException e) {
            throw new BizException(ErrorCode.POLICY_PARSE_ERROR,
                    "目标版本 v" + targetVersion + " 的正文已无法解析，回滚中止：" + e.getMessage());
        }

        entity.setDefinitionType(resolved.definitionType());
        entity.setDefinition(resolved.dsl());
        entity.setDefinitionJson(JsonUtils.toJson(resolved.json()));
        entity.setResourceScope(resolved.resourceScope());
        entity.setActionScope(resolved.actionScope());
        entity.setPriority(resolved.priority());
        entity.setEffectOnMatch(resolved.effect());
        entity.setStepUpFactors(resolved.stepUpFactors());
        entity.setCurrentVersion(entity.getCurrentVersion() == null ? 1 : entity.getCurrentVersion() + 1);
        entity.setUpdatedBy(SecurityUtils.currentUsername());
        policyMapper.updateById(entity);

        LineDiff.Result diff = LineDiff.diff(previous, entity.getDefinition());
        snapshot(entity, previous, "回滚自 v" + targetVersion
                + (notBlank(summary) ? "：" + summary : ""));
        policyCache.invalidate(entity.getTenantId());

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("fromVersion", targetVersion);
        detail.put("newVersion", entity.getCurrentVersion());
        detail.put("added", diff.getAdded());
        detail.put("removed", diff.getRemoved());
        audit(IdentityEvents.POLICY_ROLLED_BACK, "ROLLBACK", entity, AuditResult.SUCCESS, null,
                AuditSeverity.WARN, detail);
        publish(IdentityEvents.POLICY_ROLLED_BACK, entity);
        return toVO(entity);
    }

    private void snapshot(PolicyEntity entity, String previousDefinition, String changeSummary) {
        PolicyVersionEntity version = new PolicyVersionEntity();
        version.setTenantId(entity.getTenantId());
        version.setPolicyId(entity.getId());
        version.setVersion(entity.getCurrentVersion() == null ? 1 : entity.getCurrentVersion());
        version.setDefinition(entity.getDefinition());
        version.setDefinitionJson(entity.getDefinitionJson());
        version.setChangeSummary(truncate(changeSummary, 512));
        version.setDiff(previousDefinition == null
                ? "初始版本"
                : truncate(LineDiff.diff(previousDefinition, entity.getDefinition()).getText(), 60000));
        version.setPublished(1);
        version.setCreatedBy(SecurityUtils.currentUsername());
        version.setCreatedAt(LocalDateTime.now());
        versionMapper.insert(version);
    }

    private String autoSummary(LineDiff.Result diff) {
        if (!diff.isChanged()) {
            return "内容无变化，仅元数据更新";
        }
        if (diff.getSummary().isEmpty()) {
            return "新增 " + diff.getAdded() + " 行，删除 " + diff.getRemoved() + " 行";
        }
        return truncate(String.join("；", diff.getSummary()), 512);
    }

    // ============================== 校验 / 转换 / 试跑 ==============================

    public PolicyValidateResult validate(PolicyValidateRequest request) {
        String type = PolicyCompiler.TYPE_JSON.equalsIgnoreCase(request.getDefinitionType())
                ? PolicyCompiler.TYPE_JSON : PolicyCompiler.TYPE_DSL;
        try {
            if (request.isExpressionOnly()) {
                PolicyParser.parseExpression(request.getDefinition().trim());
                return PolicyValidateResult.success(request.getDefinition().trim(), null, 1);
            }
            if (PolicyCompiler.TYPE_JSON.equals(type)) {
                PolicyDefinitionJson json = JsonUtils.parse(request.getDefinition(), PolicyDefinitionJson.class);
                if (json == null) {
                    return PolicyValidateResult.failure(List.of(
                            DslError.error(1, 1, "definition 不是合法的结构化策略 JSON")));
                }
                PolicyDocument doc = PolicyJsonConverter.toDocument(json);
                String dsl = DslRenderer.renderDocument(doc);
                PolicyDocument roundTrip = PolicyParser.parse(dsl);
                return PolicyValidateResult.success(dsl, PolicyJsonConverter.fromDocument(roundTrip),
                        roundTrip.getWhenClauses().size());
            }
            List<PolicyDocument> documents = PolicyParser.parseProgram(request.getDefinition());
            PolicyDocument doc = documents.get(0);
            PolicyDefinitionJson json = PolicyJsonConverter.fromDocument(doc);
            return PolicyValidateResult.success(DslRenderer.renderDocument(doc), json,
                    doc.getWhenClauses().size());
        } catch (PolicySyntaxException e) {
            return PolicyValidateResult.failure(e.getErrors());
        } catch (BizException e) {
            return PolicyValidateResult.failure(List.of(DslError.error(1, 1, e.getMessage())));
        } catch (Exception e) {
            return PolicyValidateResult.failure(List.of(DslError.error(1, 1, "校验失败：" + e.getMessage())));
        }
    }

    public PolicyConvertResult convert(PolicyConvertRequest request) {
        PolicyConvertResult result = new PolicyConvertResult();
        boolean toJson = !PolicyCompiler.TYPE_JSON.equalsIgnoreCase(request.getDefinitionType());
        result.setDirection(toJson ? "DSL_TO_JSON" : "JSON_TO_DSL");
        try {
            if (toJson) {
                PolicyDocument doc = PolicyParser.parse(request.getDefinition());
                result.setJson(PolicyJsonConverter.fromDocument(doc));
                result.setDsl(DslRenderer.renderDocument(doc));
            } else {
                PolicyDefinitionJson json = JsonUtils.parse(request.getDefinition(), PolicyDefinitionJson.class);
                if (json == null) {
                    throw new PolicySyntaxException(DslError.error(1, 1, "不是合法的结构化策略 JSON"));
                }
                result.setDsl(PolicyJsonConverter.toDsl(json));
                result.setJson(PolicyJsonConverter.fromDocument(PolicyJsonConverter.toDocument(json)));
            }
            result.setSuccess(true);
        } catch (PolicySyntaxException e) {
            result.setSuccess(false);
            for (DslError error : e.getErrors()) {
                PolicyValidateResult.ErrorItem item = new PolicyValidateResult.ErrorItem();
                item.setLine(error.line());
                item.setColumn(error.column());
                item.setMessage(error.message());
                item.setSeverity(error.severity());
                result.getErrors().add(item);
            }
        } catch (Exception e) {
            result.setSuccess(false);
            PolicyValidateResult.ErrorItem item = new PolicyValidateResult.ErrorItem();
            item.setLine(1);
            item.setColumn(1);
            item.setMessage("转换失败：" + e.getMessage());
            item.setSeverity(DslError.SEVERITY_ERROR);
            result.getErrors().add(item);
        }
        return result;
    }

    public PolicySimulateResult simulate(PolicySimulateRequest request) {
        Long tenantId = SecurityUtils.currentTenantId();
        AuthzRequest authzRequest = request.toAuthzRequest(tenantId, TraceContext.currentTraceId());
        authzRequest.setDryRun(true);

        List<CompiledPolicy> candidates = null;
        if (notBlank(request.getDraftDefinition())) {
            CompiledPolicy draft = policyEngine.compileDraft(request.getDraftDefinition(),
                    request.getDraftDefinitionType(), request.getPolicyCode());
            if (!draft.valid()) {
                throw new BizException(ErrorCode.POLICY_PARSE_ERROR, draft.compileError());
            }
            candidates = List.of(draft);
        } else if (notBlank(request.getPolicyCode())) {
            PolicyEntity entity = policyMapper.selectByCode(tenantId, request.getPolicyCode().trim());
            if (entity == null) {
                entity = policyMapper.selectByCode(0L, request.getPolicyCode().trim());
            }
            if (entity == null) {
                throw new BizException(ErrorCode.NOT_FOUND, "策略不存在：" + request.getPolicyCode());
            }
            candidates = List.of(PolicyCompiler.compile(entity));
        }

        PolicyDecisionResult result = policyEngine.simulate(authzRequest, candidates,
                request.isIncludeDryRun(), request.isIncludeVariables());
        return toSimulateResult(result);
    }

    public PolicySimulateResult simulateRaw(AuthzDecisionRequest request) {
        Long tenantId = SecurityUtils.currentTenantId();
        AuthzRequest authzRequest = request.toAuthzRequest(tenantId, TraceContext.currentTraceId());
        authzRequest.setDryRun(true);
        return toSimulateResult(policyEngine.simulate(authzRequest, null, true, false));
    }

    private PolicySimulateResult toSimulateResult(PolicyDecisionResult result) {
        PolicySimulateResult vo = new PolicySimulateResult();
        vo.setEffect(result.effect().name());
        vo.setAllowed(result.decision().isAllowed());
        vo.setStepUpFactors(result.decision().getStepUpFactors());
        vo.setMatchedPolicyId(result.decision().getMatchedPolicyId());
        vo.setMatchedPolicyCode(result.decision().getMatchedPolicyCode());
        vo.setMatchedPolicyVersion(result.decision().getMatchedPolicyVersion());
        vo.setReason(result.decision().getReason());
        vo.setEvaluationPath(result.decision().getEvaluationPath());
        vo.setTraces(result.traces());
        vo.setCandidateCount(result.candidateCount());
        vo.setMatchedCount(result.matchedCount());
        vo.setRiskScore(result.decision().getRiskScore());
        vo.setDurationMs(result.decision().getDurationMs());
        vo.setVariables(result.variables());
        return vo;
    }

    // ============================== 导入导出 ==============================

    public PolicyExportBundle export(List<Long> ids, PolicyQuery filter) {
        Long tenantId = SecurityUtils.currentTenantId();
        List<PolicyEntity> entities;
        if (ids != null && !ids.isEmpty()) {
            entities = new ArrayList<>(policyMapper.selectByIds(ids));
            entities.removeIf(e -> e.getTenantId() != null && e.getTenantId() != 0L
                    && !e.getTenantId().equals(tenantId));
        } else {
            PolicyQuery query = filter == null ? new PolicyQuery() : filter;
            entities = selectForExport(query, tenantId);
        }
        PolicyExportBundle bundle = new PolicyExportBundle();
        bundle.setExportedAt(LocalDateTime.now());
        bundle.setSource(com.nexusiam.common.tenant.TenantContext.tenantCode());
        bundle.setTenantId(tenantId);
        for (PolicyEntity entity : entities) {
            bundle.getPolicies().add(toExportItem(entity));
        }
        bundle.setCount(bundle.getPolicies().size());
        return bundle;
    }

    private List<PolicyEntity> selectForExport(PolicyQuery query, Long tenantId) {
        LambdaQueryWrapper<PolicyEntity> wrapper = new LambdaQueryWrapper<>();
        if (query.isIncludePlatform() && tenantId != null && tenantId != 0L) {
            wrapper.in(PolicyEntity::getTenantId, List.of(tenantId, 0L));
        } else {
            wrapper.eq(PolicyEntity::getTenantId, tenantId == null ? 0L : tenantId);
        }
        if (query.getEnabled() != null) {
            wrapper.eq(PolicyEntity::getEnabled, query.getEnabled() ? 1 : 0);
        }
        if (notBlank(query.getModel())) {
            wrapper.eq(PolicyEntity::getModel, query.getModel().trim().toUpperCase());
        }
        wrapper.orderByAsc(PolicyEntity::getPriority);
        return policyMapper.selectList(wrapper);
    }

    private PolicyExportBundle.Item toExportItem(PolicyEntity entity) {
        PolicyExportBundle.Item item = new PolicyExportBundle.Item();
        item.setCode(entity.getCode());
        item.setName(entity.getName());
        item.setDescription(entity.getDescription());
        item.setModel(entity.getModel());
        item.setDefinitionType(entity.getDefinitionType());
        item.setDefinition(entity.getDefinition());
        item.setDefinitionJson(JsonUtils.parse(entity.getDefinitionJson(), PolicyDefinitionJson.class));
        item.setResourceScope(entity.getResourceScope());
        item.setActionScope(entity.getActionScope());
        item.setPriority(entity.getPriority());
        item.setEffectOnMatch(entity.getEffectOnMatch());
        item.setStepUpFactors(CompiledPolicy.splitColumn(entity.getStepUpFactors()));
        item.setEnabled(entity.getEnabled() != null && entity.getEnabled() == 1);
        item.setDryRun(entity.getDryRun() != null && entity.getDryRun() == 1);
        item.setSystemBuiltin(entity.getSystemBuiltin() != null && entity.getSystemBuiltin() == 1);
        item.setCurrentVersion(entity.getCurrentVersion());
        return item;
    }

    @Transactional(rollbackFor = Exception.class)
    public PolicyImportResult importBundle(PolicyExportBundle bundle, boolean overwrite) {
        if (bundle == null || bundle.getPolicies() == null || bundle.getPolicies().isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "导入包为空");
        }
        Long tenantId = SecurityUtils.currentTenantId();
        PolicyImportResult result = new PolicyImportResult();
        result.setTotal(bundle.getPolicies().size());
        for (PolicyExportBundle.Item item : bundle.getPolicies()) {
            try {
                PolicyEntity existing = policyMapper.selectByCode(tenantId, item.getCode());
                PolicyUpsertRequest request = toUpsertRequest(item);
                if (existing == null) {
                    create(request, tenantId, Boolean.TRUE.equals(item.getSystemBuiltin()));
                    result.setCreated(result.getCreated() + 1);
                    result.getCodes().add(item.getCode());
                } else if (overwrite) {
                    update(existing.getId(), request);
                    result.setUpdated(result.getUpdated() + 1);
                    result.getCodes().add(item.getCode());
                } else {
                    result.setSkipped(result.getSkipped() + 1);
                }
            } catch (Exception e) {
                result.getFailures().add(item.getCode() + "：" + e.getMessage());
                log.warn("import policy {} failed: {}", item.getCode(), e.getMessage());
            }
        }
        policyCache.invalidate(tenantId);
        return result;
    }

    private PolicyUpsertRequest toUpsertRequest(PolicyExportBundle.Item item) {
        PolicyUpsertRequest request = new PolicyUpsertRequest();
        request.setCode(item.getCode());
        request.setName(item.getName());
        request.setDescription(item.getDescription());
        request.setModel(item.getModel());
        request.setDefinitionType(item.getDefinitionType());
        request.setDefinition(item.getDefinition());
        request.setDefinitionJson(item.getDefinitionJson());
        request.setResourceScope(item.getResourceScope());
        request.setActionScope(item.getActionScope());
        request.setPriority(item.getPriority());
        request.setEffectOnMatch(item.getEffectOnMatch());
        request.setStepUpFactors(item.getStepUpFactors());
        request.setEnabled(item.getEnabled());
        request.setDryRun(item.getDryRun());
        request.setChangeSummary("批量导入");
        return request;
    }

    // ============================== 装配与审计 ==============================

    /** 解析请求中的策略正文，产出规范化的 DSL、结构化 JSON 与需要落库的范围列。 */
    private Resolved resolveDefinition(PolicyUpsertRequest request) {
        boolean json = PolicyCompiler.TYPE_JSON.equalsIgnoreCase(request.getDefinitionType());
        PolicyDocument document;
        PolicyDefinitionJson structured;
        String dsl;
        try {
            if (json) {
                structured = request.getDefinitionJson();
                if (structured == null && notBlank(request.getDefinition())) {
                    structured = JsonUtils.parse(request.getDefinition(), PolicyDefinitionJson.class);
                }
                if (structured == null) {
                    throw new BizException(ErrorCode.POLICY_PARSE_ERROR,
                            "definitionType=JSON 时必须提供 definitionJson 或 JSON 格式的 definition");
                }
                if (notBlank(request.getName())) {
                    structured.setName(request.getName().trim());
                }
                if (request.getDescription() != null) {
                    structured.setDescription(request.getDescription());
                }
                document = PolicyJsonConverter.toDocument(structured);
                structured = PolicyJsonConverter.fromDocument(document);
                dsl = DslRenderer.renderDocument(document);
            } else {
                if (!notBlank(request.getDefinition())) {
                    throw new BizException(ErrorCode.POLICY_PARSE_ERROR, "策略正文不能为空");
                }
                dsl = request.getDefinition();
                document = PolicyParser.parse(dsl);
                structured = PolicyJsonConverter.fromDocument(document);
            }
        } catch (PolicySyntaxException e) {
            throw new BizException(ErrorCode.POLICY_PARSE_ERROR, e.getMessage());
        }

        if (!Boolean.FALSE.equals(request.getValidate())) {
            List<String> errors = policyEngine.validatePolicy(dsl, PolicyCompiler.TYPE_DSL);
            if (!errors.isEmpty()) {
                throw new BizException(ErrorCode.POLICY_PARSE_ERROR, String.join("\n", errors));
            }
        }

        String effect = firstNonBlank(request.getEffectOnMatch(), document.getEffect(),
                PolicyDocument.EFFECT_ALLOW).toUpperCase();
        if (!List.of("ALLOW", "DENY", "STEP_UP").contains(effect)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "effectOnMatch 仅支持 ALLOW/DENY/STEP_UP");
        }
        int priority = request.getPriority() != null ? request.getPriority() : document.safePriority();
        List<String> factors = request.getStepUpFactors() != null && !request.getStepUpFactors().isEmpty()
                ? request.getStepUpFactors() : document.getStepUpFactors();
        return new Resolved(json ? PolicyCompiler.TYPE_JSON : PolicyCompiler.TYPE_DSL,
                dsl, structured, document, effect, priority,
                truncate(firstNonBlank(request.getResourceScope(), join(document.getResources())), SCOPE_MAX_LENGTH),
                truncate(firstNonBlank(request.getActionScope(), join(document.getActions())), SCOPE_MAX_LENGTH),
                truncate(join(factors), FACTORS_MAX_LENGTH));
    }

    private record Resolved(String definitionType, String dsl, PolicyDefinitionJson json, PolicyDocument document,
                            String effect, int priority, String resourceScope, String actionScope,
                            String stepUpFactors) {
    }

    private String normalizeModel(String requested, PolicyDocument document) {
        String model = firstNonBlank(requested, inferModel(document)).toUpperCase();
        if (!List.of("ACL", "RBAC", "ABAC", "PBAC").contains(model)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "model 仅支持 ACL/RBAC/ABAC/PBAC");
        }
        return model;
    }

    /** 未显式指定 model 时，按条件里引用的命名空间推断授权模型，便于按模型分类检索。 */
    private String inferModel(PolicyDocument document) {
        if (document == null || !document.hasConditions()) {
            return "PBAC";
        }
        Set<String> paths = new LinkedHashSet<>();
        for (Node clause : document.getWhenClauses()) {
            collectPaths(clause, paths);
        }
        if (paths.stream().anyMatch(p -> p.startsWith("subject.roles")
                || p.startsWith("subject.groups") || p.startsWith("subject.permissions"))) {
            return "RBAC";
        }
        if (paths.stream().anyMatch(p -> p.startsWith("environment.") || p.startsWith("time.")
                || p.startsWith("subject.attributes") || p.startsWith("resource.tags")
                || p.startsWith("resource.sensitivity") || p.startsWith("resource.owner"))) {
            return "ABAC";
        }
        if (paths.stream().anyMatch(p -> p.startsWith("subject.") || p.startsWith("resource."))) {
            return "ACL";
        }
        return "PBAC";
    }

    private void collectPaths(Node node, Set<String> paths) {
        switch (node) {
            case Node.Variable variable -> paths.add(variable.path().toLowerCase());
            case Node.FunctionCall call -> call.args().forEach(arg -> collectPaths(arg, paths));
            case Node.Unary unary -> collectPaths(unary.operand(), paths);
            case Node.Binary binary -> {
                collectPaths(binary.left(), paths);
                collectPaths(binary.right(), paths);
            }
            case Node.Between between -> {
                collectPaths(between.value(), paths);
                collectPaths(between.low(), paths);
                collectPaths(between.high(), paths);
            }
            case Node.ArrayLiteral array -> array.items().forEach(item -> collectPaths(item, paths));
            case Node.Literal ignored -> {
            }
        }
    }

    public PolicyVO toVO(PolicyEntity entity) {
        PolicyVO vo = new PolicyVO();
        vo.setId(entity.getId());
        vo.setTenantId(entity.getTenantId());
        vo.setCode(entity.getCode());
        vo.setName(entity.getName());
        vo.setDescription(entity.getDescription());
        vo.setModel(entity.getModel());
        vo.setDefinitionType(entity.getDefinitionType());
        vo.setDefinition(entity.getDefinition());
        vo.setDefinitionJson(JsonUtils.parse(entity.getDefinitionJson(), PolicyDefinitionJson.class));
        vo.setResourceScope(entity.getResourceScope());
        vo.setActionScope(entity.getActionScope());
        vo.setPriority(entity.getPriority());
        vo.setEffectOnMatch(entity.getEffectOnMatch());
        vo.setStepUpFactors(CompiledPolicy.splitColumn(entity.getStepUpFactors()));
        vo.setEnabled(entity.getEnabled() != null && entity.getEnabled() == 1);
        vo.setDryRun(entity.getDryRun() != null && entity.getDryRun() == 1);
        vo.setCurrentVersion(entity.getCurrentVersion());
        vo.setSystemBuiltin(entity.getSystemBuiltin() != null && entity.getSystemBuiltin() == 1);
        vo.setCreatedAt(entity.getCreatedAt());
        vo.setUpdatedAt(entity.getUpdatedAt());
        vo.setCreatedBy(entity.getCreatedBy());
        vo.setUpdatedBy(entity.getUpdatedBy());

        CompiledPolicy compiled = PolicyCompiler.compile(entity);
        if (compiled.valid()) {
            vo.setCompileStatus("OK");
            vo.setRiskThreshold(compiled.riskThreshold());
            vo.setRiskAction(compiled.riskAction());
        } else {
            vo.setCompileStatus("ERROR");
            vo.setCompileError(compiled.compileError());
        }
        return vo;
    }

    /**
     * @param withBody 是否携带正文与 diff。列表页传 false（见 {@link #versions(Long)}），
     *                 单版本查看与回滚前确认传 true。同时省去每行一次 {@code definitionJson} 的 JSON 解析。
     */
    private PolicyVersionVO toVersionVO(PolicyVersionEntity version, PolicyEntity entity, boolean withBody) {
        PolicyVersionVO vo = new PolicyVersionVO();
        vo.setId(version.getId());
        vo.setPolicyId(version.getPolicyId());
        vo.setPolicyCode(entity == null ? null : entity.getCode());
        vo.setVersion(version.getVersion());
        if (withBody) {
            vo.setDefinition(version.getDefinition());
            vo.setDefinitionJson(JsonUtils.parse(version.getDefinitionJson(), PolicyDefinitionJson.class));
            vo.setDiff(version.getDiff());
        }
        vo.setChangeSummary(version.getChangeSummary());
        vo.setCurrent(entity != null && entity.getCurrentVersion() != null
                && entity.getCurrentVersion().equals(version.getVersion()));
        vo.setPublished(version.getPublished() == null || version.getPublished() == 1);
        vo.setCreatedAt(version.getCreatedAt());
        vo.setCreatedBy(version.getCreatedBy());
        return vo;
    }

    private void audit(String eventType, String action, PolicyEntity entity, AuditResult result,
                       String message, AuditSeverity severity, Map<String, Object> detail) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(entity.getTenantId())
                .category(AuditCategory.POLICY)
                .eventType(eventType)
                .action(action)
                .result(result)
                .severity(severity)
                .targetType("POLICY")
                .targetId(entity.getId() == null ? null : String.valueOf(entity.getId()))
                .targetName(entity.getCode())
                .resource("policy:" + entity.getTenantId() + ":" + entity.getCode())
                .errorMessage(message)
                .detail(detail == null ? new LinkedHashMap<>() : new LinkedHashMap<>(detail))
                .occurredAt(LocalDateTime.now())
                .build();
        event.addDetail("policyName", entity.getName());
        event.addDetail("effectOnMatch", entity.getEffectOnMatch());
        event.addDetail("priority", entity.getPriority());
        auditService.record(event);
    }

    private void publish(String eventType, PolicyEntity entity) {
        IdentityEvent event = IdentityEvent.of(eventType, entity.getTenantId())
                .with("policyId", entity.getId())
                .with("policyCode", entity.getCode())
                .with("policyName", entity.getName())
                .with("effect", entity.getEffectOnMatch())
                .with("priority", entity.getPriority())
                .with("version", entity.getCurrentVersion())
                .with("enabled", entity.getEnabled());
        eventPublisher.publish(event);
    }

    private String join(List<String> values) {
        if (values == null || values.isEmpty()) {
            return null;
        }
        return String.join(",", values);
    }

    private boolean notBlank(String value) {
        return value != null && !value.isBlank();
    }

    private String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }

    private String truncate(String value, int max) {
        if (value == null || value.length() <= max) {
            return value;
        }
        return value.substring(0, max);
    }
}
