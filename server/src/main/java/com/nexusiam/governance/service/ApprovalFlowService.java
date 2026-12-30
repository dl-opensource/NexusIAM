package com.nexusiam.governance.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.fasterxml.jackson.core.type.TypeReference;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.governance.dto.ApprovalFlowQuery;
import com.nexusiam.governance.dto.ApprovalFlowSaveRequest;
import com.nexusiam.governance.dto.ApprovalMatchConditions;
import com.nexusiam.governance.dto.ApprovalMatchContext;
import com.nexusiam.governance.dto.ApprovalStep;
import com.nexusiam.governance.dto.AutoApproveRule;
import com.nexusiam.governance.entity.GovApprovalFlowEntity;
import com.nexusiam.governance.mapper.GovApprovalFlowMapper;
import com.nexusiam.governance.mapper.GovApprovalTaskMapper;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.governance.support.GovTenants;
import com.nexusiam.governance.vo.ApprovalFlowVO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

/**
 * 审批流定义的 CRUD 与命中判定。
 *
 * <p>命中判定放在服务层而不是 SQL 里：{@code match_conditions} 是 JSON 列，
 * 用 MySQL 的 JSON 函数写多字段 AND + 通配匹配既难读又用不上索引。
 * 一个租户同一业务类型下的启用流程通常只有个位数，全量取回按 priority 顺序逐条比对更快也更可控。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ApprovalFlowService {

    private static final TypeReference<List<ApprovalStep>> STEP_LIST = new TypeReference<>() {
    };
    private static final TypeReference<List<AutoApproveRule>> RULE_LIST = new TypeReference<>() {
    };

    /** 平台下发流程的报错必须先说清「这条流程对全部租户生效」，否则管理员只看到一句「不属于本租户」。 */
    private static final String PLATFORM_SCOPE = "本流程由平台下发、对全部租户生效，节点中不能指定单一租户的";

    private final GovApprovalFlowMapper flowMapper;
    private final GovApprovalTaskMapper taskMapper;
    private final GovDirectory directory;

    // ============================== 查询 ==============================

    public PageResult<ApprovalFlowVO> page(Long tenantId, ApprovalFlowQuery query) {
        LambdaQueryWrapper<GovApprovalFlowEntity> wrapper = new LambdaQueryWrapper<GovApprovalFlowEntity>()
                .in(GovApprovalFlowEntity::getTenantId,
                        Boolean.FALSE.equals(query.getIncludePlatform())
                                ? GovTenants.writeScope(tenantId) : GovTenants.readScope(tenantId))
                .eq(notBlank(query.getBusinessType()), GovApprovalFlowEntity::getBusinessType,
                        upper(query.getBusinessType()))
                .eq(notBlank(query.getStatus()), GovApprovalFlowEntity::getStatus, upper(query.getStatus()))
                .eq(notBlank(query.getTimeoutAction()), GovApprovalFlowEntity::getTimeoutAction,
                        upper(query.getTimeoutAction()))
                .orderByAsc(GovApprovalFlowEntity::getPriority)
                .orderByDesc(GovApprovalFlowEntity::getId);
        String keyword = query.getKeyword();
        if (keyword != null) {
            wrapper.and(w -> w.like(GovApprovalFlowEntity::getName, keyword)
                    .or().like(GovApprovalFlowEntity::getCode, keyword));
        }
        IPage<GovApprovalFlowEntity> page = flowMapper.selectPage(
                Page.of(query.getPageNum(), query.getPageSize()), wrapper);
        List<ApprovalFlowVO> records = page.getRecords().stream().map(this::toVO).toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public ApprovalFlowVO get(Long tenantId, Long id) {
        return toVO(requireFlow(tenantId, id));
    }

    public GovApprovalFlowEntity requireFlow(Long tenantId, Long id) {
        GovApprovalFlowEntity entity = id == null ? null : flowMapper.selectOne(
                new LambdaQueryWrapper<GovApprovalFlowEntity>()
                        .eq(GovApprovalFlowEntity::getId, id)
                        .in(GovApprovalFlowEntity::getTenantId, GovTenants.readScope(tenantId))
                        .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "审批流不存在: " + id);
        }
        return entity;
    }

    /** 某业务类型下启用中的流程，按优先级升序。 */
    public List<GovApprovalFlowEntity> listActive(Long tenantId, String businessType) {
        return flowMapper.selectActiveByBusinessType(GovTenants.nullToPlatform(tenantId), businessType);
    }

    // ============================== 写入 ==============================

    @Transactional(rollbackFor = Exception.class)
    public Long create(Long tenantId, ApprovalFlowSaveRequest request) {
        String code = request.getCode().trim();
        // 校验与落库共用同一个租户值：两者一旦分别推导，就可能出现「按 A 租户校验、落到 B 租户」，
        // 那时保存期查出来的存在性与租户归属对运行时毫无意义
        long rowTenant = GovTenants.nullToPlatform(tenantId);
        if (flowMapper.selectByCode(rowTenant, code) != null) {
            throw new BizException(ErrorCode.CONFLICT, "审批流编码已存在: " + code);
        }
        List<ApprovalStep> steps = normalizeSteps(request.getSteps());
        validateApprovers(rowTenant, steps);
        GovApprovalFlowEntity entity = GovApprovalFlowEntity.builder()
                .tenantId(rowTenant)
                .code(code)
                .name(request.getName().trim())
                .businessType(upperOr(request.getBusinessType(), GovConstants.BIZ_TEMP_PERMISSION))
                .matchConditions(JsonUtils.toJson(request.getMatchConditions()))
                .steps(JsonUtils.toJson(steps))
                .autoApproveRules(request.getAutoApproveRules() == null || request.getAutoApproveRules().isEmpty()
                        ? null : JsonUtils.toJson(request.getAutoApproveRules()))
                .timeoutMinutes(request.getTimeoutMinutes())
                .timeoutAction(upperOr(request.getTimeoutAction(), GovConstants.TIMEOUT_REJECT))
                .notifyChannels(request.getNotifyChannels())
                .priority(request.getPriority() == null ? 100 : request.getPriority())
                .status(upperOr(request.getStatus(), GovConstants.STATUS_ACTIVE))
                .build();
        flowMapper.insert(entity);
        log.info("审批流已创建 tenant={} code={} id={} steps={}",
                entity.getTenantId(), code, entity.getId(), steps.size());
        return entity.getId();
    }

    @Transactional(rollbackFor = Exception.class)
    public void update(Long tenantId, Long id, ApprovalFlowSaveRequest request) {
        GovApprovalFlowEntity entity = requireOwned(tenantId, id);
        String code = request.getCode().trim();
        if (!code.equals(entity.getCode())) {
            GovApprovalFlowEntity conflict = flowMapper.selectByCode(entity.getTenantId(), code);
            if (conflict != null && !conflict.getId().equals(entity.getId())) {
                throw new BizException(ErrorCode.CONFLICT, "审批流编码已存在: " + code);
            }
            entity.setCode(code);
        }
        List<ApprovalStep> steps = normalizeSteps(request.getSteps());
        // 按流程行自己的租户校验：平台管理员改租户下发的流程时，上下文租户并不是这条流程的租户。
        // 行租户是 0（平台下发）时目录作用域也是 0，而平台租户下没有任何用户/角色/组织行，
        // 那种流程的节点只能引用按工单租户反查的对象，由 validateApprovers 单独校验
        validateApprovers(entity.getTenantId(), steps);
        entity.setName(request.getName().trim());
        entity.setBusinessType(upperOr(request.getBusinessType(), entity.getBusinessType()));
        entity.setMatchConditions(JsonUtils.toJson(request.getMatchConditions()));
        entity.setSteps(JsonUtils.toJson(steps));
        entity.setAutoApproveRules(request.getAutoApproveRules() == null || request.getAutoApproveRules().isEmpty()
                ? null : JsonUtils.toJson(request.getAutoApproveRules()));
        entity.setTimeoutMinutes(request.getTimeoutMinutes());
        entity.setTimeoutAction(upperOr(request.getTimeoutAction(), GovConstants.TIMEOUT_REJECT));
        entity.setNotifyChannels(request.getNotifyChannels());
        entity.setPriority(request.getPriority() == null ? entity.getPriority() : request.getPriority());
        entity.setStatus(upperOr(request.getStatus(), GovConstants.STATUS_ACTIVE));
        flowMapper.updateById(entity);
    }

    @Transactional(rollbackFor = Exception.class)
    public void changeStatus(Long tenantId, Long id, String status) {
        GovApprovalFlowEntity entity = requireOwned(tenantId, id);
        String normalized = upper(status);
        if (!GovConstants.STATUS_ACTIVE.equals(normalized) && !GovConstants.STATUS_DISABLED.equals(normalized)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "审批流状态仅支持 ACTIVE/DISABLED");
        }
        entity.setStatus(normalized);
        flowMapper.updateById(entity);
    }

    /**
     * 删除审批流定义。仍有在途实例时拒绝删除：实例的 {@code flow_id} 会变成悬挂引用，
     * 超时处理与轨迹展示都拿不到节点定义。停用（DISABLED）才是不影响在途单据的正确做法。
     */
    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long id) {
        GovApprovalFlowEntity entity = requireOwned(tenantId, id);
        long running = taskMapper.countRunningByFlow(entity.getId());
        if (running > 0) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "该审批流仍有 " + running + " 个在途实例，请改为停用或等待实例结束");
        }
        flowMapper.deleteById(entity.getId());
    }

    // ============================== 命中判定 ==============================

    /**
     * 按优先级找出第一个命中的启用流程。
     *
     * <p>命中规则：条件字段留空即不限制，多个字段之间是 AND。因此一条完全空条件的流程
     * 会命中该业务类型的所有单据，天然充当兜底流程——把它配成最大的 priority 即可。</p>
     */
    public Optional<GovApprovalFlowEntity> match(Long tenantId, String businessType, ApprovalMatchContext context) {
        for (GovApprovalFlowEntity flow : listActive(tenantId, businessType)) {
            if (matches(conditionsOf(flow), context)) {
                return Optional.of(flow);
            }
        }
        return Optional.empty();
    }

    /** 命中的自动通过规则名；未命中任何规则时返回空。 */
    public Optional<String> matchAutoApprove(GovApprovalFlowEntity flow, ApprovalMatchContext context) {
        List<AutoApproveRule> rules = rulesOf(flow);
        for (AutoApproveRule rule : rules) {
            if (ruleMatches(rule, context)) {
                return Optional.of(rule.getName() == null || rule.getName().isBlank()
                        ? "自动通过规则" : rule.getName());
            }
        }
        return Optional.empty();
    }

    private boolean matches(ApprovalMatchConditions conditions, ApprovalMatchContext context) {
        if (conditions == null || context == null) {
            return true;
        }
        if (!contains(conditions.getRiskLevels(), context.getRiskLevel())) {
            return false;
        }
        if (!contains(conditions.getGrantTypes(), context.getGrantType())) {
            return false;
        }
        if (!contains(conditions.getSubjectTypes(), context.getSubjectType())) {
            return false;
        }
        if (!isEmpty(conditions.getRoleIds())
                && (context.getRoleId() == null || !conditions.getRoleIds().contains(context.getRoleId()))) {
            return false;
        }
        Integer duration = context.getDurationMinutes();
        if (conditions.getMinDurationMinutes() != null
                && (duration == null || duration < conditions.getMinDurationMinutes())) {
            return false;
        }
        if (conditions.getMaxDurationMinutes() != null
                && (duration == null || duration > conditions.getMaxDurationMinutes())) {
            return false;
        }
        return resourceMatches(conditions.getResourcePatterns(), context.getResource());
    }

    private boolean ruleMatches(AutoApproveRule rule, ApprovalMatchContext context) {
        if (rule == null || context == null) {
            return false;
        }
        if (!contains(rule.getRiskLevels(), context.getRiskLevel())) {
            return false;
        }
        if (!contains(rule.getGrantTypes(), context.getGrantType())) {
            return false;
        }
        if (!isEmpty(rule.getRoleIds())
                && (context.getRoleId() == null || !rule.getRoleIds().contains(context.getRoleId()))) {
            return false;
        }
        if (rule.getMaxDurationMinutes() != null
                && (context.getDurationMinutes() == null || context.getDurationMinutes() > rule.getMaxDurationMinutes())) {
            return false;
        }
        if (!Boolean.FALSE.equals(rule.getRequireOnBehalfOf())) {
            // 默认要求代申请：为自己授予权限且自动通过会绕过整个审批环节
            boolean onBehalfOf = context.getApplicantId() != null && context.getSubjectId() != null
                    && !context.getApplicantId().equals(context.getSubjectId());
            if (!onBehalfOf) {
                return false;
            }
        }
        return true;
    }

    /** 资源前缀匹配，支持尾部单个 * 通配。 */
    private static boolean resourceMatches(List<String> patterns, String resource) {
        if (isEmpty(patterns)) {
            return true;
        }
        if (resource == null || resource.isBlank()) {
            return false;
        }
        for (String raw : patterns) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            String pattern = raw.trim();
            if (pattern.endsWith("*")) {
                if (resource.startsWith(pattern.substring(0, pattern.length() - 1))) {
                    return true;
                }
            } else if (pattern.equals(resource)) {
                return true;
            }
        }
        return false;
    }

    private static boolean contains(Collection<String> allowed, String value) {
        if (isEmpty(allowed)) {
            return true;
        }
        if (value == null) {
            return false;
        }
        String upper = value.trim().toUpperCase();
        return allowed.stream().anyMatch(item -> item != null && item.trim().toUpperCase().equals(upper));
    }

    private static boolean isEmpty(Collection<?> collection) {
        return collection == null || collection.isEmpty();
    }

    // ============================== JSON 解析与节点规范化 ==============================

    public List<ApprovalStep> stepsOf(GovApprovalFlowEntity entity) {
        if (entity == null) {
            return List.of();
        }
        List<ApprovalStep> steps = JsonUtils.parse(entity.getSteps(), STEP_LIST);
        return steps == null ? List.of() : steps;
    }

    public ApprovalMatchConditions conditionsOf(GovApprovalFlowEntity entity) {
        return entity == null ? null : JsonUtils.parse(entity.getMatchConditions(), ApprovalMatchConditions.class);
    }

    public List<AutoApproveRule> rulesOf(GovApprovalFlowEntity entity) {
        if (entity == null) {
            return List.of();
        }
        List<AutoApproveRule> rules = JsonUtils.parse(entity.getAutoApproveRules(), RULE_LIST);
        return rules == null ? List.of() : rules;
    }

    /**
     * 校验并重排节点：step 必须从 1 开始连续。
     *
     * <p>不连续会让"下一个节点"的推导失效——引擎是按 {@code currentStep + 1} 前进的，
     * 一旦配置里跳号，实例就会卡在一个不存在的节点上永远等不到超时。</p>
     */
    private List<ApprovalStep> normalizeSteps(List<ApprovalStep> steps) {
        if (steps == null || steps.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "至少配置一个审批节点");
        }
        List<ApprovalStep> normalized = new ArrayList<>(steps.size());
        int index = 1;
        for (ApprovalStep step : steps) {
            if (step == null) {
                throw new BizException(ErrorCode.BAD_REQUEST, "审批节点不能为空");
            }
            if (step.getStep() != null && step.getStep() != index) {
                throw new BizException(ErrorCode.BAD_REQUEST,
                        "审批节点序号必须从 1 开始连续，第 " + index + " 个节点写的是 " + step.getStep());
            }
            step.setStep(index);
            step.setApproverType(upper(step.getApproverType()));
            step.setApproveMode(step.getApproveMode() == null || step.getApproveMode().isBlank()
                    ? GovConstants.MODE_ANY : upper(step.getApproveMode()));
            if (step.getName() == null || step.getName().isBlank()) {
                step.setName("第 " + index + " 级审批");
            }
            normalized.add(step);
            index++;
        }
        return normalized;
    }

    /**
     * 校验每个节点在运行时确实解析得出审批人，且填了的引用与这条流程的作用域自洽。
     *
     * <p>口径与 {@link GovDirectory#resolveApprovers} 完全一致：运行时按 {@code approverType}
     * 分派字段，<b>不是</b>三个字段依次兜底——USER/DELEGATE 只读 {@code approverIds}，
     * ROLE 只读 {@code roleId}（为空才用 {@code roleCode} 反查），ORG_LEADER 只读 {@code orgId}。
     * 校验多要求会拒绝合法配置，少要求则节点在运行时解析成空集合、被引擎标成 SKIPPED 静默跳过，
     * 界面上一句报错都看不到。</p>
     *
     * <p>id 必须回查存在性与租户归属：{@code OrgService#ancestors} / {@code OrgService#findLeader}
     * 都不带 {@code tenant_id}，填一个别的租户的真实组织 id 就能把外租户的负责人拉进本租户的审批链。
     * ROLE 节点的 {@code selectActiveUserIdsOfRole} 已按<b>绑定行</b>的 {@code tenant_id} 过滤，
     * 外租户的角色 id 只会解析出零个审批人、节点被静默跳过，同样要在保存期挡住。
     * 填一个不存在的用户 id 更隐蔽——待办照写，于是没有任何人能在待办列表里看到这张单，
     * 只能等超时按流程配置自动处置。</p>
     *
     * <p>{@code tenant == 0} 是平台下发的流程，走另一套规则，见
     * {@link #requireTenantAgnosticReferences}。</p>
     */
    private void validateApprovers(Long tenantId, List<ApprovalStep> steps) {
        long tenant = GovTenants.nullToPlatform(tenantId);
        boolean platformScoped = tenant == TenantContext.PLATFORM_TENANT_ID;
        for (ApprovalStep step : steps) {
            requireApproverInput(step);
            if (platformScoped) {
                requireTenantAgnosticReferences(step);
            } else {
                requireExistingReferences(tenant, step);
            }
        }
    }

    /**
     * 平台下发的流程（{@code tenant_id = 0}）只能引用「运行时按工单租户反查」的东西。
     *
     * <p>过去这里与租户流程共用一套校验，而校验作用域取的是流程行自己的租户——平台行的租户是 0，
     * 而平台租户下<b>没有任何</b>用户/组织行（引导出来的平台管理员也是一条真实租户的用户行）。
     * 于是平台管理员打开内置的三条流程、挑一个审批人，无论挑谁都报「用户不存在或不属于本租户」，
     * 是 100% 的硬失败。</p>
     *
     * <p>把校验放宽到编辑者自己的租户并不能修好它，只会把硬失败换成一种更安静的失效：
     * {@code approverIds} / {@code roleId} / {@code orgId} 都是某个租户里的自增主键，
     * 而运行时解析审批人拿的是<b>工单</b>的租户——{@code resolveApprovers} 的 USER 分支
     * 对配好的 id 不做任何租户过滤。放宽之后有两种结局，都不可接受：
     * 要么租户 A 的用户 42 被派去审租户 B 的单据（跨租户审批人泄漏），
     * 要么给运行时补上租户过滤，于是这条配置只对编辑者那个租户有效，
     * 其余租户的工单在该节点解析出零个审批人、被引擎按「无人可审」处置——
     * 正是 {@link #requireExistingReferences} 的 javadoc 点名要防的「存下来了但没用上」。</p>
     *
     * <p>能跨租户自洽的只有两种引用：<b>角色编码</b>（{@code roleMembers} 用<b>工单</b>租户反查角色 id，
     * 且 {@code GovTenants.readScope} 让平台级角色对每个租户都可见）与
     * <b>不指定组织的组织负责人</b>（沿<b>申请人</b>自己的组织链上溯）。
     * 平台内置的 FLOW_ONE_LEVEL / FLOW_TWO_LEVEL 用的正是这两种。要指定具体人审批，
     * 就该在本租户下另建一条流程——那里的用户 id 与工单租户永远同源。</p>
     */
    private void requireTenantAgnosticReferences(ApprovalStep step) {
        String type = step.getApproverType();
        if (GovConstants.APPROVER_USER.equals(type) || GovConstants.APPROVER_DELEGATE.equals(type)) {
            throw new BizException(ErrorCode.BAD_REQUEST, atNode(step) + "：" + PLATFORM_SCOPE
                    + "用户 ID。请改用「角色编码」或「组织负责人」节点；"
                    + "确实要指定具体人审批，就在本租户下另建一条审批流。");
        }
        if (GovConstants.APPROVER_ROLE.equals(type)) {
            // requireApproverInput 已保证 roleId 与 roleCode 至少有一个，这里挡掉 roleId 就只剩 roleCode
            if (step.getRoleId() != null) {
                throw new BizException(ErrorCode.BAD_REQUEST, atNode(step) + "：" + PLATFORM_SCOPE
                        + "角色 ID " + step.getRoleId() + "。请改填角色编码：运行时是拿工单所属租户去反查角色的。");
            }
            String roleCode = step.getRoleCode().trim();
            if (!directory.roleCodeExists(TenantContext.PLATFORM_TENANT_ID, roleCode)) {
                throw new BizException(ErrorCode.NOT_FOUND, atNode(step) + "的角色编码 " + roleCode
                        + " 在平台级不存在：平台下发的流程对每个租户都生效，只能引用平台级角色编码，"
                        + "某个租户自建的角色编码在别的租户里反查不出来。");
            }
            return;
        }
        // ORG_LEADER：orgId 留空是「直属主管审批」，运行时沿申请人自己的组织链上溯，天然按租户自洽
        if (step.getOrgId() != null) {
            throw new BizException(ErrorCode.BAD_REQUEST, atNode(step) + "：" + PLATFORM_SCOPE
                    + "组织 ID " + step.getOrgId() + "。留空即可：运行时会沿申请人自己的组织链向上找负责人。");
        }
    }

    /**
     * 节点必须给到运行时真正会读的那个字段。
     *
     * <p>ORG_LEADER 的 {@code orgId} 允许为空：运行时沿申请人的组织链向上找第一个负责人，
     * 「直属主管审批」就是这么配的，平台内置的 FLOW_ONE_LEVEL 也是。</p>
     */
    private void requireApproverInput(ApprovalStep step) {
        String type = step.getApproverType();
        if (GovConstants.APPROVER_USER.equals(type) || GovConstants.APPROVER_DELEGATE.equals(type)) {
            // DELEGATE 同样要求名义审批人：没有名义人就无从替换成受托人，运行时直接返回空集合
            if (GovDirectory.distinct(step.getApproverIds()).isEmpty()) {
                throw new BizException(ErrorCode.BAD_REQUEST,
                        atNode(step) + "的审批人类型是 " + type + "，approverIds 至少要指定一个审批人");
            }
            return;
        }
        if (GovConstants.APPROVER_ROLE.equals(type)) {
            if (step.getRoleId() == null && !notBlank(step.getRoleCode())) {
                throw new BizException(ErrorCode.BAD_REQUEST,
                        atNode(step) + "的审批人类型是 ROLE，roleId 与 roleCode 至少要填一个");
            }
            return;
        }
        if (GovConstants.APPROVER_ORG_LEADER.equals(type)) {
            return;
        }
        // 运行时遇到未知类型只记一条 warn 就返回空集合，节点被静默跳过，所以必须在这里就拦住
        throw new BizException(ErrorCode.BAD_REQUEST, atNode(step) + "的审批人类型非法: " + type);
    }

    /**
     * 填了的 id 一律回查，不局限于本节点类型会读的那个字段。
     *
     * <p>写在别处的引用运行时会被完全忽略，管理员却以为它生效了——那还是「配置存下来了但没用上」，
     * 只不过换成了一种更安静的失效方式。</p>
     */
    private void requireExistingReferences(Long tenantId, ApprovalStep step) {
        for (Long approverId : GovDirectory.distinct(step.getApproverIds())) {
            if (!directory.userExists(tenantId, approverId)) {
                throw new BizException(ErrorCode.USER_NOT_FOUND,
                        atNode(step) + "的 approverIds 中用户 " + approverId + " 不存在或不属于本租户");
            }
        }
        if (step.getRoleId() != null && !directory.roleExists(tenantId, step.getRoleId())) {
            throw new BizException(ErrorCode.NOT_FOUND,
                    atNode(step) + "的 roleId " + step.getRoleId() + " 不存在或不属于本租户");
        }
        if (notBlank(step.getRoleCode()) && !directory.roleCodeExists(tenantId, step.getRoleCode())) {
            throw new BizException(ErrorCode.NOT_FOUND,
                    atNode(step) + "的 roleCode " + step.getRoleCode().trim() + " 不存在或不属于本租户");
        }
        if (step.getOrgId() != null && !directory.orgExists(tenantId, step.getOrgId())) {
            throw new BizException(ErrorCode.ORG_NOT_FOUND,
                    atNode(step) + "的 orgId " + step.getOrgId() + " 不存在或不属于本租户");
        }
    }

    /** 报错必须点名到节点：十几个节点的流程里只说一句「参数有误」，等于让管理员自己逐行去找。 */
    private static String atNode(ApprovalStep step) {
        return "第 " + step.getStep() + " 个节点「" + step.getName() + "」";
    }

    public ApprovalFlowVO toVO(GovApprovalFlowEntity entity) {
        ApprovalFlowVO vo = ApprovalFlowVO.from(entity, conditionsOf(entity), stepsOf(entity), rulesOf(entity));
        if (vo != null) {
            vo.setRunningTasks(taskMapper.countRunningByFlow(entity.getId()));
        }
        return vo;
    }

    // ============================== 内部工具 ==============================

    private GovApprovalFlowEntity requireOwned(Long tenantId, Long id) {
        GovApprovalFlowEntity entity = requireFlow(tenantId, id);
        if (!GovTenants.canMutate(entity.getTenantId(), tenantId)) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN, "该审批流由平台下发，租户不可修改");
        }
        return entity;
    }

    private static boolean notBlank(String value) {
        return value != null && !value.isBlank();
    }

    private static String upper(String value) {
        return value == null ? null : value.trim().toUpperCase();
    }

    private static String upperOr(String value, String fallback) {
        String upper = upper(value);
        return upper == null || upper.isEmpty() ? fallback : upper;
    }
}
