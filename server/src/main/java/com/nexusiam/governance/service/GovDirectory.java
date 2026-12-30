package com.nexusiam.governance.service;

import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.governance.dto.ApprovalStep;
import com.nexusiam.governance.dto.GovDelegateRef;
import com.nexusiam.governance.dto.GovNameRef;
import com.nexusiam.governance.mapper.GovDirectoryMapper;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.governance.support.GovTenants;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

/**
 * 治理模块的目录读取门面：展示名解析、引用存在性校验、审批人解析、审查人解析。
 *
 * <p>集中在这里有两个原因：一是所有解析都要按主体类型分派到不同的表，散落在各服务里会重复；
 * 二是解析结果需要批量取回（一次 IN 查询解决一整页的名字），单个服务里各查各的会退化成 N+1。</p>
 *
 * <p>{@link UserDirectoryPort} 用 {@code ObjectProvider} 惰性获取：身份模块与治理模块之间没有编译期环，
 * 但引导阶段两者都会被 DataBootstrap 触发，惰性获取可以避免初始化顺序带来的意外。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class GovDirectory {

    /** IN 子句的分批大小，避免组织下几万人时拼出超长 SQL。 */
    private static final int IN_BATCH = 800;

    private final GovDirectoryMapper directoryMapper;
    private final OrgService orgService;
    private final RoleService roleService;
    private final ObjectProvider<UserDirectoryPort> userDirectoryPort;

    // ============================== 展示名解析 ==============================

    public Map<Long, String> userNames(Long tenantId, Collection<Long> ids) {
        return namesOf(ids, distinctIds -> directoryMapper.selectUserNames(
                GovTenants.nullToPlatform(tenantId), distinctIds));
    }

    public String userName(Long tenantId, Long id) {
        return id == null ? null : userNames(tenantId, List.of(id)).get(id);
    }

    public Map<Long, String> roleNames(Long tenantId, Collection<Long> ids) {
        return namesOf(ids, distinctIds -> directoryMapper.selectRoleNames(
                GovTenants.nullToPlatform(tenantId), distinctIds));
    }

    public Map<Long, String> permissionNames(Long tenantId, Collection<Long> ids) {
        return namesOf(ids, distinctIds -> directoryMapper.selectPermissionNames(
                GovTenants.nullToPlatform(tenantId), distinctIds));
    }

    public Map<Long, String> orgNames(Collection<Long> ids) {
        return namesOf(ids, directoryMapper::selectOrgNames);
    }

    public Map<Long, String> appNames(Collection<Long> ids) {
        return namesOf(ids, directoryMapper::selectAppNames);
    }

    /**
     * 批量取展示名的统一入口。
     *
     * <p>id 集合为空时必须在这里就返回，不能把空集合交给 mapper：那些 {@code @Select} 用
     * {@code <foreach open="(" close=")">} 拼 IN 子句且没有 {@code <if>} 包裹，空集合会渲染出
     * {@code IN ()}，MySQL 直接返回 1064。调用方按业务条件筛出的 id 集合本来就可能为空
     * （例如临时权限工单按授权类型只填 roleId 或只填 permissionId，另一个必然为空），
     * 因此这道守卫属于本类的契约，不依赖每个调用方各自判空。</p>
     *
     * <p>空表必须是 {@link Collections#emptyMap()}，不能是 {@code Map.of()}：后者是
     * {@code ImmutableCollections$MapN}，{@code size == 0} 时 {@code get(o)} 先
     * {@code Objects.requireNonNull(o)} 再返回 null，也就是 <b>{@code Map.of().get(null)} 抛 NPE</b>
     * （{@code Map.of(k,v)} 走 {@code o.equals(k0)}，同样抛）。而调用方持有的 id 正是 null
     * （ROLE 型工单的 permissionId、PERMISSION 型工单的 roleId），一次
     * {@code GET /api/v1/temp-permissions/my} 即整页 500。
     * 用于保护调用方的守卫不得在调用方合法持有的 null 上抛异常。
     * 与 {@link #toNameMap} 的空分支保持一致：那个方法本来就返回 {@code Collections.emptyMap()}。</p>
     */
    private Map<Long, String> namesOf(Collection<Long> ids, Function<Set<Long>, List<GovNameRef>> query) {
        Set<Long> distinctIds = distinct(ids);
        if (distinctIds.isEmpty()) {
            return Collections.emptyMap();
        }
        return toNameMap(query.apply(distinctIds));
    }

    /** 按主体类型分派到对应的名称表，未知类型返回空表而不是抛错：展示名缺失不该中断业务。 */
    public Map<Long, String> subjectNames(Long tenantId, String subjectType, Collection<Long> ids) {
        Set<Long> distinctIds = distinct(ids);
        // 与 namesOf 同一条契约：本类返回的空表一律容忍 null 键，三条空分支口径必须一致，
        // 否则调用方无法判断该空表由哪条分支返回、能不能用 null 键去 get
        if (distinctIds.isEmpty() || subjectType == null) {
            return Collections.emptyMap();
        }
        List<GovNameRef> refs = switch (subjectType.toUpperCase()) {
            case SubjectTypes.USER -> directoryMapper.selectUserNames(
                    GovTenants.nullToPlatform(tenantId), distinctIds);
            case SubjectTypes.GROUP -> directoryMapper.selectGroupNames(distinctIds);
            case SubjectTypes.ORG -> directoryMapper.selectOrgNames(distinctIds);
            case SubjectTypes.SERVICE_ACCOUNT -> directoryMapper.selectServiceAccountNames(distinctIds);
            case SubjectTypes.AGENT -> directoryMapper.selectAgentNames(distinctIds);
            default -> List.<GovNameRef>of();
        };
        return toNameMap(refs);
    }

    public String subjectName(Long tenantId, String subjectType, Long subjectId) {
        if (subjectId == null) {
            return null;
        }
        String name = subjectNames(tenantId, subjectType, List.of(subjectId)).get(subjectId);
        return name == null ? subjectType + ":" + subjectId : name;
    }

    // ============================== 存在性校验 ==============================

    /**
     * 用户是否存在（含平台级用户）。转办/加签的目标必须是真实用户，否则待办会分配给不存在的用户。
     *
     * <p>口径必须与本类的 {@link #userNames} 和同类方法 {@link #roleExists} / {@link #roleCodeExists}
     * 一致，都是 {@code tenant_id IN (0, 本租户)}：名字可渲染的用户，存在性校验必须通过。
     * 反过来（校验严、渲染宽）会使管理员在界面上看到该用户、却无法保存这条配置。</p>
     *
     * <p>刻意不走 {@code UserDirectoryPort#findById}：那条查询是严格的 {@code (id, tenant_id)} 等值，
     * 会把平台级用户判为不存在，与本方法的 javadoc 直接矛盾。</p>
     */
    public boolean userExists(Long tenantId, Long userId) {
        if (userId == null) {
            return false;
        }
        return !directoryMapper.selectUserNames(GovTenants.nullToPlatform(tenantId), List.of(userId)).isEmpty();
    }

    /**
     * 角色是否存在（含平台下发的内置角色）。
     *
     * <p>读范围是 {@code tenant_id IN (0, 本租户)}，「查得到」不等于「本租户拥有」，
     * 别的租户的真实角色 id 在这里一律判不存在。运行时 {@code selectActiveUserIdsOfRole}
     * 已按<b>绑定行</b>的 {@code tenant_id} 过滤，外租户角色即使被存下来也解析不出审批人
     * （节点按「无人可审」处置），所以归属校验仍然只能在保存期做。</p>
     */
    public boolean roleExists(Long tenantId, Long roleId) {
        return roleId != null
                && !roleService.rolesByIds(GovTenants.nullToPlatform(tenantId), List.of(roleId)).isEmpty();
    }

    /** 角色编码能否在本租户反查出角色：ROLE 型节点允许只填编码，运行时正是靠它换取角色 id。 */
    public boolean roleCodeExists(Long tenantId, String roleCode) {
        return roleCode != null && !roleCode.isBlank()
                && roleService.findRoleId(GovTenants.nullToPlatform(tenantId), roleCode.trim()).isPresent();
    }

    /**
     * 组织是否存在于本租户。
     *
     * <p>不能拿 {@link #orgNames} 当存在性判定：那条查询刻意不带租户条件，它只给调用方
     * 已经限定过范围的 id 渲染名字。运行时找组织负责人走 {@link #orgLeaderUpwards}，
     * 它先按租户收窄祖先链，跨租户的 orgId 得到空链，因此不带租户条件的 {@code findLeader}
     * 不会被调到。</p>
     */
    public boolean orgExists(Long tenantId, Long orgId) {
        if (orgId == null) {
            return false;
        }
        try {
            orgService.requireOrg(GovTenants.nullToPlatform(tenantId), orgId);
            return true;
        } catch (BizException e) {
            // requireOrg 用异常同时表达「不存在」与「不属于本租户」，调用方只需要布尔结果，
            // 具体是哪种由调用方按自己的上下文组织报错
            return false;
        }
    }

    /**
     * 应用是否存在于本租户（含平台级）。
     *
     * <p>与 {@link #orgExists} 同一条理由：{@link #appNames} 刻意不带租户条件，
     * 只给调用方已经限定过范围的 id 渲染名字，存不存在得单独问。</p>
     */
    public boolean appExists(Long tenantId, Long appId) {
        return appId != null
                && !directoryMapper.selectAppIdsInTenant(GovTenants.nullToPlatform(tenantId), List.of(appId)).isEmpty();
    }

    // ============================== 组织与负责人 ==============================

    public List<Long> orgIdsOfUser(Long userId) {
        if (userId == null) {
            return List.of();
        }
        UserDirectoryPort port = userDirectoryPort.getIfAvailable();
        if (port == null) {
            return List.of();
        }
        try {
            List<Long> ids = port.listOrgIdsOfUser(userId);
            return ids == null ? List.of() : ids;
        } catch (Exception e) {
            log.warn("解析用户所属组织失败 userId={}: {}", userId, e.getMessage());
            return List.of();
        }
    }

    /**
     * 组织自身或其祖先链上第一个负责人。
     *
     * <p>租户必须显式传进来：{@code ancestors} 按租户收窄后，跨租户的 orgId 只会得到空链，
     * 于是 {@code findLeader}（按主键查、不带租户条件）根本不会被调到。少了这条收窄，
     * 存入其他租户的 orgId 就能把那个租户的组织负责人写进本租户的待办。</p>
     */
    public Optional<Long> orgLeaderUpwards(Long tenantId, Long orgId) {
        if (orgId == null) {
            return Optional.empty();
        }
        for (Long candidate : orgService.ancestors(GovTenants.nullToPlatform(tenantId), orgId)) {
            Optional<Long> leader = orgService.findLeader(candidate);
            if (leader.isPresent()) {
                return leader;
            }
        }
        return Optional.empty();
    }

    /** 用户所属组织（含向上回溯）中第一个能找到的负责人。 */
    public Optional<Long> orgLeaderOfUser(Long tenantId, Long userId) {
        for (Long orgId : orgIdsOfUser(userId)) {
            Optional<Long> leader = orgLeaderUpwards(tenantId, orgId);
            if (leader.isPresent()) {
                return leader;
            }
        }
        return Optional.empty();
    }

    public List<Long> subtreeOrgIds(Long tenantId, Long orgId) {
        try {
            return orgService.subtreeOrgIds(tenantId, orgId);
        } catch (Exception e) {
            log.warn("展开组织子树失败 tenant={} org={}: {}", tenantId, orgId, e.getMessage());
            return orgId == null ? List.of() : List.of(orgId);
        }
    }

    /** 组织下的用户 ID，分批查询后合并去重。 */
    public List<Long> userIdsInOrgs(Long tenantId, Collection<Long> orgIds) {
        Set<Long> result = new LinkedHashSet<>();
        for (List<Long> batch : partition(distinct(orgIds), IN_BATCH)) {
            result.addAll(directoryMapper.selectUserIdsInOrgs(tenantId, batch));
        }
        return new ArrayList<>(result);
    }

    // ============================== 审批人解析 ==============================

    /**
     * 解析一个审批节点的审批人集合。
     *
     * <p>解析不到审批人时返回空集合，由调用方决定跳过节点还是终结单据，审批引擎不自行推断：
     * 「无可用审批人」对低风险单是直通、对高风险单必须是驳回。</p>
     *
     * <p>申请人不会被主动排除：他可能确实是唯一的组织负责人。自审批由审批动作上的职责分离校验拦截，
     * 使「应由谁审批」的事实完整留在待办与快照里，而不是被静默删除。</p>
     */
    public List<Long> resolveApprovers(Long tenantId, ApprovalStep step, Long applicantId, LocalDateTime now) {
        if (step == null || step.getApproverType() == null) {
            return List.of();
        }
        Set<Long> approvers = new LinkedHashSet<>();
        switch (step.getApproverType().toUpperCase()) {
            case GovConstants.APPROVER_USER -> approvers.addAll(nullSafe(step.getApproverIds()));
            case GovConstants.APPROVER_ROLE -> approvers.addAll(roleMembers(tenantId, step, now));
            case GovConstants.APPROVER_ORG_LEADER -> approvers.addAll(orgLeaders(tenantId, step, applicantId));
            case GovConstants.APPROVER_DELEGATE -> approvers.addAll(
                    withDelegates(tenantId, nullSafe(step.getApproverIds()), now));
            default -> log.warn("未知审批人类型 step={} type={}", step.getStep(), step.getApproverType());
        }
        approvers.remove(null);
        return new ArrayList<>(approvers);
    }

    /**
     * ROLE 节点：角色 ID 优先，其次角色编码（跨环境导入的配置里 ID 会变、编码不会）。
     * 角色本身允许是平台下发的（读范围含 tenant_id = 0），但成员只取<b>本租户</b>的绑定行：
     * 同一个内置角色在每个租户里各有一份成员，按角色全量取人会把外租户的管理员写进本租户的
     * 审批人快照与待办，还会挤占 {@code ApprovalTaskService#limit} 的 200 条名额。
     */
    private List<Long> roleMembers(Long tenantId, ApprovalStep step, LocalDateTime now) {
        Long roleId = step.getRoleId();
        if (roleId == null && step.getRoleCode() != null && !step.getRoleCode().isBlank()) {
            roleId = roleService.findRoleId(tenantId, step.getRoleCode().trim()).orElse(null);
        }
        if (roleId == null) {
            log.warn("审批节点未解析出角色 step={} roleId={} roleCode={}",
                    step.getStep(), step.getRoleId(), step.getRoleCode());
            return List.of();
        }
        return directoryMapper.selectActiveUserIdsOfRole(GovTenants.nullToPlatform(tenantId), roleId, now);
    }

    private List<Long> orgLeaders(Long tenantId, ApprovalStep step, Long applicantId) {
        if (step.getOrgId() != null) {
            return orgLeaderUpwards(tenantId, step.getOrgId()).map(List::of).orElseGet(List::of);
        }
        // 未指定组织时沿申请人的组织链向上找第一个负责人，这是"直属主管审批"的常规配置
        return orgLeaderOfUser(tenantId, applicantId).map(List::of).orElseGet(List::of);
    }

    /** DELEGATE 节点：名义审批人有生效受托人则替换为受托人，否则保留本人。 */
    private List<Long> withDelegates(Long tenantId, Collection<Long> nominal, LocalDateTime now) {
        Set<Long> nominalIds = distinct(nominal);
        if (nominalIds.isEmpty()) {
            return List.of();
        }
        Map<Long, Long> delegateOf = new LinkedHashMap<>();
        // 查询按 id DESC 排序，putIfAbsent 保留每人最新的一条生效委派
        for (GovDelegateRef ref : directoryMapper.selectActiveDelegates(tenantId, nominalIds, now)) {
            if (ref.getDelegatorId() != null && ref.getDelegateId() != null) {
                delegateOf.putIfAbsent(ref.getDelegatorId(), ref.getDelegateId());
            }
        }
        Set<Long> resolved = new LinkedHashSet<>();
        for (Long id : nominalIds) {
            resolved.add(delegateOf.getOrDefault(id, id));
        }
        return new ArrayList<>(resolved);
    }

    /** 当前生效的受托人，转办时用于把"受托人代办"这件事写进通知正文。 */
    public Map<Long, Long> activeDelegates(Long tenantId, Collection<Long> delegatorIds, LocalDateTime now) {
        Set<Long> ids = distinct(delegatorIds);
        // 同上：本类返回的空表一律容忍 null 键，口径不能一处一个样
        if (ids.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<Long, Long> result = new LinkedHashMap<>();
        for (GovDelegateRef ref : directoryMapper.selectActiveDelegates(tenantId, ids, now)) {
            if (ref.getDelegatorId() != null && ref.getDelegateId() != null) {
                result.putIfAbsent(ref.getDelegatorId(), ref.getDelegateId());
            }
        }
        return result;
    }

    // ============================== 应用负责人 ==============================

    /** 应用负责人 = 持有该应用「应用级角色」的生效用户成员。 */
    public List<Long> appOwners(Long appId, LocalDateTime now) {
        if (appId == null) {
            return List.of();
        }
        return directoryMapper.selectAppOwnerUserIds(appId, now);
    }

    // ============================== 通用工具 ==============================

    public static Set<Long> distinct(Collection<Long> ids) {
        Set<Long> result = new LinkedHashSet<>();
        if (ids != null) {
            for (Long id : ids) {
                if (id != null) {
                    result.add(id);
                }
            }
        }
        return result;
    }

    public static List<Long> nullSafe(List<Long> ids) {
        return ids == null ? List.of() : ids;
    }

    public static <T> List<List<T>> partition(Collection<T> source, int size) {
        List<T> all = source == null ? List.of() : new ArrayList<>(source);
        if (all.isEmpty()) {
            return List.of();
        }
        int batch = size <= 0 ? all.size() : size;
        List<List<T>> parts = new ArrayList<>();
        for (int i = 0; i < all.size(); i += batch) {
            parts.add(all.subList(i, Math.min(all.size(), i + batch)));
        }
        return parts;
    }

    private static Map<Long, String> toNameMap(Collection<GovNameRef> refs) {
        if (refs == null || refs.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<Long, String> names = new LinkedHashMap<>();
        refs.forEach(ref -> {
            if (ref.getId() != null) {
                names.put(ref.getId(), ref.getName());
            }
        });
        return names;
    }
}
