package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCacheInvalidator;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.dto.GroupMemberRequest;
import com.nexusiam.identity.dto.UserGroupSaveRequest;
import com.nexusiam.identity.dto.UserGroupVO;
import com.nexusiam.identity.entity.GroupMemberEntity;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserGroupEntity;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserGroupMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.support.DynamicGroupRuleEvaluator;
import com.nexusiam.session.impl.RedisLockSupport;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Slf4j
@Service
@RequiredArgsConstructor
public class UserGroupService {

    public static final String TYPE_STATIC = "STATIC";
    public static final String TYPE_DYNAMIC = "DYNAMIC";
    public static final String SOURCE_MANUAL = "MANUAL";
    public static final String SOURCE_RULE = "RULE";

    /** 每个动态组一把锁，粒度比全局锁细：不同组本可以在各节点上并行重算。 */
    private static final Duration LOCK_TTL = Duration.ofMinutes(10);

    private final UserGroupMapper groupMapper;
    private final GroupMemberMapper memberMapper;
    private final UserMapper userMapper;
    private final OrgMapper orgMapper;
    private final DynamicGroupRuleEvaluator ruleEvaluator;
    private final RedisLockSupport lockSupport;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final AuthzCacheInvalidator authzCacheInvalidator;
    private final SubjectRoleService subjectRoleService;

    // ============================== CRUD ==============================

    @Transactional(rollbackFor = Exception.class)
    public Long create(Long tenantId, UserGroupSaveRequest request) {
        if (existsByCode(tenantId, request.getCode(), null)) {
            throw new BizException(ErrorCode.CONFLICT, "用户组编码已存在: " + request.getCode());
        }
        String type = request.getType() == null ? TYPE_STATIC : request.getType().toUpperCase();
        String rule = resolveRule(request, type);
        UserGroupEntity entity = new UserGroupEntity();
        entity.setTenantId(tenantId);
        entity.setCode(request.getCode());
        entity.setName(request.getName());
        entity.setDescription(request.getDescription());
        entity.setType(type);
        entity.setRuleExpression(request.getRuleExpression());
        entity.setRuleJson(request.getRuleJson() == null ? null : JsonUtils.toJson(request.getRuleJson()));
        entity.setRefreshIntervalMinutes(request.getRefreshIntervalMinutes() == null
                || request.getRefreshIntervalMinutes() < 1 ? 60 : request.getRefreshIntervalMinutes());
        entity.setMemberCount(0);
        entity.setStatus(request.getStatus() == null ? "ACTIVE" : request.getStatus().toUpperCase());
        groupMapper.insert(entity);
        audit(tenantId, "group.created", entity.getId(), entity.getName(), null);
        eventPublisher.publish(IdentityEvent.of("group.created", tenantId)
                .with("groupId", entity.getId()).with("code", entity.getCode()).with("type", type));
        if (TYPE_DYNAMIC.equals(type) && rule != null) {
            recompute(tenantId, entity.getId(), false);
        }
        return entity.getId();
    }

    @Transactional(rollbackFor = Exception.class)
    public void update(Long tenantId, Long id, UserGroupSaveRequest request) {
        UserGroupEntity entity = requireGroup(tenantId, id);
        if (request.getCode() != null && !request.getCode().equals(entity.getCode())
                && existsByCode(tenantId, request.getCode(), id)) {
            throw new BizException(ErrorCode.CONFLICT, "用户组编码已存在: " + request.getCode());
        }
        UserGroupEntity update = new UserGroupEntity();
        update.setId(id);
        update.setCode(request.getCode());
        update.setName(request.getName());
        update.setDescription(request.getDescription());
        update.setStatus(request.getStatus() == null ? null : request.getStatus().toUpperCase());
        if (request.getRefreshIntervalMinutes() != null && request.getRefreshIntervalMinutes() >= 1) {
            update.setRefreshIntervalMinutes(request.getRefreshIntervalMinutes());
        }
        boolean ruleChanged = false;
        if (request.getRuleExpression() != null) {
            update.setRuleExpression(request.getRuleExpression());
            ruleChanged = true;
        }
        if (request.getRuleJson() != null) {
            update.setRuleJson(JsonUtils.toJson(request.getRuleJson()));
            ruleChanged = true;
        }
        if (request.getType() != null) {
            String type = request.getType().toUpperCase();
            if (TYPE_DYNAMIC.equals(type)) {
                String effectiveRule = request.getRuleExpression() != null
                        ? request.getRuleExpression()
                        : (request.getRuleJson() != null ? JsonUtils.toJson(request.getRuleJson())
                        : (entity.getRuleExpression() != null && !entity.getRuleExpression().isBlank()
                                ? entity.getRuleExpression() : entity.getRuleJson()));
                if (effectiveRule == null || effectiveRule.isBlank()) {
                    throw new BizException(ErrorCode.BAD_REQUEST, "动态组必须提供规则表达式或结构化规则");
                }
            }
            update.setType(type);
        }
        groupMapper.updateById(update);
        audit(tenantId, "group.updated", id, entity.getName(), null);
        eventPublisher.publish(IdentityEvent.of("group.updated", tenantId).with("groupId", id));
        if (ruleChanged && TYPE_DYNAMIC.equals(entity.getType())) {
            recompute(tenantId, id, false);
        }
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long id) {
        UserGroupEntity entity = requireGroup(tenantId, id);
        // 成员先取出来：组被删掉后这批人的有效角色就变了，缓存里的展开结果必须一并作废
        List<Long> memberIds = memberIdsOf(tenantId, id);
        memberMapper.delete(new LambdaQueryWrapper<GroupMemberEntity>()
                .eq(GroupMemberEntity::getTenantId, tenantId)
                .eq(GroupMemberEntity::getGroupId, id));
        groupMapper.deleteById(id);
        authzCacheInvalidator.evictDirectorySubjects(tenantId, memberIds);
        // 组上的角色绑定一并回收：组删除后绑定若保留，
        // 查不到主体的绑定会持续占用角色的成员数上限，后续成员无法加入
        subjectRoleService.revokeAll(tenantId, SubjectTypes.GROUP, id, "用户组已删除", "system:identity");
        audit(tenantId, "group.deleted", entity.getId(), entity.getName(), null);
        eventPublisher.publish(IdentityEvent.of("group.deleted", tenantId)
                .with("groupId", id).with("code", entity.getCode()));
    }

    public UserGroupVO get(Long tenantId, Long id) {
        return UserGroupVO.from(requireGroup(tenantId, id));
    }

    public PageResult<UserGroupVO> page(Long tenantId, PageQuery query, String type) {
        Page<UserGroupEntity> page = groupMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()),
                new LambdaQueryWrapper<UserGroupEntity>()
                        .eq(UserGroupEntity::getTenantId, tenantId)
                        .eq(type != null && !type.isBlank(), UserGroupEntity::getType, type)
                        .and(query.getKeyword() != null, w -> w
                                .like(UserGroupEntity::getCode, query.getKeyword()).or()
                                .like(UserGroupEntity::getName, query.getKeyword()))
                        .orderByDesc(UserGroupEntity::getId));
        return PageResult.of(page.getRecords().stream().map(UserGroupVO::from).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    public UserGroupEntity requireGroup(Long tenantId, Long id) {
        UserGroupEntity entity = id == null ? null : groupMapper.selectOne(
                new LambdaQueryWrapper<UserGroupEntity>()
                        .eq(UserGroupEntity::getId, id)
                        .eq(UserGroupEntity::getTenantId, tenantId)
                        .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.GROUP_NOT_FOUND, "用户组不存在: " + id);
        }
        return entity;
    }

    // ============================== 成员管理 ==============================

    @Transactional(rollbackFor = Exception.class)
    public int addMembers(Long tenantId, Long groupId, GroupMemberRequest request) {
        UserGroupEntity group = requireGroup(tenantId, groupId);
        int added = 0;
        for (Long userId : new LinkedHashSet<>(request.getUserIds())) {
            requireActiveUser(tenantId, userId);
            GroupMemberEntity member = new GroupMemberEntity();
            member.setTenantId(tenantId);
            member.setGroupId(groupId);
            member.setUserId(userId);
            member.setSource(SOURCE_MANUAL);
            member.setExpireAt(request.getExpireAt());
            try {
                memberMapper.insert(member);
                added++;
            } catch (DuplicateKeyException ignored) {
                // 已是成员，跳过
            }
        }
        refreshMemberCount(groupId);
        // 组员的有效角色来自组上的绑定，成员一变他们的权限就变了
        authzCacheInvalidator.evictDirectorySubjects(tenantId, request.getUserIds());
        audit(tenantId, "group.members_added", groupId, group.getName(),
                Map.of("userIds", request.getUserIds(), "added", added));
        eventPublisher.publish(IdentityEvent.of("group.members_added", tenantId)
                .with("groupId", groupId).with("added", added));
        return added;
    }

    @Transactional(rollbackFor = Exception.class)
    public int removeMembers(Long tenantId, Long groupId, GroupMemberRequest request) {
        UserGroupEntity group = requireGroup(tenantId, groupId);
        int removed = memberMapper.delete(new LambdaQueryWrapper<GroupMemberEntity>()
                .eq(GroupMemberEntity::getTenantId, tenantId)
                .eq(GroupMemberEntity::getGroupId, groupId)
                .in(GroupMemberEntity::getUserId, request.getUserIds()));
        refreshMemberCount(groupId);
        // 移出组的人不该继续带着组上的权限：这一条不做，回收后的权限还能再活一个 TTL
        authzCacheInvalidator.evictDirectorySubjects(tenantId, request.getUserIds());
        audit(tenantId, "group.members_removed", groupId, group.getName(),
                Map.of("userIds", request.getUserIds(), "removed", removed));
        eventPublisher.publish(IdentityEvent.of("group.members_removed", tenantId)
                .with("groupId", groupId).with("removed", removed));
        return removed;
    }

    public PageResult<UserGroupVO.MemberVO> pageMembers(Long tenantId, Long groupId, PageQuery query) {
        requireGroup(tenantId, groupId);
        Page<GroupMemberEntity> page = memberMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()),
                new LambdaQueryWrapper<GroupMemberEntity>()
                        .eq(GroupMemberEntity::getTenantId, tenantId)
                        .eq(GroupMemberEntity::getGroupId, groupId)
                        .and(w -> w.isNull(GroupMemberEntity::getExpireAt)
                                .or().ge(GroupMemberEntity::getExpireAt, LocalDateTime.now()))
                        .orderByDesc(GroupMemberEntity::getId));
        List<GroupMemberEntity> records = page.getRecords();
        Map<Long, UserEntity> users = loadUsers(records.stream().map(GroupMemberEntity::getUserId).toList());
        List<UserGroupVO.MemberVO> vos = records.stream().map(member -> {
            UserEntity user = users.get(member.getUserId());
            UserGroupVO.MemberVO vo = new UserGroupVO.MemberVO();
            vo.setUserId(member.getUserId());
            vo.setTenantId(member.getTenantId());
            vo.setUsername(user == null ? null : user.getUsername());
            vo.setDisplayName(user == null ? null : user.getDisplayName());
            vo.setEmail(user == null ? null : user.getEmail());
            vo.setStatus(user == null ? null : user.getStatus());
            vo.setSource(member.getSource());
            vo.setExpireAt(member.getExpireAt());
            vo.setJoinedAt(member.getCreatedAt());
            return vo;
        }).toList();
        return PageResult.of(vos, page.getTotal(), page.getCurrent(), page.getSize());
    }

    // ============================== 动态组成员计算 ==============================

    /** 重算动态组成员：RULE 来源成员全量替换，MANUAL 成员保留。 */
    @Transactional(rollbackFor = Exception.class)
    public int recompute(Long tenantId, Long groupId, boolean manualTrigger) {
        UserGroupEntity group = groupMapper.selectOne(new LambdaQueryWrapper<UserGroupEntity>()
                .eq(UserGroupEntity::getId, groupId)
                .eq(UserGroupEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (group == null) {
            throw new BizException(ErrorCode.GROUP_NOT_FOUND, "用户组不存在: " + groupId);
        }
        if (!TYPE_DYNAMIC.equals(group.getType())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "静态组不支持规则重算");
        }
        String rule = group.getRuleExpression() != null && !group.getRuleExpression().isBlank()
                ? group.getRuleExpression() : group.getRuleJson();
        if (rule == null || rule.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "动态组未配置规则");
        }

        Map<Long, OrgEntity> orgs = loadOrgs(tenantId);
        Set<Long> matched = new LinkedHashSet<>();
        List<UserEntity> users = userMapper.selectList(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getTenantId, tenantId)
                .ne(UserEntity::getStatus, "OFFBOARDED"));
        for (UserEntity user : users) {
            try {
                if (ruleEvaluator.matches(rule, buildUserContext(user, orgs))) {
                    matched.add(user.getId());
                }
            } catch (BizException e) {
                throw e;
            } catch (Exception e) {
                log.warn("evaluate group rule failed, group={} user={}: {}", groupId, user.getId(), e.getMessage());
            }
        }

        /*
         * 这里的快照只能取手工成员。deleteRuleMembers 删的是 source='RULE' 的全部行，
         * 也就是上一轮重算刚插进去的那些；把它们也算进 existingMemberIds，第二次重算起
         * 就会「先删光、再因为已存在而全部跳过」，动态组每重算一次就空一次。
         * 手工成员不会被删，所以只有它们需要靠跳过插入来保住行。
         */
        Set<Long> existingMemberIds = new HashSet<>();
        memberMapper.selectList(new LambdaQueryWrapper<GroupMemberEntity>()
                        .eq(GroupMemberEntity::getGroupId, groupId)
                        .eq(GroupMemberEntity::getSource, SOURCE_MANUAL)
                        .select(GroupMemberEntity::getUserId))
                .forEach(member -> existingMemberIds.add(member.getUserId()));

        // 先取出上一轮由规则写入的成员：本轮它们可能被规则排除，
        // 而不再命中规则同样表示该用户的有效角色发生变化
        List<Long> previousRuleMemberIds = memberMapper.selectList(
                        new LambdaQueryWrapper<GroupMemberEntity>()
                                .eq(GroupMemberEntity::getGroupId, groupId)
                                .eq(GroupMemberEntity::getSource, SOURCE_RULE)
                                .select(GroupMemberEntity::getUserId))
                .stream().map(GroupMemberEntity::getUserId).filter(java.util.Objects::nonNull).toList();

        memberMapper.deleteRuleMembers(groupId);
        int inserted = 0;
        for (Long userId : matched) {
            if (existingMemberIds.contains(userId)) {
                continue;
            }
            GroupMemberEntity member = new GroupMemberEntity();
            member.setTenantId(tenantId);
            member.setGroupId(groupId);
            member.setUserId(userId);
            member.setSource(SOURCE_RULE);
            try {
                memberMapper.insert(member);
                inserted++;
            } catch (DuplicateKeyException ignored) {
                // 并发重算时忽略唯一键冲突
            }
        }
        int total = refreshMemberCount(groupId);
        UserGroupEntity syncUpdate = new UserGroupEntity();
        syncUpdate.setId(groupId);
        syncUpdate.setLastSyncAt(LocalDateTime.now());
        groupMapper.updateById(syncUpdate);

        // 进出的两批人都要作废缓存：命中的新获得组的权限，落选的失去组的权限
        Set<Long> affected = new LinkedHashSet<>(previousRuleMemberIds);
        affected.addAll(matched);
        authzCacheInvalidator.evictDirectorySubjects(tenantId, affected);

        if (manualTrigger) {
            audit(tenantId, "group.members_refreshed", groupId, group.getName(),
                    Map.of("matched", matched.size(), "inserted", inserted, "total", total));
            eventPublisher.publish(IdentityEvent.of("group.members_refreshed", tenantId)
                    .with("groupId", groupId).with("memberCount", total));
        }
        return total;
    }

    /** 定时重算：每分钟扫描到期的动态组，Redis 分布式锁避免多实例重复执行。 */
    @Scheduled(fixedDelay = 60_000L, initialDelay = 30_000L)
    public void refreshDueDynamicGroups() {
        List<UserGroupEntity> dueGroups;
        try {
            dueGroups = groupMapper.selectDueDynamicGroups();
        } catch (Exception e) {
            log.warn("scan due dynamic groups failed: {}", e.getMessage());
            return;
        }
        for (UserGroupEntity group : dueGroups) {
            String lockName = "dynamic-group:" + group.getId();
            String token = lockSupport.tryLock(lockName, LOCK_TTL);
            if (token == null) {
                continue;
            }
            try {
                // 逐组切到它自己的租户：重算会发身份事件，下游监听者要知道这是哪个租户的成员变化
                TenantContext.runAs(group.getTenantId(), true, true,
                        () -> recompute(group.getTenantId(), group.getId(), false));
            } catch (Exception e) {
                log.warn("refresh dynamic group {} failed: {}", group.getId(), e.getMessage());
            } finally {
                lockSupport.unlock(lockName, token);
            }
        }
    }

    /** 构建规则求值上下文：用户字段 + attributes.* 展开 + 组织字段。 */
    private Map<String, Object> buildUserContext(UserEntity user, Map<Long, OrgEntity> orgs) {
        Map<String, Object> context = new LinkedHashMap<>();
        context.put("username", user.getUsername());
        context.put("status", user.getStatus());
        context.put("user_type", user.getUserType());
        context.put("email", user.getEmail());
        context.put("locale", user.getLocale());
        context.put("job_title", user.getJobTitle());
        context.put("employee_no", user.getEmployeeNo());
        context.put("hire_date", user.getHireDate() == null ? null : user.getHireDate().toString());
        context.put("primary_org_id", user.getPrimaryOrgId());
        OrgEntity org = user.getPrimaryOrgId() == null ? null : orgs.get(user.getPrimaryOrgId());
        context.put("department", org == null ? null : org.getName());
        context.put("department_code", org == null ? null : org.getCode());
        context.put("department_type", org == null ? null : org.getType());
        context.put("mfa_enabled", Integer.valueOf(1).equals(user.getMfaEnabled()));
        Map<String, Object> attributes = JsonUtils.toMap(user.getAttributes());
        context.put("attributes", attributes);
        attributes.forEach((key, value) -> context.put("attributes." + key, value));
        return context;
    }

    private Map<Long, OrgEntity> loadOrgs(Long tenantId) {
        Map<Long, OrgEntity> orgs = new LinkedHashMap<>();
        orgMapper.selectList(new LambdaQueryWrapper<OrgEntity>().eq(OrgEntity::getTenantId, tenantId))
                .forEach(org -> orgs.put(org.getId(), org));
        return orgs;
    }

    private Map<Long, UserEntity> loadUsers(List<Long> userIds) {
        Map<Long, UserEntity> users = new LinkedHashMap<>();
        if (userIds == null || userIds.isEmpty()) {
            return users;
        }
        userMapper.selectList(new LambdaQueryWrapper<UserEntity>().in(UserEntity::getId, userIds))
                .forEach(user -> users.put(user.getId(), user));
        return users;
    }

    /** 组内成员 id（不含已过期的成员行）。 */
    private List<Long> memberIdsOf(Long tenantId, Long groupId) {
        return memberMapper.selectList(new LambdaQueryWrapper<GroupMemberEntity>()
                        .eq(GroupMemberEntity::getTenantId, tenantId)
                        .eq(GroupMemberEntity::getGroupId, groupId)
                        .select(GroupMemberEntity::getUserId))
                .stream().map(GroupMemberEntity::getUserId).filter(java.util.Objects::nonNull).toList();
    }

    private int refreshMemberCount(Long groupId) {
        Long count = memberMapper.selectCount(new LambdaQueryWrapper<GroupMemberEntity>()
                .eq(GroupMemberEntity::getGroupId, groupId)
                .and(w -> w.isNull(GroupMemberEntity::getExpireAt)
                        .or().ge(GroupMemberEntity::getExpireAt, LocalDateTime.now())));
        int total = count == null ? 0 : count.intValue();
        UserGroupEntity update = new UserGroupEntity();
        update.setId(groupId);
        update.setMemberCount(total);
        groupMapper.updateById(update);
        return total;
    }

    private void requireActiveUser(Long tenantId, Long userId) {
        Long count = userMapper.selectCount(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getId, userId)
                .eq(UserEntity::getTenantId, tenantId));
        if (count == null || count == 0) {
            throw new BizException(ErrorCode.USER_NOT_FOUND, "用户不存在: " + userId);
        }
    }

    private String resolveRule(UserGroupSaveRequest request, String type) {
        if (!TYPE_DYNAMIC.equals(type)) {
            return null;
        }
        String rule = request.getRuleExpression() != null && !request.getRuleExpression().isBlank()
                ? request.getRuleExpression()
                : (request.getRuleJson() == null ? null : JsonUtils.toJson(request.getRuleJson()));
        if (rule == null || rule.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "动态组必须提供规则表达式或结构化规则");
        }
        // 提前试解析，规则语法错误在创建时即暴露
        ruleEvaluatorMatchesProbe(rule);
        return rule;
    }

    private void ruleEvaluatorMatchesProbe(String rule) {
        try {
            ruleEvaluator.matches(rule, Map.of());
        } catch (BizException e) {
            throw e;
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "动态组规则语法错误: " + e.getMessage());
        }
    }

    private boolean existsByCode(Long tenantId, String code, Long excludeId) {
        Long count = groupMapper.selectCount(new LambdaQueryWrapper<UserGroupEntity>()
                .eq(UserGroupEntity::getTenantId, tenantId)
                .eq(UserGroupEntity::getCode, code)
                .ne(excludeId != null, UserGroupEntity::getId, excludeId));
        return count != null && count > 0;
    }

    private void audit(Long tenantId, String eventType, Long targetId, String targetName,
                       Map<String, Object> detail) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.USER_ADMIN)
                .eventType(eventType)
                .targetType("USER_GROUP")
                .targetId(String.valueOf(targetId))
                .targetName(targetName)
                .detail(detail)
                .build());
    }

    /** 用户所属的启用用户组编码，供 UserDirectoryPort 回退使用（授权模块不可用时）。 */
    public List<String> groupCodesOfUser(Long tenantId, Long userId) {
        List<GroupMemberEntity> memberships = memberMapper.selectList(
                new LambdaQueryWrapper<GroupMemberEntity>()
                        .eq(GroupMemberEntity::getTenantId, tenantId)
                        .eq(GroupMemberEntity::getUserId, userId)
                        .and(w -> w.isNull(GroupMemberEntity::getExpireAt)
                                .or().ge(GroupMemberEntity::getExpireAt, LocalDateTime.now())));
        List<String> codes = new ArrayList<>();
        if (memberships.isEmpty()) {
            return codes;
        }
        List<Long> groupIds = memberships.stream().map(GroupMemberEntity::getGroupId).toList();
        groupMapper.selectList(new LambdaQueryWrapper<UserGroupEntity>()
                        .eq(UserGroupEntity::getTenantId, tenantId)
                        .in(UserGroupEntity::getId, groupIds)
                        .eq(UserGroupEntity::getStatus, "ACTIVE")
                        .select(UserGroupEntity::getCode))
                .forEach(group -> codes.add(group.getCode()));
        return codes;
    }
}
