package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCacheInvalidator;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.dto.OrgMoveRequest;
import com.nexusiam.identity.dto.OrgSaveRequest;
import com.nexusiam.identity.dto.OrgVO;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.spi.UserWritePort;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

@Slf4j
@Service
@RequiredArgsConstructor
public class OrgService {

    public static final long ROOT_PARENT_ID = 0L;

    /** 组织启用。{@code nxi_org.status} 的 DDL 默认值。 */
    public static final String STATUS_ACTIVE = "ACTIVE";
    /**
     * 组织停用。
     *
     * <p>它不是删除：组织树、历史归属、审计全部保留，只是不再“活着”。
     * 一个直接后果是 {@link #findIdByExternal} 不再命中它——上游登录的组织落地
     * 因此不会把新来的人接进一个源侧已经删掉的部门。</p>
     */
    public static final String STATUS_DISABLED = "DISABLED";

    /**
     * {@code nxi_org.extra} 上的「源侧已消失」标记键。
     *
     * <p>结构与 {@code UserService.markMissingInSource} 写入的一致（{@code idSourceId + markedAt}）：
     * 同一概念在两处不应有两套表示。标记同时承担两项职责：<b>供人工核对的证据</b>
     * 与<b>供代码判定的授权依据</b>，只有带该标记的组织才会被同步重新启用，
     * 管理员手工停用的组织不会因一次同步被静默启用。</p>
     */
    static final String EXTRA_MISSING_IN_SOURCE = "missingInSource";

    private final OrgMapper orgMapper;
    private final UserMapper userMapper;
    private final UserOrgMapper userOrgMapper;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final SubjectRoleService subjectRoleService;
    private final AuthzCacheInvalidator authzCacheInvalidator;

    @Transactional(rollbackFor = Exception.class)
    public Long create(Long tenantId, OrgSaveRequest request) {
        Long parentId = request.getParentId() == null ? ROOT_PARENT_ID : request.getParentId();
        if (existsByCode(tenantId, request.getCode(), null)) {
            throw new BizException(ErrorCode.CONFLICT, "组织编码已存在: " + request.getCode());
        }
        OrgEntity parent = null;
        if (parentId != ROOT_PARENT_ID) {
            parent = requireOrg(tenantId, parentId);
        }
        OrgEntity entity = new OrgEntity();
        entity.setTenantId(tenantId);
        entity.setParentId(parentId);
        applyRequest(entity, request);
        entity.setLevel(parent == null ? 1 : parent.getLevel() + 1);
        entity.setPath("");
        orgMapper.insert(entity);
        entity.setPath(buildPath(parent, entity.getId()));
        OrgEntity pathUpdate = new OrgEntity();
        pathUpdate.setId(entity.getId());
        pathUpdate.setPath(entity.getPath());
        orgMapper.updateById(pathUpdate);

        audit(tenantId, "org.created", entity.getId(), entity.getName(), null);
        eventPublisher.publish(IdentityEvent.of("org.created", tenantId)
                .with("orgId", entity.getId()).with("code", entity.getCode()).with("name", entity.getName()));
        return entity.getId();
    }

    @Transactional(rollbackFor = Exception.class)
    public void update(Long tenantId, Long id, OrgSaveRequest request) {
        OrgEntity entity = requireOrg(tenantId, id);
        if (request.getCode() != null && !request.getCode().equals(entity.getCode())
                && existsByCode(tenantId, request.getCode(), id)) {
            throw new BizException(ErrorCode.CONFLICT, "组织编码已存在: " + request.getCode());
        }
        if (request.getParentId() != null && !Objects.equals(request.getParentId(), entity.getParentId())) {
            OrgMoveRequest move = new OrgMoveRequest();
            move.setNewParentId(request.getParentId());
            move.setSortNo(request.getSortNo());
            move(tenantId, id, move);
            // move 已级联改过 path/level，当前持有的是移动前的快照；不重读就会把旧路径原样写回去
            entity = requireOrg(tenantId, id);
        }
        applyRequest(entity, request);
        orgMapper.updateById(entity);
        clearOrgColumns(tenantId, id, request);
        audit(tenantId, "org.updated", id, entity.getName(), null);
        eventPublisher.publish(IdentityEvent.of("org.updated", tenantId).with("orgId", id));
    }

    /**
     * 组织表单中三列可空字段（负责人、联系电话、联系邮箱）的显式清空。
     *
     * <p>MyBatis-Plus 全局是 NOT_NULL 更新策略（{@code application.yml} 的 {@code update-strategy}），
     * {@code updateById} 会将实体上为 null 的字段从 SET 子句中剔除。因此通过实体无法清除负责人：
     * 管理员在下拉框清空后保存返回 200，重新加载时该字段仍为原值。</p>
     *
     * <p>只有 {@link #update} 调用本方法，因为只有控制台表单能证明其渲染了这三列：表单是权威来源，
     * 留空表示清除该值，而不是未提供该列。</p>
     *
     * <p>{@link #upsertFromSource} <b>刻意不调用</b>：身份源同步的组织侧没有字段映射层
     * （{@code SyncEngine} 直接读 {@code SourceOrg} 的归一化 getter），连接器 SQL 未 SELECT 的列
     * 与源侧确实删除该值在报文上无法区分：未查询 {@code phone} 的语句
     * 会一次清空全租户组织的联系电话。用户侧可安全清空的依据是映射规则显式列出该字段，
     * 组织侧没有这一依据，因此保持 null 表示未提供。</p>
     *
     * <p>{@code update(null, wrapper)} 不带实体，自动填充不触发：{@code updated_at} 由 DDL 上的
     * {@code ON UPDATE CURRENT_TIMESTAMP} 维护，{@code updated_by} 没有对应机制，必须显式 SET，
     * 且仅在能取得操作人时 SET，无条件写 null 会清除该列。</p>
     */
    private void clearOrgColumns(Long tenantId, Long id, OrgSaveRequest request) {
        boolean clearLeader = request.getLeaderUserId() == null;
        String phone = emptyToNull(request.getPhone());
        String email = emptyToNull(request.getEmail());
        if (!clearLeader && phone != null && email != null) {
            return;
        }
        String operator = SecurityUtils.currentUsername();
        orgMapper.update(null, new LambdaUpdateWrapper<OrgEntity>()
                .eq(OrgEntity::getId, id)
                .eq(OrgEntity::getTenantId, tenantId)
                .set(clearLeader, OrgEntity::getLeaderUserId, null)
                .set(phone == null, OrgEntity::getPhone, null)
                .set(email == null, OrgEntity::getEmail, null)
                .set(OrgEntity::getUpdatedAt, LocalDateTime.now())
                .set(operator != null, OrgEntity::getUpdatedBy, operator));
    }

    /** 空白串归一成 null，让「清空」在这三列上只有一个表示形式。 */
    private static String emptyToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }

    /** 移动节点并级联更新子孙的物化路径与层级。 */
    @Transactional(rollbackFor = Exception.class)
    public void move(Long tenantId, Long id, OrgMoveRequest request) {
        OrgEntity node = requireOrg(tenantId, id);
        long newParentId = request.getNewParentId() == null ? ROOT_PARENT_ID : request.getNewParentId();
        if (newParentId == id) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "不能把组织移动到自身之下");
        }
        OrgEntity newParent = null;
        if (newParentId != ROOT_PARENT_ID) {
            newParent = requireOrg(tenantId, newParentId);
            if (newParent.getPath() != null && node.getPath() != null
                    && newParent.getPath().startsWith(node.getPath())) {
                throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "不能把组织移动到其子孙节点之下");
            }
        }
        String oldPath = node.getPath();
        String newPath = buildPath(newParent, id);
        int newLevel = newParent == null ? 1 : newParent.getLevel() + 1;
        int levelDelta = newLevel - node.getLevel();

        // 移动前先圈出这棵子树里的用户：组织上的角色绑定靠祖先链继承，
        // 换了父级就等于换了一批有效角色，这些人的权限缓存必须跟着作废
        List<Long> subtreeIds = subtreeOrgIds(tenantId, id);
        List<Long> affectedUserIds = userIdsUnder(tenantId, subtreeIds);

        orgMapper.updateSubtreePath(tenantId, oldPath, newPath, levelDelta);

        OrgEntity update = new OrgEntity();
        update.setId(id);
        update.setParentId(newParentId);
        if (request.getSortNo() != null) {
            update.setSortNo(request.getSortNo());
        }
        orgMapper.updateById(update);

        authzCacheInvalidator.evictDirectorySubjects(tenantId, affectedUserIds);
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("oldPath", oldPath);
        detail.put("newPath", newPath);
        detail.put("newParentId", newParentId);
        audit(tenantId, "org.moved", id, node.getName(), detail);
        eventPublisher.publish(IdentityEvent.of("org.moved", tenantId)
                .with("orgId", id).with("newParentId", newParentId));
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long id) {
        OrgEntity entity = requireOrg(tenantId, id);
        Long children = orgMapper.selectCount(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getTenantId, tenantId)
                .eq(OrgEntity::getParentId, id));
        if (children != null && children > 0) {
            throw new BizException(ErrorCode.ORG_HAS_CHILDREN, "存在 " + children + " 个下级组织，无法删除");
        }
        Long primaryUsers = userMapper.selectCount(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getTenantId, tenantId)
                .eq(UserEntity::getPrimaryOrgId, id));
        Long boundUsers = userOrgMapper.selectCount(new LambdaQueryWrapper<UserOrgEntity>()
                .eq(UserOrgEntity::getTenantId, tenantId)
                .eq(UserOrgEntity::getOrgId, id));
        long userCount = Math.max(primaryUsers == null ? 0 : primaryUsers, boundUsers == null ? 0 : boundUsers);
        if (userCount > 0) {
            throw new BizException(ErrorCode.ORG_HAS_USERS, "组织下存在 " + userCount + " 个用户，无法删除");
        }
        orgMapper.deleteById(id);
        // 组织上的角色绑定一并回收：组织删除后绑定若保留，
        // 查不到主体的绑定会持续占用角色的成员数上限，后续成员无法加入
        subjectRoleService.revokeAll(tenantId, SubjectTypes.ORG, id, "组织已删除", "system:identity");
        audit(tenantId, "org.deleted", id, entity.getName(), null);
        eventPublisher.publish(IdentityEvent.of("org.deleted", tenantId)
                .with("orgId", id).with("code", entity.getCode()));
    }

    public OrgEntity requireOrg(Long tenantId, Long id) {
        OrgEntity entity = id == null ? null : orgMapper.selectOne(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getId, id)
                .eq(OrgEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.ORG_NOT_FOUND, "组织不存在: " + id);
        }
        return entity;
    }

    public OrgVO get(Long tenantId, Long id) {
        return OrgVO.from(requireOrg(tenantId, id));
    }

    /**
     * 租户根组织的 ID（{@code parent_id = 0} 的那一条），没有就返回 {@code null}。
     *
     * <p>供同步链路使用：源系统中没有上级的组织应挂在其下，而不是新建顶级组织。
     * 飞书这类系统的根部门固定是 {@code "0"}，其下第一层部门在报文中没有父级，
     * 将 {@code null} 原样交给 {@link #upsertFromSource} 后落库为 {@code parent_id = 0}，
     * 组织树上因此多出一个与根组织平级的「公司」，实际部门全部成为其下级。</p>
     *
     * <p>判据与 {@code DataBootstrap.ensureRootOrg} 逐字一致：根组织的 {@code parent_id}
     * 落库是 <b>0 而不是 NULL</b>，只按 {@code isNull} 查询恒不命中。库中可能已存在多个
     * 顶级组织（同步缺陷的产物），取 id 最小的一条，与引导逻辑选取的是同一条。</p>
     */
    public Long rootOrgId(Long tenantId) {
        if (tenantId == null) {
            return null;
        }
        OrgEntity root = orgMapper.selectOne(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getTenantId, tenantId)
                .and(w -> w.isNull(OrgEntity::getParentId).or().eq(OrgEntity::getParentId, ROOT_PARENT_ID))
                .orderByAsc(OrgEntity::getId)
                .last("LIMIT 1"));
        return root == null ? null : root.getId();
    }

    /**
     * 按 {@code (idSourceId, externalId)} 反查本租户的组织 ID，未找到返回空。
     *
     * <p>这一对坐标由同步链路写入组织时使用（见 {@link #upsertFromSource}），因此也是
     * 由上游部门标识确定对应 IAM 组织的唯一精确读法，走
     * {@code idx_org_external} 索引。</p>
     *
     * <p>{@code idSourceId} 不能省略：不同身份源的部门编号可能重复，只按 externalId 查询
     * 会将用户挂到另一个身份源的同名部门下。</p>
     *
     * <p>只接受启用中的组织：停用的部门不应因一次登录重新接收成员。</p>
     */
    public java.util.Optional<Long> findIdByExternal(Long tenantId, Long idSourceId, String externalId) {
        if (tenantId == null || idSourceId == null || externalId == null || externalId.isBlank()) {
            return java.util.Optional.empty();
        }
        OrgEntity org = orgMapper.selectOne(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getTenantId, tenantId)
                .eq(OrgEntity::getIdSourceId, idSourceId)
                .eq(OrgEntity::getExternalId, externalId.trim())
                .eq(OrgEntity::getStatus, "ACTIVE")
                .orderByAsc(OrgEntity::getId)
                .last("LIMIT 1"));
        // 同一对 (idSourceId, externalId) 在库中应只有一行，但它由同步写入、
        // 没有数据库唯一约束保证；出现多行时取最小 id 并记一条 warn，
        // 而不是由 MySQL 的返回顺序决定生效行
        Long duplicate = orgMapper.selectCount(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getTenantId, tenantId)
                .eq(OrgEntity::getIdSourceId, idSourceId)
                .eq(OrgEntity::getExternalId, externalId.trim())
                .eq(OrgEntity::getStatus, "ACTIVE"));
        if (org != null && duplicate != null && duplicate > 1) {
            log.warn("同一身份源下 externalId={} 命中 {} 个组织，按 id 最小者归属：请检查该身份源的组织同步是否有重复落地",
                    externalId, duplicate);
        }
        return org == null ? java.util.Optional.empty() : java.util.Optional.of(org.getId());
    }

    /** 组织树。keyword 非空时返回命中节点及其祖先构成的子树。 */
    public List<OrgVO> tree(Long tenantId, Long rootId, String keyword) {
        LambdaQueryWrapper<OrgEntity> wrapper = new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getTenantId, tenantId);
        if (rootId != null && rootId != ROOT_PARENT_ID) {
            OrgEntity root = requireOrg(tenantId, rootId);
            wrapper.likeRight(OrgEntity::getPath, root.getPath())
                    .ne(OrgEntity::getId, rootId);
        }
        List<OrgEntity> all = orgMapper.selectList(wrapper
                .orderByAsc(OrgEntity::getSortNo)
                .orderByAsc(OrgEntity::getId));
        if (keyword != null && !keyword.isBlank()) {
            String kw = keyword.trim().toLowerCase();
            Set<Long> keep = new LinkedHashSet<>();
            for (OrgEntity org : all) {
                boolean hit = (org.getName() != null && org.getName().toLowerCase().contains(kw))
                        || (org.getCode() != null && org.getCode().toLowerCase().contains(kw));
                if (hit) {
                    keep.add(org.getId());
                    keep.addAll(parsePathIds(org.getPath()));
                }
            }
            all = all.stream().filter(org -> keep.contains(org.getId())).toList();
        }
        Map<Long, OrgVO> voMap = new LinkedHashMap<>();
        all.forEach(org -> voMap.put(org.getId(), OrgVO.from(org)));
        List<OrgVO> roots = new ArrayList<>();
        for (OrgEntity org : all) {
            OrgVO vo = voMap.get(org.getId());
            OrgVO parent = voMap.get(org.getParentId());
            if (parent != null) {
                parent.getChildren().add(vo);
            } else {
                roots.add(vo);
            }
        }
        sortTree(roots);
        return roots;
    }

    private void sortTree(List<OrgVO> nodes) {
        nodes.sort(Comparator.comparing(OrgVO::getSortNo, Comparator.nullsLast(Integer::compareTo))
                .thenComparing(OrgVO::getId));
        nodes.forEach(node -> sortTree(node.getChildren()));
    }

    public List<OrgVO> children(Long tenantId, Long parentId) {
        List<OrgEntity> list = orgMapper.selectList(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getTenantId, tenantId)
                .eq(OrgEntity::getParentId, parentId == null ? ROOT_PARENT_ID : parentId)
                .orderByAsc(OrgEntity::getSortNo)
                .orderByAsc(OrgEntity::getId));
        return list.stream().map(OrgVO::from).toList();
    }

    /** 组织及其全部子孙的 ID 集合。 */
    public List<Long> subtreeOrgIds(Long tenantId, Long orgId) {
        OrgEntity org = requireOrg(tenantId, orgId);
        List<OrgEntity> subtree = orgMapper.selectList(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getTenantId, tenantId)
                .likeRight(OrgEntity::getPath, org.getPath())
                .select(OrgEntity::getId));
        List<Long> ids = new ArrayList<>(subtree.stream().map(OrgEntity::getId).toList());
        if (!ids.contains(orgId)) {
            ids.add(orgId);
        }
        return ids;
    }

    /**
     * 这些组织下的用户 id：主组织落在其中的，加上显式绑定了其中某个组织的。
     *
     * <p>两处都要看：只按主组织找会漏掉「人在别的部门、但额外挂在这个组织上」的那部分，
     * 漏掉的人换了一组有效角色却没被作废缓存，权限会按旧值继续放行。</p>
     */
    private List<Long> userIdsUnder(Long tenantId, List<Long> orgIds) {
        if (orgIds == null || orgIds.isEmpty()) {
            return List.of();
        }
        Set<Long> userIds = new LinkedHashSet<>();
        userMapper.selectList(new LambdaQueryWrapper<UserEntity>()
                        .eq(UserEntity::getTenantId, tenantId)
                        .in(UserEntity::getPrimaryOrgId, orgIds)
                        .select(UserEntity::getId))
                .forEach(user -> userIds.add(user.getId()));
        userOrgMapper.selectList(new LambdaQueryWrapper<UserOrgEntity>()
                        .eq(UserOrgEntity::getTenantId, tenantId)
                        .in(UserOrgEntity::getOrgId, orgIds)
                        .select(UserOrgEntity::getUserId))
                .forEach(binding -> userIds.add(binding.getUserId()));
        userIds.remove(null);
        return new ArrayList<>(userIds);
    }

    /**
     * 组织链（自下而上），含自身。
     *
     * <p>必须带租户谓词：只按主键查的话，任何拿到 org:read 的人都能用别的租户的组织 id
     * 探出那一整条祖先链。查不到就返回空链，与「这个组织没有祖先」是同一种回答。</p>
     */
    public List<Long> ancestors(Long tenantId, Long orgId) {
        OrgEntity org = orgId == null ? null : orgMapper.selectOne(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getId, orgId)
                .eq(OrgEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (org == null) {
            return List.of();
        }
        List<Long> ids = new ArrayList<>(parsePathIds(org.getPath()));
        ids.add(org.getId());
        java.util.Collections.reverse(ids);
        return ids;
    }

    public Map<Long, String> orgNames(Long tenantId) {
        List<OrgEntity> all = orgMapper.selectList(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getTenantId, tenantId)
                .select(OrgEntity::getId, OrgEntity::getName));
        Map<Long, String> names = new LinkedHashMap<>();
        all.forEach(org -> names.put(org.getId(), org.getName()));
        return names;
    }

    /** 身份源同步入口：按 existingOrgId → (idSourceId, externalId) → (idSourceId, code) 匹配后创建或更新。 */
    @Transactional(rollbackFor = Exception.class)
    public Long upsertFromSource(UserWritePort.OrgUpsertRequest request) {
        Long tenantId = request.getTenantId();
        OrgEntity existing = null;
        if (request.getExistingOrgId() != null) {
            // 不能 selectById：existingOrgId 由调用方给出，本工程没有租户拦截器，
            // 其指向其它租户的组织时，下面的 updateById 会修改其它租户组织的名称与父级，
            // 越权范围不限于读。查不到则继续按 (idSourceId, externalId) 与 code 两条本租户内的匹配。
            existing = orgMapper.selectOne(new LambdaQueryWrapper<OrgEntity>()
                    .eq(OrgEntity::getId, request.getExistingOrgId())
                    .eq(OrgEntity::getTenantId, tenantId)
                    .last("LIMIT 1"));
        }
        if (existing == null && request.getIdSourceId() != null && request.getExternalId() != null) {
            existing = orgMapper.selectOne(new LambdaQueryWrapper<OrgEntity>()
                    .eq(OrgEntity::getTenantId, tenantId)
                    .eq(OrgEntity::getIdSourceId, request.getIdSourceId())
                    .eq(OrgEntity::getExternalId, request.getExternalId())
                    .last("LIMIT 1"));
        }
        if (existing == null) {
            // code 级匹配必须带上 idSourceId。SyncEngine 在源组织没有 code 时以 externalId 作为 code，
            // 因此外部系统的 dept_id = "100" 会与租户内 code = "100" 的组织冲突。
            // 缺少该条件时同步会静默接管该组织：修改名称与父级并写入外部身份标识，
            // 审计只留一条 org.sync_updated，运维观察到的现象是与同步无关的组织发生变更。
            // 加入该条件后编码冲突转为显式失败（create 的「组织编码已存在」），由运维决定合并或改名。
            existing = orgMapper.selectOne(new LambdaQueryWrapper<OrgEntity>()
                    .eq(OrgEntity::getTenantId, tenantId)
                    .eq(OrgEntity::getIdSourceId, request.getIdSourceId())
                    .eq(OrgEntity::getCode, request.getCode())
                    .last("LIMIT 1"));
        }
        if (existing == null) {
            OrgSaveRequest create = new OrgSaveRequest();
            create.setParentId(request.getParentId() == null ? ROOT_PARENT_ID : request.getParentId());
            create.setCode(request.getCode());
            create.setName(request.getName());
            create.setType(request.getType());
            create.setSortNo(request.getSortNo());
            create.setLeaderUserId(request.getLeaderUserId());
            create.setPhone(request.getPhone());
            create.setEmail(request.getEmail());
            Long id = create(tenantId, create);
            OrgEntity update = new OrgEntity();
            update.setId(id);
            update.setIdSourceId(request.getIdSourceId());
            update.setExternalId(request.getExternalId());
            orgMapper.updateById(update);
            return id;
        }
        OrgEntity update = new OrgEntity();
        update.setId(existing.getId());
        update.setName(request.getName());
        update.setType(request.getType());
        update.setSortNo(request.getSortNo());
        update.setLeaderUserId(request.getLeaderUserId());
        update.setPhone(request.getPhone());
        update.setEmail(request.getEmail());
        update.setIdSourceId(request.getIdSourceId());
        update.setExternalId(request.getExternalId());
        // 源侧又出现了：撤掉上一轮打上的「源侧已消失」标记并恢复启用。只认自己打的标
        // （extra.missingInSource）：管理员手工停用的组织不带该标记，同步不会把它启用。
        // 上游删掉又加回同一 external_id 的部门时本地跟着复活是正确行为；不做这一步它会永远停在
        // DISABLED，并被每一轮同步重新标记为「源侧不存在」。
        boolean revived = isMissingInSource(existing.getExtra());
        if (revived) {
            update.setStatus(STATUS_ACTIVE);
            update.setExtra(withoutMissingMarker(existing.getExtra()));
        }
        orgMapper.updateById(update);
        if (request.getParentId() != null && !request.getParentId().equals(existing.getParentId())) {
            OrgMoveRequest move = new OrgMoveRequest();
            move.setNewParentId(request.getParentId());
            move(tenantId, existing.getId(), move);
        }
        if (revived) {
            Map<String, Object> detail = new LinkedHashMap<>();
            detail.put("idSourceId", request.getIdSourceId());
            detail.put("previousStatus", existing.getStatus());
            audit(tenantId, "org.sync_restored", existing.getId(), existing.getName(), detail);
            log.info("组织重新出现在源侧，已恢复启用 sourceId={} orgId={} externalId={}",
                    request.getIdSourceId(), existing.getId(), request.getExternalId());
        }
        audit(tenantId, "org.sync_updated", existing.getId(), existing.getName(), null);
        return existing.getId();
    }

    /**
     * 全量同步收尾的「源侧已消失」检测：本源落地过而本轮未出现的组织，标记并尽可能停用。
     *
     * <p>组织侧的删除检测，与用户侧 {@code SyncEngine.handleDeletions}（扫描 {@code nxi_user_link}）
     * 对应。不做检测时上游删除的部门在本地仍是 ACTIVE，仍出现在组织树与部门下拉中，
     * {@link #findIdByExternal} 只接受 ACTIVE，用户会继续被挂入。
     *
     * <p><b>只有全量轮次可调用</b>：增量轮次只读水位之后有变化的行，本轮未读到不等于源侧不存在，
     * 该判定由调用方负责。处置分三种，全部写审计：</p>
     * <ol>
     *   <li><b>停用</b>——无在用下级组织且无在职成员；</li>
     *   <li><b>仅标记</b>——仍有在用下级组织或在职成员（含落地组织、租户根组织）。保持状态不变
     *       优于将成员留在已停用的部门中，原因写入同步明细，待人工迁移成员与子组织；</li>
     *   <li>已标记且已停用的不重复返回，避免每轮全量产生大量旧记录。</li>
     * </ol>
     *
     * @param seenExternalIds 本轮源侧出现过的组织 externalId；调用方必须保证其确实读取到数据，
     *                        读空不表示全部消失，而表示配置错误
     * @param protectedOrgId  同步的落地组织（{@code nxi_id_source.target_org_id}），不停用
     */
    public List<UserWritePort.OrgMissingOutcome> sweepMissingOrgs(Long tenantId, Long idSourceId,
                                                                 Set<String> seenExternalIds,
                                                                 Long protectedOrgId, String operator) {
        if (tenantId == null || idSourceId == null) {
            return List.of();
        }
        Set<String> seen = seenExternalIds == null ? Set.of() : seenExternalIds;
        Long rootId = rootOrgId(tenantId);
        List<OrgEntity> missing = new ArrayList<>();
        for (OrgEntity org : sourceOrgs(tenantId, idSourceId)) {
            if (org.getExternalId() == null || org.getExternalId().isBlank()
                    || seen.contains(org.getExternalId().trim())
                    || org.getId().equals(rootId)) {
                // 根组织永不参与：它的 external_id 正常是空的，真被写成有值也不能因为
                // 一次全量读漏就停用整个租户的组织树根节点
                continue;
            }
            if (isMissingInSource(org.getExtra()) && STATUS_DISABLED.equals(org.getStatus())) {
                continue;
            }
            missing.add(org);
        }
        if (missing.isEmpty()) {
            return List.of();
        }
        // 深到浅：整棵子树被上游删除时，先停用子组织，父组织的「在用下级组织」计数才会归零，
        // 否则父组织会持续被刚停用的子组织阻止
        missing.sort(Comparator
                .comparingInt((OrgEntity org) -> org.getLevel() == null ? 1 : org.getLevel()).reversed()
                .thenComparing(org -> org.getPath() == null ? "" : org.getPath(), Comparator.reverseOrder())
                .thenComparing(OrgEntity::getId, Comparator.reverseOrder()));
        List<UserWritePort.OrgMissingOutcome> outcomes = new ArrayList<>(missing.size());
        for (OrgEntity org : missing) {
            outcomes.add(sweepOne(tenantId, idSourceId, org, protectedOrgId, operator));
        }
        log.info("身份源 {} 组织删除检测：候选 {} 个，其中停用 {} 个",
                idSourceId, outcomes.size(),
                outcomes.stream().filter(UserWritePort.OrgMissingOutcome::disabled).count());
        return outcomes;
    }

    /** 本源落地过的全部组织（只取检测需要的列，避开整行与无谓的大字段读取）。 */
    private List<OrgEntity> sourceOrgs(Long tenantId, Long idSourceId) {
        return orgMapper.selectList(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getTenantId, tenantId)
                .eq(OrgEntity::getIdSourceId, idSourceId)
                .isNotNull(OrgEntity::getExternalId)
                .ne(OrgEntity::getExternalId, "")
                .select(OrgEntity::getId, OrgEntity::getParentId, OrgEntity::getCode, OrgEntity::getName,
                        OrgEntity::getPath, OrgEntity::getLevel, OrgEntity::getStatus,
                        OrgEntity::getExternalId, OrgEntity::getExtra)
                .orderByAsc(OrgEntity::getId));
    }

    private UserWritePort.OrgMissingOutcome sweepOne(Long tenantId, Long idSourceId, OrgEntity org,
                                                      Long protectedOrgId, String operator) {
        long children = countActiveChildren(tenantId, org.getId());
        long members = orgMapper.countActiveMembers(tenantId, org.getId());
        boolean landed = org.getId().equals(protectedOrgId);
        boolean blocked = children > 0 || members > 0;
        String reason;
        if (landed) {
            reason = "源侧已不存在，但该组织是同步的落地组织，保留启用";
        } else if (blocked) {
            reason = "源侧已不存在，但仍有 " + children + " 个在用下级组织、" + members
                    + " 个在职成员，保留启用；请先调整人或子组织";
        } else {
            reason = "源侧已不存在，已标记并停用";
        }
        boolean disabled = !landed && !blocked;
        markMissing(tenantId, idSourceId, org, disabled, children, members, operator, reason);
        return new UserWritePort.OrgMissingOutcome(org.getId(), org.getExternalId(), org.getName(),
                disabled, (int) children, (int) members, reason);
    }

    /** 标记 + （可能）停用 + 审计。标记与状态均未变化时不重复写库，但调用方仍会写一条可见的明细。 */
    private void markMissing(Long tenantId, Long idSourceId, OrgEntity org, boolean disable,
                            long children, long members, String operator, String reason) {
        boolean alreadyMarked = isMissingInSource(org.getExtra());
        if (!disable && alreadyMarked) {
            return;
        }
        Map<String, Object> extra = new LinkedHashMap<>(JsonUtils.toMap(org.getExtra()));
        Map<String, Object> marker = new LinkedHashMap<>();
        marker.put("idSourceId", idSourceId);
        marker.put("markedAt", LocalDateTime.now().toString());
        extra.put(EXTRA_MISSING_IN_SOURCE, marker);

        OrgEntity update = new OrgEntity();
        update.setId(org.getId());
        update.setExtra(JsonUtils.toJson(extra));
        if (disable) {
            update.setStatus(STATUS_DISABLED);
        }
        update.setUpdatedBy(operator == null || operator.isBlank() ? null : operator);
        orgMapper.updateById(update);

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("idSourceId", idSourceId);
        detail.put("disabled", disable);
        detail.put("activeChildren", (int) children);
        detail.put("activeMembers", (int) members);
        detail.put("reason", reason);
        audit(tenantId, "org.missing_in_source", org.getId(), org.getName(), detail);
        log.info("组织在全量同步中未出现 sourceId={} orgId={} externalId={} disabled={} reason={}",
                idSourceId, org.getId(), org.getExternalId(), disable, reason);
    }

    /** 在用（ACTIVE）的直接下级组织数。停用的子组织不算：它们已经不再承担任何现实语义。 */
    private long countActiveChildren(Long tenantId, Long orgId) {
        Long count = orgMapper.selectCount(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getTenantId, tenantId)
                .eq(OrgEntity::getParentId, orgId)
                .eq(OrgEntity::getStatus, STATUS_ACTIVE));
        return count == null ? 0L : count;
    }

    /** {@code extra} 里有没有「源侧已消失」标记。 */
    static boolean isMissingInSource(String extra) {
        return JsonUtils.toMap(extra).containsKey(EXTRA_MISSING_IN_SOURCE);
    }

    /** 去掉标记后的 {@code extra}；空了就返回 null，不留一个 {@code {}} 在库里。 */
    private static String withoutMissingMarker(String extra) {
        Map<String, Object> values = new LinkedHashMap<>(JsonUtils.toMap(extra));
        values.remove(EXTRA_MISSING_IN_SOURCE);
        return values.isEmpty() ? null : JsonUtils.toJson(values);
    }

    private List<Long> parsePathIds(String path) {
        List<Long> ids = new ArrayList<>();
        if (path == null || path.isBlank()) {
            return ids;
        }
        for (String part : path.split("/")) {
            if (!part.isBlank()) {
                try {
                    ids.add(Long.parseLong(part));
                } catch (NumberFormatException ignored) {
                    log.warn("invalid org path segment: {}", part);
                }
            }
        }
        return ids;
    }

    private String buildPath(OrgEntity parent, Long id) {
        if (parent == null || parent.getPath() == null || parent.getPath().isEmpty()) {
            return "/" + id + "/";
        }
        return parent.getPath() + id + "/";
    }

    private void applyRequest(OrgEntity entity, OrgSaveRequest request) {
        entity.setCode(request.getCode());
        entity.setName(request.getName());
        if (request.getType() != null) {
            entity.setType(request.getType());
        }
        if (request.getSortNo() != null) {
            entity.setSortNo(request.getSortNo());
        }
        // 这三列在 DDL 上可空，且控制台表单均渲染它们，因此留空只有一种含义：清除该值。
        // 归一为 null 使清空只有一种表示形式，否则表单清空电话会向库中写入空字符串，
        // 列表显示为空而导出与同步携带 ''，两处判定无法一致。
        // 实际落库的 SET NULL 由 update 中的 clearOrgColumns 完成，NOT_NULL 策略下写 null 不产生写入。
        entity.setLeaderUserId(request.getLeaderUserId());
        entity.setPhone(emptyToNull(request.getPhone()));
        entity.setEmail(emptyToNull(request.getEmail()));
        if (request.getStatus() != null) {
            entity.setStatus(request.getStatus());
        }
    }

    private boolean existsByCode(Long tenantId, String code, Long excludeId) {
        Long count = orgMapper.selectCount(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getTenantId, tenantId)
                .eq(OrgEntity::getCode, code)
                .ne(excludeId != null, OrgEntity::getId, excludeId));
        return count != null && count > 0;
    }

    private void audit(Long tenantId, String eventType, Long targetId, String targetName, Map<String, Object> detail) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.ORG_ADMIN)
                .eventType(eventType)
                .targetType("ORG")
                .targetId(String.valueOf(targetId))
                .targetName(targetName)
                .detail(detail)
                .build());
    }

    /** 供 UserDirectoryPort 使用的组织负责人查询。 */
    public java.util.Optional<Long> findLeader(Long orgId) {
        OrgEntity org = orgId == null ? null : orgMapper.selectById(orgId);
        return org == null ? java.util.Optional.empty() : java.util.Optional.ofNullable(org.getLeaderUserId());
    }
}
