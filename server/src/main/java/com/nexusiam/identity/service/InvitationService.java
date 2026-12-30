package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.identity.dto.InvitationQuery;
import com.nexusiam.identity.dto.InvitationUpsertRequest;
import com.nexusiam.identity.dto.InvitationVO;
import com.nexusiam.identity.entity.InvitationEntity;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.mapper.InvitationMapper;
import com.nexusiam.identity.mapper.OrgMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 注册邀请码：将自助注册的许可范围由租户级开关细化到指定人群。
 *
 * <p>与 {@code nxi_login_page_config.allow_self_register} 的关系是「与」而不是「或」：
 * 注册页关闭时，持有有效邀请码同样无法注册。是否强制要求邀请码沿用页面配置中
 * {@code register_fields} 的必填标记（字段名 {@code invitationCode}），
 * 不新增策略列，该机制本身即用于按租户决定注册字段是否必填。</p>
 *
 * <p>匿名注册路径上的三个方法（{@link #resolveForRegister}、{@link #consume}、
 * {@link #grantDefaultRoles}）刻意分开：校验必须发生在建号之前，核销必须发生在建号之后，
 * 其间失败由 {@code RegisterService.rollbackRegistration} 补偿。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class InvitationService {

    /** 12 位、去掉易混字符的字母数字（{@code CodecUtils.ALNUM} 已剔除 I/O/l/0/1），便于口头与纸面转交。 */
    private static final int GENERATED_CODE_LENGTH = 12;
    private static final int MAX_CODE_TRIES = 5;
    private static final int QUOTA_MAX = 1_000_000;
    private static final int ROLES_COLUMN_WIDTH = 512;

    /**
     * 无效邀请码对外统一一条文案。注册入口匿名：区分「不存在」「已停用」「已过期」「配额用完」
     * 会让该接口成为邀请码枚举器，攻击者可凭响应差异确认猜中了真实存在的码。真实原因只进服务端日志。
     */
    private static final String INVALID_CODE_MESSAGE = "邀请码无效或已失效，请联系管理员获取新的邀请码";

    private final InvitationMapper invitationMapper;
    private final OrgMapper orgMapper;
    private final RoleService roleService;
    private final AuthorizationQueryPort authorizationQueryPort;
    private final AuditService auditService;

    /**
     * 通过校验的邀请码快照，交给注册流程决定落地组织、用户类型与默认角色。
     *
     * <p>刻意不带配额与状态：那两件事由 {@link #consume} 的原子 SQL 在写库那一刻重新判定，
     * 拿一份几十毫秒前的快照去放行等于没判。</p>
     */
    public record Invitation(Long id, String code, String name, Long defaultOrgId,
                             String defaultRoles, String userType) {
    }

    // ============================== 控制台 CRUD ==============================

    public PageResult<InvitationVO> page(Long tenantId, InvitationQuery query) {
        Page<InvitationEntity> page = invitationMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()),
                new LambdaQueryWrapper<InvitationEntity>()
                        .eq(InvitationEntity::getTenantId, tenantId)
                        .eq(hasText(query.getStatus()), InvitationEntity::getStatus, upper(query.getStatus()))
                        .and(hasText(query.getKeyword()), w -> w
                                .like(InvitationEntity::getCode, query.getKeyword()).or()
                                .like(InvitationEntity::getName, query.getKeyword()))
                        // 与核销 SQL 共用同一份谓词字面量，避免「筛出来说可用、注册说无效」
                        .apply(Boolean.TRUE.equals(query.getUsable()), InvitationMapper.USABLE_PREDICATE)
                        .orderByDesc(InvitationEntity::getId));
        return PageResult.of(page.getRecords().stream().map(InvitationVO::from).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    public InvitationVO get(Long tenantId, Long id) {
        return InvitationVO.from(requireOwned(tenantId, id));
    }

    @Transactional(rollbackFor = Exception.class)
    public Long create(Long tenantId, InvitationUpsertRequest request) {
        String code = hasText(request.getCode()) ? request.getCode().trim() : generateCode(tenantId);
        if (existsByCode(tenantId, code, null)) {
            throw new BizException(ErrorCode.CONFLICT, "邀请码已存在: " + code);
        }
        String roles = resolveRoles(tenantId, request.getDefaultRoles());
        Long orgId = resolveOrg(tenantId, request.getDefaultOrgId());
        InvitationEntity entity = InvitationEntity.builder()
                .tenantId(tenantId)
                .code(code)
                .name(request.getName().trim())
                .quota(quotaOf(request.getQuota()))
                .usedCount(0)
                .defaultOrgId(orgId)
                .defaultRoles(roles)
                .userType(upper(request.getUserType()))
                .expireAt(request.getExpireAt())
                .status(hasText(request.getStatus()) ? upper(request.getStatus()) : InvitationEntity.STATUS_ACTIVE)
                .remark(request.getRemark())
                .createdBy(SecurityUtils.currentUsername())
                .build();
        try {
            invitationMapper.insert(entity);
        } catch (DuplicateKeyException e) {
            throw new BizException(ErrorCode.CONFLICT, "邀请码已存在: " + code);
        }
        audit(tenantId, "invitation.created", entity.getId(), entity.getName(), Map.of(
                "code", code, "quota", entity.getQuota(), "defaultOrgId", String.valueOf(orgId),
                "defaultRoles", roles == null ? "" : roles));
        return entity.getId();
    }

    /**
     * 更新邀请码。
     *
     * <p>逐列显式 SET 而不是 {@code updateById}：全局 {@code update-strategy=not_null} 会跳过实体上
     * 为 null 的字段，于是默认组织、默认角色、失效时间只要设过一次就再也清不掉。默认角色清不掉是安全问题 ——
     * 一个已经下线的角色会继续被授予之后每一个凭此码注册的人，而界面上看不出它还在生效。
     * 代价是「没填就是清空」，控制台编辑弹窗回填的是整条记录。</p>
     *
     * <p>{@code code} 与 {@code usedCount} 不在可改之列：前者是已经发出去的凭据，改了等于让拿到旧码的人
     * 全部失效；后者是核销计数，只由原子 SQL 增减。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public void update(Long tenantId, Long id, InvitationUpsertRequest request) {
        InvitationEntity existing = requireOwned(tenantId, id);
        String roles = resolveRoles(tenantId, request.getDefaultRoles());
        Long orgId = resolveOrg(tenantId, request.getDefaultOrgId());
        invitationMapper.update(null, new LambdaUpdateWrapper<InvitationEntity>()
                .eq(InvitationEntity::getId, id)
                .eq(InvitationEntity::getTenantId, tenantId)
                .set(InvitationEntity::getName, request.getName().trim())
                .set(InvitationEntity::getQuota, quotaOf(request.getQuota()))
                .set(InvitationEntity::getDefaultOrgId, orgId)
                .set(InvitationEntity::getDefaultRoles, roles)
                .set(InvitationEntity::getUserType, upper(request.getUserType()))
                .set(InvitationEntity::getExpireAt, request.getExpireAt())
                .set(InvitationEntity::getStatus, hasText(request.getStatus())
                        ? upper(request.getStatus()) : existing.getStatus())
                .set(InvitationEntity::getRemark, request.getRemark())
                // update(null, wrapper) 交不出实体，AutoFillHandler.updateFill 不会触发
                .set(InvitationEntity::getUpdatedAt, LocalDateTime.now()));
        audit(tenantId, "invitation.updated", id, existing.getName(), Map.of(
                "code", existing.getCode(), "quota", quotaOf(request.getQuota()),
                "defaultOrgId", String.valueOf(orgId), "defaultRoles", roles == null ? "" : roles));
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long id) {
        InvitationEntity entity = requireOwned(tenantId, id);
        invitationMapper.deleteById(id);
        audit(tenantId, "invitation.deleted", id, entity.getName(), Map.of("code", entity.getCode()));
    }

    @Transactional(rollbackFor = Exception.class)
    public void changeStatus(Long tenantId, Long id, String status) {
        InvitationEntity entity = requireOwned(tenantId, id);
        String target = upper(status);
        if (!InvitationEntity.STATUS_ACTIVE.equals(target) && !InvitationEntity.STATUS_DISABLED.equals(target)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "status 只能是 ACTIVE 或 DISABLED，当前: " + status);
        }
        if (target.equals(entity.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "邀请码已经处于 " + target + " 状态");
        }
        invitationMapper.update(null, new LambdaUpdateWrapper<InvitationEntity>()
                .eq(InvitationEntity::getId, id)
                .eq(InvitationEntity::getTenantId, tenantId)
                .set(InvitationEntity::getStatus, target)
                .set(InvitationEntity::getUpdatedAt, LocalDateTime.now()));
        audit(tenantId, "invitation.status_changed", id, entity.getName(),
                Map.of("code", entity.getCode(), "from", entity.getStatus(), "to", target));
    }

    public InvitationEntity requireOwned(Long tenantId, Long id) {
        InvitationEntity entity = id == null ? null : invitationMapper.selectOne(
                new LambdaQueryWrapper<InvitationEntity>()
                        .eq(InvitationEntity::getId, id)
                        .eq(InvitationEntity::getTenantId, tenantId)
                        .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "邀请码不存在: " + id);
        }
        return entity;
    }

    // ============================== 匿名注册路径 ==============================

    /**
     * 建号之前校验邀请码，返回落地默认值；未填写时返回 {@code null}（是否必填由页面配置决定）。
     *
     * <p>已填写但无效的邀请码一律拒绝，即使本页未将邀请码设为必填：静默忽略会使注册者认为
     * 已归入某个批次、某个部门并获得某些角色，而实际未发生任何授予。</p>
     *
     * <p>默认组织在保存时已校验存在性，此处再查一次是因为组织可能已被删除。查不到时<b>不写</b>该列
     * 而不使注册失败：组织只是落地建议，邀请码本身仍授权本次注册；内部组织 ID 也不应出现在
     * 面向匿名注册者的错误信息中。</p>
     */
    public Invitation resolveForRegister(Long tenantId, String rawCode) {
        String code = rawCode == null ? "" : rawCode.trim();
        if (code.isEmpty()) {
            return null;
        }
        InvitationEntity entity = invitationMapper.selectOne(new LambdaQueryWrapper<InvitationEntity>()
                .eq(InvitationEntity::getTenantId, tenantId)
                .eq(InvitationEntity::getCode, code)
                .last("LIMIT 1"));
        String reason = entity == null ? "不存在" : InvitationVO.unusableReasonOf(entity, LocalDateTime.now());
        if (reason != null) {
            log.info("[invitation] 注册邀请码被拒: tenantId={} reason={}", tenantId, reason);
            throw new BizException(ErrorCode.BAD_REQUEST, INVALID_CODE_MESSAGE);
        }
        Long orgId = entity.getDefaultOrgId();
        if (orgId != null && !orgExists(tenantId, orgId)) {
            log.warn("[invitation] 邀请码 {} 的默认组织 {} 已不存在，本次注册不写主组织", entity.getCode(), orgId);
            orgId = null;
        }
        return new Invitation(entity.getId(), entity.getCode(), entity.getName(),
                orgId, entity.getDefaultRoles(), entity.getUserType());
    }

    /**
     * 建号成功之后核销一次配额。
     *
     * <p>返回 0 说明在校验与核销之间配额被别的请求抢完、或码被停用/删除。此时抛异常，
     * 由调用方的补偿逻辑删掉刚建的用户 —— 绝不能「账号留下了、配额没扣」。</p>
     */
    public void consume(Long tenantId, Invitation invitation) {
        if (invitationMapper.consumeAtomically(tenantId, invitation.code()) == 0) {
            log.warn("[invitation] 邀请码核销失败(配额被抢占或已失效): tenantId={} code={}",
                    tenantId, invitation.code());
            throw new BizException(ErrorCode.BAD_REQUEST, INVALID_CODE_MESSAGE);
        }
    }

    /**
     * 核销之后回滚注册时归还配额，否则一次失败的注册会无效占用一个名额。
     *
     * <p>失败只记日志：调用点随后删除刚创建的用户，归还异常覆盖该步骤会留下占用用户名
     * 且无法激活的残留账号，其影响大于损失一个名额。</p>
     */
    public void release(Long tenantId, Invitation invitation) {
        try {
            invitationMapper.releaseAtomically(tenantId, invitation.code());
        } catch (RuntimeException e) {
            log.error("[invitation] 归还配额失败，需人工核对: tenantId={} code={} err={}",
                    tenantId, invitation.code(), e.getMessage());
        }
    }

    /**
     * 授予邀请码上配置的默认角色。
     *
     * <p>逐个授予、失败只记 warn，口径与 {@code FederationLoginService.grantDefaultRoles} 一致：
     * 互斥角色冲突不该把已经建好的账号毁掉，少一个角色比注册失败轻。角色不存在同样只跳过 ——
     * 保存时校验过，但角色可能在这之后被删。</p>
     */
    public void grantDefaultRoles(Long tenantId, Long userId, Invitation invitation) {
        for (String token : SubjectTypes.splitTokens(invitation.defaultRoles())) {
            Long roleId = SubjectTypes.parseId(token);
            if (roleId == null) {
                roleId = authorizationQueryPort.findRoleId(tenantId, token).orElse(null);
            }
            if (roleId == null) {
                log.warn("[invitation] 默认角色不存在，已跳过: tenantId={} code={} role={}",
                        tenantId, invitation.code(), token);
                continue;
            }
            try {
                authorizationQueryPort.grantRole(tenantId, SubjectTypes.USER, userId, roleId, null,
                        "INVITATION", "register");
            } catch (BizException e) {
                log.warn("[invitation] 默认角色授予失败，已跳过: tenantId={} userId={} code={} role={} err={}",
                        tenantId, userId, invitation.code(), token, e.getMessage());
            }
        }
    }

    // ============================== 内部 ==============================

    /** 随机码冲突时重新生成；连续生成均冲突表示该租户的编码空间接近饱和，需由管理员指定。 */
    private String generateCode(Long tenantId) {
        for (int attempt = 0; attempt < MAX_CODE_TRIES; attempt++) {
            String candidate = CodecUtils.randomAlphanumeric(GENERATED_CODE_LENGTH);
            if (!existsByCode(tenantId, candidate, null)) {
                return candidate;
            }
        }
        throw new BizException(ErrorCode.CONFLICT, "随机邀请码连续重复，请手工指定一个邀请码");
    }

    private boolean existsByCode(Long tenantId, String code, Long excludeId) {
        Long count = invitationMapper.selectCount(new LambdaQueryWrapper<InvitationEntity>()
                .eq(InvitationEntity::getTenantId, tenantId)
                .eq(InvitationEntity::getCode, code)
                .ne(excludeId != null, InvitationEntity::getId, excludeId));
        return count != null && count > 0;
    }

    private boolean orgExists(Long tenantId, Long orgId) {
        Long count = orgMapper.selectCount(new LambdaQueryWrapper<OrgEntity>()
                .eq(OrgEntity::getId, orgId)
                .eq(OrgEntity::getTenantId, tenantId));
        return count != null && count > 0;
    }

    private Long resolveOrg(Long tenantId, Long orgId) {
        if (orgId == null) {
            return null;
        }
        if (!orgExists(tenantId, orgId)) {
            throw new BizException(ErrorCode.ORG_NOT_FOUND, "默认组织不存在: " + orgId);
        }
        return orgId;
    }

    private int quotaOf(Integer requested) {
        if (requested == null) {
            return 1;
        }
        if (requested < 0 || requested > QUOTA_MAX) {
            throw new BizException(ErrorCode.BAD_REQUEST, "配额取值范围 0-" + QUOTA_MAX + "，当前: " + requested);
        }
        return requested;
    }

    /**
     * 默认角色归一化 + 存在性校验，与 {@code UpstreamIdpService.checkDefaultRoles} 同一套口径：
     * 只接受角色 ID 或角色编码，已删除的角色与别的租户的角色都算不存在。
     *
     * <p>在保存期就把真正要落库的那一份定死，运行期只按逗号切开 —— 两边规则分叉的表现是
     * 「保存时通过、注册时静默跳过」。</p>
     */
    private String resolveRoles(Long tenantId, List<String> roles) {
        if (roles == null || roles.isEmpty()) {
            return null;
        }
        Set<String> tokens = new LinkedHashSet<>();
        for (String role : roles) {
            if (hasText(role)) {
                tokens.add(role.trim());
            }
        }
        if (tokens.isEmpty()) {
            return null;
        }
        String joined = String.join(",", tokens);
        if (joined.length() > ROLES_COLUMN_WIDTH) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "默认角色过多，逗号拼接后超过列宽 " + ROLES_COLUMN_WIDTH);
        }
        Set<Long> ids = new LinkedHashSet<>();
        List<String> codes = new ArrayList<>();
        for (String token : tokens) {
            Long roleId = SubjectTypes.parseId(token);
            if (roleId == null) {
                codes.add(token);
            } else {
                ids.add(roleId);
            }
        }
        Set<Long> known = new LinkedHashSet<>();
        roleService.rolesByIds(tenantId, ids).forEach(role -> known.add(role.getId()));
        List<String> missing = new ArrayList<>();
        ids.forEach(roleId -> {
            if (!known.contains(roleId)) {
                missing.add(String.valueOf(roleId));
            }
        });
        codes.forEach(code -> {
            if (roleService.findRoleId(tenantId, code).isEmpty()) {
                missing.add(code);
            }
        });
        if (!missing.isEmpty()) {
            throw new BizException(ErrorCode.NOT_FOUND, "默认角色不存在或本租户不可见: " + missing
                    + "；只接受角色 ID 或角色编码，已删除的角色与别的租户的角色都算不存在");
        }
        return joined;
    }

    private void audit(Long tenantId, String eventType, Long targetId, String targetName,
                       Map<String, Object> detail) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.USER_ADMIN)
                .eventType(eventType)
                .targetType("INVITATION")
                .targetId(String.valueOf(targetId))
                .targetName(targetName)
                .detail(detail)
                .build());
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String upper(String value) {
        return hasText(value) ? value.trim().toUpperCase(Locale.ROOT) : null;
    }
}