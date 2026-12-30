package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.common.web.TenantPortalUrls;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.dto.StatusChangeRequest;
import com.nexusiam.identity.dto.TenantFederationSaveRequest;
import com.nexusiam.identity.dto.TenantSaveRequest;
import com.nexusiam.identity.dto.TenantVO;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.entity.TenantFederationEntity;
import com.nexusiam.identity.mapper.TenantFederationMapper;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.support.SubjectIdentity;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

@Slf4j
@Service
@RequiredArgsConstructor
public class TenantService {

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_SUSPENDED = "SUSPENDED";
    public static final String STATUS_ARCHIVED = "ARCHIVED";

    /** 平台级数据（{@code tenant_id = 0}）不属于任何真实租户，对外统一用这个编码标识。 */
    public static final String PLATFORM_TENANT_CODE = "platform";

    private static final Set<String> STATUSES = Set.of(STATUS_ACTIVE, STATUS_SUSPENDED, STATUS_ARCHIVED);
    /** 到期相关提示里的时间格式。只到分钟：秒级精度对「什么时候到期」没有信息量。 */
    private static final DateTimeFormatter EXPIRY_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");
    private static final Map<String, Set<String>> TRANSITIONS = Map.of(
            STATUS_ACTIVE, Set.of(STATUS_SUSPENDED, STATUS_ARCHIVED),
            STATUS_SUSPENDED, Set.of(STATUS_ACTIVE, STATUS_ARCHIVED),
            STATUS_ARCHIVED, Set.of()
    );

    private final TenantMapper tenantMapper;
    private final TenantFederationMapper federationMapper;
    private final UserMapper userMapper;
    private final DataCryptoService dataCryptoService;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final TenantResolverImpl tenantResolver;
    private final TenantPortalUrls portalUrls;
    /** 用户数 / 应用数 / 存储量 / 接口速率四类配额与用量快照的唯一出处。 */
    private final TenantQuotaService tenantQuotaService;

    @Transactional(rollbackFor = Exception.class)
    public Long create(TenantSaveRequest request) {
        requirePlatformAdmin();
        String code = request.getCode().trim().toLowerCase();
        if (existsByCode(code, null)) {
            throw new BizException(ErrorCode.CONFLICT, "租户编码已存在: " + code);
        }
        if (request.getDomain() != null && !request.getDomain().isBlank()
                && existsByDomain(request.getDomain().trim(), null)) {
            throw new BizException(ErrorCode.CONFLICT, "租户域名已被占用: " + request.getDomain());
        }
        TenantEntity entity = new TenantEntity();
        // 主体身份的两个缺省位先落上再走 applyRequest：「证件类型 + 号码」成对校验需要本行当前的
        // 类型才能判断只改号码一侧时拿什么配对；不预置时新建值为 null，报错会是「非法的证件类型: null」
        entity.setTenantType(SubjectIdentity.TYPE_ENTERPRISE);
        entity.setCredentialType(SubjectIdentity.CREDENTIAL_NONE);
        applyRequest(entity, request, code);
        entity.setStatus(STATUS_ACTIVE);
        if (entity.getSocialCreditCode() != null && existsByCreditCode(entity.getSocialCreditCode(), null)) {
            throw new BizException(ErrorCode.CONFLICT, "登记号码已被其它租户占用: " + entity.getSocialCreditCode());
        }
        if (entity.getPlan() == null) {
            entity.setPlan("STANDARD");
        }
        if (entity.getDefaultLocale() == null) {
            entity.setDefaultLocale("zh-CN");
        }
        // 四项配额缺省一律 0（不限）。列是 NOT NULL DEFAULT 0，这里再兜一次覆盖「请求显式传 null」：
        // applyRequest 只在非 null 时赋值，未填配额会带着 null 走下来，MyBatis-Plus 的 insert 原样送进 SQL
        if (entity.getMaxUsers() == null) {
            entity.setMaxUsers(0);
        }
        if (entity.getMaxApps() == null) {
            entity.setMaxApps(0);
        }
        if (entity.getMaxStorageBytes() == null) {
            entity.setMaxStorageBytes(0L);
        }
        if (entity.getMaxApiRpm() == null) {
            entity.setMaxApiRpm(0);
        }
        if (Boolean.TRUE.equals(request.getIsDefault())) {
            clearDefaultFlag();
            entity.setIsDefault(1);
        } else {
            entity.setIsDefault(0);
        }
        entity.setFederationEnabled(Boolean.TRUE.equals(request.getFederationEnabled()) ? 1 : 0);
        validateExpireAt(entity.getExpireAt(), Integer.valueOf(1).equals(entity.getIsDefault()));
        writeTenantRow(() -> tenantMapper.insert(entity));
        tenantResolver.evictAll();
        audit(AuditCategory.CONFIG, "tenant.created", "TENANT", entity.getId(), entity.getName(), null);
        eventPublisher.publish(IdentityEvent.of("tenant.created", entity.getId())
                .with("tenantCode", entity.getCode()).with("name", entity.getName()));
        return entity.getId();
    }

    @Transactional(rollbackFor = Exception.class)
    public void update(Long id, TenantSaveRequest request) {
        requirePlatformAdmin();
        TenantEntity entity = requireTenant(id);
        // 到期前的值：判断「这次更新是不是把一个到期租户续了回来」要用它，而 applyRequest 会覆写
        LocalDateTime previousExpireAt = entity.getExpireAt();
        ClearableSnapshot previous = ClearableSnapshot.of(entity);
        if (request.getDomain() != null && !request.getDomain().isBlank()
                && existsByDomain(request.getDomain().trim(), id)) {
            throw new BizException(ErrorCode.CONFLICT, "租户域名已被占用: " + request.getDomain());
        }
        applyRequest(entity, request, entity.getCode());
        if (entity.getSocialCreditCode() != null && existsByCreditCode(entity.getSocialCreditCode(), id)) {
            throw new BizException(ErrorCode.CONFLICT, "登记号码已被其它租户占用: " + entity.getSocialCreditCode());
        }
        if (Boolean.TRUE.equals(request.getIsDefault()) && !Integer.valueOf(1).equals(entity.getIsDefault())) {
            clearDefaultFlag();
            entity.setIsDefault(1);
        } else if (Boolean.FALSE.equals(request.getIsDefault())) {
            entity.setIsDefault(0);
        }
        if (request.getFederationEnabled() != null) {
            entity.setFederationEnabled(request.getFederationEnabled() ? 1 : 0);
        }
        validateExpireAt(entity.getExpireAt(), Integer.valueOf(1).equals(entity.getIsDefault()));
        boolean resumed = resumeIfRenewed(entity, previousExpireAt);
        writeTenantRow(() -> tenantMapper.updateById(entity));
        // 全局 update-strategy=not_null 会把实体上的 null 逐出 SET 子句，清空由这一步显式完成
        clearTenantColumns(id, entity, previous);
        tenantResolver.evictAll();
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("resumedFromExpiry", resumed);
        audit(AuditCategory.CONFIG, "tenant.updated", "TENANT", id, entity.getName(), detail);
        eventPublisher.publish(IdentityEvent.of("tenant.updated", id).with("tenantCode", entity.getCode())
                .with("resumedFromExpiry", resumed));
        if (resumed) {
            // 状态变更单独一条：运维查「这个租户什么时候又活了」时，不该去 diff 两条 updated 的字段
            Map<String, Object> statusDetail = new LinkedHashMap<>();
            statusDetail.put("from", STATUS_SUSPENDED);
            statusDetail.put("to", STATUS_ACTIVE);
            statusDetail.put("reason", "延长到期时间后自动恢复");
            statusDetail.put("auto", true);
            audit(AuditCategory.CONFIG, "tenant.status_changed", "TENANT", id, entity.getName(), statusDetail);
            eventPublisher.publish(IdentityEvent.of("tenant.status_changed", id)
                    .with("from", STATUS_SUSPENDED).with("to", STATUS_ACTIVE).with("auto", true));
        }
    }

    @Transactional(rollbackFor = Exception.class)
    public void changeStatus(Long id, StatusChangeRequest request) {
        requirePlatformAdmin();
        TenantEntity entity = requireTenant(id);
        String target = request.getStatus().trim().toUpperCase();
        if (!STATUSES.contains(target)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "非法的租户状态: " + target);
        }
        String current = entity.getStatus();
        if (!current.equals(target) && !TRANSITIONS.getOrDefault(current, Set.of()).contains(target)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "租户状态不允许从 " + current + " 变更为 " + target);
        }
        // 到期租户不允许手动恢复：改完状态马上又被判不可用，列表里会出现一行 ACTIVE 却打不开的
        // 租户。恢复的正确动作是延长或清空到期时间，那一步会把状态一并改回来
        if (STATUS_ACTIVE.equals(target) && entity.getExpireAt() != null
                && !entity.getExpireAt().isAfter(LocalDateTime.now())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "租户已于 " + EXPIRY_FORMAT.format(entity.getExpireAt())
                            + " 到期，请先把到期时间延长或清空，状态会随之恢复");
        }
        entity.setStatus(target);
        tenantMapper.updateById(entity);
        tenantResolver.evictAll();
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("from", current);
        detail.put("to", target);
        detail.put("reason", request.getReason());
        audit(AuditCategory.CONFIG, "tenant.status_changed", "TENANT", id, entity.getName(), detail);
        eventPublisher.publish(IdentityEvent.of("tenant.status_changed", id)
                .with("from", current).with("to", target).with("reason", request.getReason()));
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long id) {
        requirePlatformAdmin();
        TenantEntity entity = requireTenant(id);
        if (Integer.valueOf(1).equals(entity.getIsDefault())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "默认租户不允许删除");
        }
        long userCount = userMapper.countByTenant(id);
        if (userCount > 0) {
            throw new BizException(ErrorCode.CONFLICT, "租户下仍有 " + userCount + " 个用户，无法删除");
        }
        tenantMapper.deleteById(id);
        tenantResolver.evictAll();
        audit(AuditCategory.CONFIG, "tenant.deleted", "TENANT", id, entity.getName(), null);
        eventPublisher.publish(IdentityEvent.of("tenant.deleted", id).with("tenantCode", entity.getCode()));
    }

    @Transactional(rollbackFor = Exception.class)
    public void markDefault(Long id) {
        requirePlatformAdmin();
        TenantEntity entity = requireTenant(id);
        clearDefaultFlag();
        entity.setIsDefault(1);
        tenantMapper.updateById(entity);
        tenantResolver.evictAll();
        audit(AuditCategory.CONFIG, "tenant.mark_default", "TENANT", id, entity.getName(), null);
        eventPublisher.publish(IdentityEvent.of("tenant.updated", id).with("isDefault", true));
    }

    public TenantVO get(Long id) {
        return toVO(requireTenant(id));
    }

    /**
     * 平台管理员「以某个租户的身份操作」的服务端确认与留痕。切换本身是浏览器侧的请求头
     * （{@code X-Act-As-Tenant}），服务端不持有状态：这里只确认目标租户存在且可用并记审计，
     * 否则事后只能看到数据被改过、查不出是谁以谁的身份改的。
     *
     * <p>记录落在<b>平台租户</b>（{@code tenant_id = 0}）而不是目标租户：这是一次平台级权限的使用，
     * 平台审计员要能在一条链上看到全部切换；后续具体操作落进目标租户的审计链。</p>
     */
    public TenantVO actAs(Long id) {
        requirePlatformAdmin();
        TenantEntity entity = requireTenant(id);
        // 到期先于状态判：到期会被 TenantExpiryTask 自动置成 SUSPENDED，两个条件同时成立，
        // 先判状态会把「续期即可」退化成「解除封禁」。这里是切租户路径的收口，
        // ActAsTenantFilter 会再拦一遍，服务端确认不能比它更宽松
        if (entity.getExpireAt() != null && !entity.getExpireAt().isAfter(LocalDateTime.now())) {
            throw new BizException(ErrorCode.TENANT_EXPIRED,
                    "租户 " + entity.getName() + " 已于 " + EXPIRY_FORMAT.format(entity.getExpireAt())
                            + " 到期，延长到期时间后才能切换过去操作");
        }
        if (!STATUS_ACTIVE.equals(entity.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "租户 " + entity.getName() + " 当前为 " + entity.getStatus() + "，不能切换过去操作");
        }
        // 切到自己所属的租户等于没切，记一条只会淹没真正的跨租户切换；过滤器的归一化已保证这种
        // 情况不产生 acting 状态，再记审计会与上下文对不上。比的是 homeTenantId() 而不是
        // TenantContext.tenantId()：物理租户可被 X-Tenant-Code 改写（平台管理员在等值断言上被豁免），
        // 归属租户永远取自主体
        if (entity.getId().equals(SecurityUtils.homeTenantId())) {
            log.debug("切换目标与主体归属租户相同，跳过审计: tenantId={}", entity.getId());
            return toVO(entity);
        }
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("targetTenantId", entity.getId());
        detail.put("targetTenantCode", entity.getCode());
        // 归属租户，不是物理租户：这条记录要回答「谁从他自己的租户切到了目标租户」，
        // 而物理租户在平台管理员身上是可以被请求头带偏的
        detail.put("actorHomeTenantId", SecurityUtils.homeTenantId());
        audit(AuditCategory.CONFIG, "tenant.act_as", "TENANT", entity.getId(), entity.getName(), detail);
        return toVO(entity);
    }

    public PageResult<TenantVO> page(PageQuery query, String status, String type) {
        String keyword = query.getKeyword();
        // 类型过滤不校验取值：非法值得到空列表，与 status 过滤一致。下拉框选项即词表，
        // 词表外的值只可能是对端写错，空列表已足够表达「没有这种租户」
        String tenantType = SubjectIdentity.normalizeType(type);
        String creditCode = SubjectIdentity.normalizeCode(keyword);
        LambdaQueryWrapper<TenantEntity> wrapper = new LambdaQueryWrapper<TenantEntity>()
                .eq(status != null && !status.isBlank(), TenantEntity::getStatus, status)
                .eq(tenantType != null, TenantEntity::getTenantType, tenantType)
                .and(keyword != null, w -> w
                        .like(TenantEntity::getCode, keyword).or()
                        .like(TenantEntity::getName, keyword).or()
                        .like(TenantEntity::getDomain, keyword).or()
                        .like(TenantEntity::getLegalName, keyword).or()
                        // 号码只走精确匹配：库里存的是去空白、大写的归一值，
                        // LIKE 片段既筛不准也用不上索引
                        .eq(creditCode != null, TenantEntity::getSocialCreditCode, creditCode))
                .orderByDesc(TenantEntity::getId);
        Page<TenantEntity> page = tenantMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper);
        return PageResult.of(page.getRecords().stream().map(this::toVO).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    public TenantEntity requireTenant(Long id) {
        TenantEntity entity = id == null ? null : tenantMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.TENANT_NOT_FOUND, "租户不存在: " + id);
        }
        return entity;
    }

    /**
     * 租户编码；{@code tenant_id = 0}（平台级数据）返回 {@link #PLATFORM_TENANT_CODE}。
     *
     * <p>与 {@link #requireTenant} 的差别是查不到返回 null：开放 API 回填响应字段时，属于已删除租户
     * 的历史数据不应让整页数据 500。走租户解析器的 60 秒本地缓存，同一租户的一页数据只查一次库。</p>
     */
    public String codeOf(Long tenantId) {
        if (tenantId == null) {
            return null;
        }
        if (tenantId == TenantContext.PLATFORM_TENANT_ID) {
            return PLATFORM_TENANT_CODE;
        }
        return tenantResolver.resolveById(tenantId)
                .map(TenantResolver.TenantInfo::code)
                .orElse(null);
    }

    /**
     * 用户配额校验，{@code max_users = 0} 表示不限。
     *
     * <p><b>只做转交，判定在 {@link TenantQuotaService}</b>：四类配额共用「0 = 不限、超限抛
     * {@link ErrorCode#QUOTA_EXCEEDED}」的口径，另写一份会在错误码或文案上漂移，
     * 而调用方（{@code UserService}）只认这个方法名。</p>
     */
    public void checkUserQuota(Long tenantId) {
        tenantQuotaService.checkUserQuota(tenantId);
    }

    /**
     * 用量快照：四类配额的「已用 / 上限」加租户状态。
     *
     * <p>字段由 {@link TenantQuotaService#usage(Long)} 一次算齐（{@code userCount/maxUsers}、
     * {@code appCount/maxApps}、{@code storageBytes/maxStorageBytes}、{@code apiRpmCount/maxApiRpm}），
     * 这里只补 {@code status}：配额服务不涉及租户状态机。</p>
     */
    public Map<String, Object> stats(Long id) {
        TenantEntity tenant = requireTenant(id);
        Map<String, Object> stats = new LinkedHashMap<>(tenantQuotaService.usage(id));
        stats.put("status", tenant.getStatus());
        return stats;
    }

    // ============================== 跨租户联邦 ==============================

    @Transactional(rollbackFor = Exception.class)
    public Long createFederation(TenantFederationSaveRequest request) {
        requirePlatformAdmin();
        if (request.getHomeTenantId().equals(request.getGuestTenantId())) {
            throw new BizException(ErrorCode.BAD_REQUEST, "home 租户与 guest 租户不能相同");
        }
        requireTenant(request.getHomeTenantId());
        TenantEntity guest = requireTenant(request.getGuestTenantId());
        if (!Integer.valueOf(1).equals(guest.getFederationEnabled())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "目标租户未开启跨租户联邦");
        }
        Long exists = federationMapper.selectCount(new LambdaQueryWrapper<TenantFederationEntity>()
                .eq(TenantFederationEntity::getHomeTenantId, request.getHomeTenantId())
                .eq(TenantFederationEntity::getGuestTenantId, request.getGuestTenantId()));
        if (exists != null && exists > 0) {
            throw new BizException(ErrorCode.CONFLICT, "该租户对的联邦授权已存在");
        }
        TenantFederationEntity entity = new TenantFederationEntity();
        entity.setHomeTenantId(request.getHomeTenantId());
        entity.setGuestTenantId(request.getGuestTenantId());
        entity.setAllowedAppIds(joinLongs(request.getAllowedAppIds()));
        entity.setAllowedRoleCodes(joinStrings(request.getAllowedRoleCodes()));
        entity.setSessionTtlSeconds(request.getSessionTtlSeconds() == null ? 3600 : request.getSessionTtlSeconds());
        entity.setStatus(request.getStatus() == null ? STATUS_ACTIVE : request.getStatus().toUpperCase());
        federationMapper.insert(entity);
        audit(AuditCategory.CONFIG, "tenant.federation.created", "TENANT_FEDERATION", entity.getId(),
                request.getHomeTenantId() + "->" + request.getGuestTenantId(), null);
        eventPublisher.publish(IdentityEvent.of("tenant.federation.created", request.getHomeTenantId())
                .with("guestTenantId", request.getGuestTenantId()));
        return entity.getId();
    }

    @Transactional(rollbackFor = Exception.class)
    public void updateFederation(Long id, TenantFederationSaveRequest request) {
        requirePlatformAdmin();
        TenantFederationEntity entity = requireFederation(id);
        if (request.getAllowedAppIds() != null) {
            entity.setAllowedAppIds(joinLongs(request.getAllowedAppIds()));
        }
        if (request.getAllowedRoleCodes() != null) {
            entity.setAllowedRoleCodes(joinStrings(request.getAllowedRoleCodes()));
        }
        if (request.getSessionTtlSeconds() != null) {
            entity.setSessionTtlSeconds(request.getSessionTtlSeconds());
        }
        if (request.getStatus() != null) {
            entity.setStatus(request.getStatus().toUpperCase());
        }
        federationMapper.updateById(entity);
        audit(AuditCategory.CONFIG, "tenant.federation.updated", "TENANT_FEDERATION", id, null, null);
        eventPublisher.publish(IdentityEvent.of("tenant.federation.updated", entity.getHomeTenantId())
                .with("guestTenantId", entity.getGuestTenantId()));
    }

    @Transactional(rollbackFor = Exception.class)
    public void deleteFederation(Long id) {
        requirePlatformAdmin();
        TenantFederationEntity entity = requireFederation(id);
        federationMapper.deleteById(id);
        audit(AuditCategory.CONFIG, "tenant.federation.deleted", "TENANT_FEDERATION", id, null, null);
        eventPublisher.publish(IdentityEvent.of("tenant.federation.deleted", entity.getHomeTenantId())
                .with("guestTenantId", entity.getGuestTenantId()));
    }

    public List<TenantFederationEntity> listFederations(Long homeTenantId, Long guestTenantId) {
        return federationMapper.selectList(new LambdaQueryWrapper<TenantFederationEntity>()
                .eq(homeTenantId != null, TenantFederationEntity::getHomeTenantId, homeTenantId)
                .eq(guestTenantId != null, TenantFederationEntity::getGuestTenantId, guestTenantId)
                .orderByDesc(TenantFederationEntity::getId));
    }

    public TenantFederationEntity findActiveFederation(Long homeTenantId, Long guestTenantId) {
        return federationMapper.selectOne(new LambdaQueryWrapper<TenantFederationEntity>()
                .eq(TenantFederationEntity::getHomeTenantId, homeTenantId)
                .eq(TenantFederationEntity::getGuestTenantId, guestTenantId)
                .eq(TenantFederationEntity::getStatus, STATUS_ACTIVE)
                .last("LIMIT 1"));
    }

    public TenantFederationEntity requireFederation(Long id) {
        TenantFederationEntity entity = id == null ? null : federationMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "联邦授权不存在: " + id);
        }
        return entity;
    }

    // ============================== 内部方法 ==============================

    private void applyRequest(TenantEntity entity, TenantSaveRequest request, String code) {
        entity.setCode(code);
        entity.setName(request.getName());
        if (request.getDisplayName() != null) {
            entity.setDisplayName(request.getDisplayName());
        }
        if (request.getPlan() != null) {
            entity.setPlan(request.getPlan());
        }
        if (request.getDefaultLocale() != null) {
            entity.setDefaultLocale(request.getDefaultLocale());
        }
        // 域名、三个联系方式与登记全称按整份表单取值：null = 没提这一列，保持原值；空白 = 去掉值。
        // 判据是控制台确实渲染了这几格（{@code TenantsPage.tsx} 的 fields），写回 NULL 由
        // clearTenantColumns 完成
        if (request.getDomain() != null) {
            entity.setDomain(trimToNull(request.getDomain()));
        }
        if (request.getLegalName() != null) {
            entity.setLegalName(trimToNull(request.getLegalName()));
        }
        if (request.getContactName() != null) {
            entity.setContactName(encrypt(request.getContactName()));
        }
        if (request.getContactEmail() != null) {
            entity.setContactEmail(encrypt(request.getContactEmail()));
        }
        if (request.getContactPhone() != null) {
            entity.setContactPhone(encrypt(request.getContactPhone()));
        }
        applySubjectFields(entity, request);
        if (request.getMaxUsers() != null) {
            entity.setMaxUsers(request.getMaxUsers());
        }
        if (request.getMaxApps() != null) {
            entity.setMaxApps(request.getMaxApps());
        }
        if (request.getMaxStorageBytes() != null) {
            entity.setMaxStorageBytes(request.getMaxStorageBytes());
        }
        if (request.getMaxApiRpm() != null) {
            entity.setMaxApiRpm(request.getMaxApiRpm());
        }
        // 日期字段整体覆盖：null 即「不设到期」。表单整份提交，清空日期控件后前端传显式 null；
        // 若按「null 表示不修改」处理，到期时间设过之后就只能改数据库才能取消
        entity.setExpireAt(request.getExpireAt());
        if (request.getRemark() != null) {
            entity.setRemark(request.getRemark());
        }
    }

    /**
     * 主体身份三件套：租户类型、证件类型、登记号码。归一与成对校验都走这一个入口。
     *
     * <p><b>类型与号码必须成对校验</b>：号码为空时证件类型只能是 {@code NONE}；只传号码未传类型时
     * 要拿本行已存的类型配对。分开校验只能看到请求的一半信息，会写入「清空号码但留着 USCC」这类
     * 自相矛盾的行。
     *
     * <p><b>号码存归一值</b>（去掉所有空白、转大写）：合同上的信用代码常每 6 位断一次，而
     * {@code uk_tenant_credit} 与对外核对都按整串比对，留空格会变成两条不同记录、查不出该主体已开过
     * 租户。展示的分组格式交给前端，库里只保留一种写法。</p>
     */
    private void applySubjectFields(TenantEntity entity, TenantSaveRequest request) {
        if (request.getTenantType() != null && !request.getTenantType().isBlank()) {
            String tenantType = SubjectIdentity.normalizeType(request.getTenantType());
            requireValid(SubjectIdentity.validateType(tenantType));
            entity.setTenantType(tenantType);
        }
        if (request.getCredentialType() == null && request.getSocialCreditCode() == null) {
            return;
        }
        String code = request.getSocialCreditCode() == null
                ? entity.getSocialCreditCode()
                : SubjectIdentity.normalizeCode(request.getSocialCreditCode());
        String credentialType = SubjectIdentity.normalizeType(request.getCredentialType());
        if (credentialType == null) {
            // 号码被清空时把类型一并落成 NONE；号码有值时沿用本行类型，让下面的校验去拒「NONE + 有号码」
            credentialType = code == null ? SubjectIdentity.CREDENTIAL_NONE : entity.getCredentialType();
        }
        requireValid(SubjectIdentity.validateCredential(credentialType, code));
        entity.setCredentialType(credentialType);
        entity.setSocialCreditCode(code);
    }

    /** 词表与格式校验的失败统一换成 400，文案由 {@link SubjectIdentity} 出，这里不再套一层。 */
    private static void requireValid(String error) {
        if (error != null) {
            throw new BizException(ErrorCode.BAD_REQUEST, error);
        }
    }

    private static String trimToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    /**
     * 将表单中被清空的列写回 NULL。全局 {@code update-strategy: not_null}
     * （{@code application.yml} 的 db-config）会将实体上为 null 的字段排除出 SET 子句，
     * {@code updateById} 因此无法清空任何值，{@code expireAt} 同理。
     *
     * <p><b>不在实体上标注 {@code @TableField(updateStrategy = ALWAYS)}</b>：该开关按列全局生效，
     * 而本类有 {@link #clearDefaultFlag()} 这类只带 is_default 的部分更新，ALWAYS 会使其同时清空
     * 默认租户行的登记号码、联系方式与到期时间。
     *
     * <p>只有 {@link #update} 调用本方法，它是本页可空列唯一的整份提交入口（控制台 PUT）；状态流转与设为默认
     * 使用从库中读出的完整实体，不经该路径。判据是原有值而当前无值，而不是当前为 null：
     * {@code entity} 从库中读出后修改，多数租户本来没有登记全称与联系方式，按后者判断会使每次保存
     * 都多发一条 UPDATE。
     *
     * <p>{@code update(null, wrapper)} 不带实体，自动填充不触发：{@code updated_at} 有 DDL 上的
     * {@code ON UPDATE CURRENT_TIMESTAMP}，{@code updated_by} 没有，必须显式 SET，且仅在能取得操作人
     * 时 SET，无条件写 null 会清除该列。</p>
     */
    private void clearTenantColumns(Long id, TenantEntity entity, ClearableSnapshot previous) {
        boolean clearDomain = previous.domain() && entity.getDomain() == null;
        boolean clearLegalName = previous.legalName() && entity.getLegalName() == null;
        boolean clearContactName = previous.contactName() && entity.getContactName() == null;
        boolean clearContactEmail = previous.contactEmail() && entity.getContactEmail() == null;
        boolean clearContactPhone = previous.contactPhone() && entity.getContactPhone() == null;
        boolean clearCreditCode = previous.creditCode() && entity.getSocialCreditCode() == null;
        boolean clearExpireAt = previous.expireAt() && entity.getExpireAt() == null;
        if (!clearDomain && !clearLegalName && !clearContactName && !clearContactEmail
                && !clearContactPhone && !clearCreditCode && !clearExpireAt) {
            return;
        }
        String operator = SecurityUtils.currentUsername();
        tenantMapper.update(null, new LambdaUpdateWrapper<TenantEntity>()
                .eq(TenantEntity::getId, id)
                .set(clearDomain, TenantEntity::getDomain, null)
                .set(clearLegalName, TenantEntity::getLegalName, null)
                .set(clearContactName, TenantEntity::getContactName, null)
                .set(clearContactEmail, TenantEntity::getContactEmail, null)
                .set(clearContactPhone, TenantEntity::getContactPhone, null)
                .set(clearCreditCode, TenantEntity::getSocialCreditCode, null)
                .set(clearExpireAt, TenantEntity::getExpireAt, null)
                .set(TenantEntity::getUpdatedAt, LocalDateTime.now())
                .set(operator != null, TenantEntity::getUpdatedBy, operator));
    }

    /** {@code nxi_tenant} 上 7 列可空字段在一次编辑<b>之前</b>是否有值。 */
    private record ClearableSnapshot(boolean domain, boolean legalName, boolean contactName, boolean contactEmail,
                                     boolean contactPhone, boolean creditCode, boolean expireAt) {

        static ClearableSnapshot of(TenantEntity entity) {
            return new ClearableSnapshot(entity.getDomain() != null, entity.getLegalName() != null,
                    entity.getContactName() != null, entity.getContactEmail() != null,
                    entity.getContactPhone() != null, entity.getSocialCreditCode() != null,
                    entity.getExpireAt() != null);
        }
    }

    /**
     * 到期时间的准入校验，两条规则：
     *
     * <p><b>默认租户不允许设置到期</b>：它承接所有不带租户标识的请求，包括平台管理员的登录页与整个
     * 控制台。到期后 {@code TenantResolveFilter} 将每个请求拒绝为 403，而可修改日期的页面同样
     * 在被拒范围内，界面内没有任何恢复路径。
     *
     * <p><b>必须是未来时刻</b>：需要立即停止服务时应使用「挂起」，该动作明确且可恢复；填写过去的日期
     * 只会得到 {@code status=ACTIVE} 但不可用的租户。</p>
     */
    private void validateExpireAt(LocalDateTime expireAt, boolean asDefault) {
        if (expireAt == null) {
            return;
        }
        if (asDefault) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "默认租户不能设置到期时间：到期会拦住所有不带租户标识的请求，包括平台管理员登录");
        }
        if (!expireAt.isAfter(LocalDateTime.now())) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "到期时间必须晚于当前时间；要让租户立即停止服务请改用「挂起」");
        }
    }

    /**
     * 延长或清空到期时间时，一并恢复因到期而自动挂起的租户：{@code TenantExpiryTask} 到期会将状态
     * 置为 SUSPENDED 以便列表可见，若修改日期与恢复分成两个动作，其间会出现已续期但仍挂起的状态。
     * 此处合为一步，日期延长后服务立即恢复。
     *
     * <p>人工挂起且同时已到期在数据上无法区分（均为 SUSPENDED 与过去的 expireAt），本操作按
     * 延后日期即表示恢复处理；确需维持挂起的，保存后再次挂起。
     *
     * <p>三个前置条件缺一不可：当前是 SUSPENDED（排除已归档终态与本来活跃的租户）、原本已过期、
     * 新到期时间为 null 或未来（保证是一次真正的续期）。</p>
     */
    private boolean resumeIfRenewed(TenantEntity entity, LocalDateTime previousExpireAt) {
        if (!STATUS_SUSPENDED.equals(entity.getStatus())) {
            return false;
        }
        LocalDateTime now = LocalDateTime.now();
        if (previousExpireAt == null || previousExpireAt.isAfter(now)) {
            return false;
        }
        LocalDateTime next = entity.getExpireAt();
        if (next != null && !next.isAfter(now)) {
            return false;
        }
        entity.setStatus(STATUS_ACTIVE);
        return true;
    }

    private String encrypt(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return dataCryptoService.encrypt(TenantContext.PLATFORM_TENANT_ID, value.trim());
    }

    private TenantVO toVO(TenantEntity entity) {
        TenantEntity copy = new TenantEntity();
        org.springframework.beans.BeanUtils.copyProperties(entity, copy);
        copy.setContactName(safeDecrypt(copy.getContactName()));
        copy.setContactEmail(safeDecrypt(copy.getContactEmail()));
        copy.setContactPhone(safeDecrypt(copy.getContactPhone()));
        TenantVO vo = TenantVO.from(copy);
        // 直接用本行编码，不再查解析器：一页几十行逐行查代价高；编码不合规时 portalBase 自行回落
        // 基址，安全性不依赖库里那行是否可信
        vo.setPortalUrl(portalUrls.portalBase(copy.getCode()));
        return vo;
    }

    private String safeDecrypt(String value) {
        if (value == null || value.isBlank()) {
            return value;
        }
        try {
            return dataCryptoService.decrypt(value);
        } catch (Exception e) {
            log.warn("decrypt tenant contact failed: {}", e.getMessage());
            return null;
        }
    }

    private boolean existsByCode(String code, Long excludeId) {
        Long count = tenantMapper.selectCount(new LambdaQueryWrapper<TenantEntity>()
                .eq(TenantEntity::getCode, code)
                .ne(excludeId != null, TenantEntity::getId, excludeId));
        return count != null && count > 0;
    }

    private boolean existsByDomain(String domain, Long excludeId) {
        Long count = tenantMapper.selectCount(new LambdaQueryWrapper<TenantEntity>()
                .eq(TenantEntity::getDomain, domain)
                .ne(excludeId != null, TenantEntity::getId, excludeId));
        return count != null && count > 0;
    }

    /**
     * 登记号码查重，入参必须是 {@link SubjectIdentity#normalizeCode} 之后的值。
     *
     * <p>无法阻止并发：两个同时提交可以都通过此处校验。最终保证来自 {@code uk_tenant_credit} 函数
     * 唯一键，唯一键冲突由 {@link #writeTenantRow} 转换为业务错误。仅靠 selectCount 查重而无数据库唯一键
     * 会写入重复值，{@code client_id} 上必须同样保留唯一键。</p>
     */
    private boolean existsByCreditCode(String code, Long excludeId) {
        Long count = tenantMapper.selectCount(new LambdaQueryWrapper<TenantEntity>()
                .eq(TenantEntity::getSocialCreditCode, code)
                .ne(excludeId != null, TenantEntity::getId, excludeId));
        return count != null && count > 0;
    }

    /**
     * 写入租户行，并把唯一索引撞键翻译回业务错误。
     *
     * <p>本表有 {@code uk_tenant_code} 与 {@code uk_tenant_credit} 两条唯一键，文案同时点到两者，
     * 不猜是哪一条：两条索引的处置办法相同（换一个值），猜错会引向另一个字段。少了这层翻译，
     * 「已被占用」会以 500 呈现，在网关日志里与程序缺陷无法区分。</p>
     */
    private static void writeTenantRow(Runnable write) {
        try {
            write.run();
        } catch (DuplicateKeyException e) {
            throw new BizException(ErrorCode.CONFLICT, "租户编码或登记号码已被占用，请换一个");
        }
    }

    private void clearDefaultFlag() {
        TenantEntity reset = new TenantEntity();
        reset.setIsDefault(0);
        tenantMapper.update(reset, new LambdaQueryWrapper<TenantEntity>()
                .eq(TenantEntity::getIsDefault, 1));
    }

    /**
     * 租户管理门禁的唯一出处：文案与判定只在这里，调用方（含 {@code TenantBootstrapService}）
     * 不另写一份，避免规则漂移。
     */
    public void requirePlatformAdmin() {
        if (!SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "租户管理仅平台管理员可操作");
        }
    }

    private String joinLongs(List<Long> values) {
        if (values == null || values.isEmpty()) {
            return null;
        }
        return values.stream().map(String::valueOf).collect(Collectors.joining(","));
    }

    private String joinStrings(List<String> values) {
        if (values == null || values.isEmpty()) {
            return null;
        }
        return String.join(",", values);
    }

    private void audit(AuditCategory category, String eventType, String targetType,
                       Long targetId, String targetName, Map<String, Object> detail) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(targetId == null ? TenantContext.tenantId() : TenantContext.PLATFORM_TENANT_ID)
                .category(category)
                .eventType(eventType)
                .targetType(targetType)
                .targetId(targetId == null ? null : String.valueOf(targetId))
                .targetName(targetName)
                .detail(detail)
                .build();
        auditService.record(event);
    }
}
