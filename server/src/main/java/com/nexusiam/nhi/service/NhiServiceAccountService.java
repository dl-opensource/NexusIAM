package com.nexusiam.nhi.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.app.support.SecretMasking;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.authz.vo.SubjectRoleVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.nhi.dto.ServiceAccountQuery;
import com.nexusiam.nhi.dto.ServiceAccountSaveRequest;
import com.nexusiam.nhi.dto.SubjectRoleBindRequest;
import com.nexusiam.nhi.entity.NhiAgentEntity;
import com.nexusiam.nhi.entity.NhiApiKeyEntity;
import com.nexusiam.nhi.entity.NhiServiceAccountEntity;
import com.nexusiam.nhi.mapper.NhiAgentMapper;
import com.nexusiam.nhi.mapper.NhiApiKeyMapper;
import com.nexusiam.nhi.mapper.NhiServiceAccountMapper;
import com.nexusiam.nhi.support.NhiConstants;
import com.nexusiam.nhi.support.NhiScopeMatcher;
import com.nexusiam.nhi.support.NhiSecrets;
import com.nexusiam.nhi.support.NhiTenants;
import com.nexusiam.nhi.vo.ServiceAccountSecretVO;
import com.nexusiam.nhi.vo.ServiceAccountVO;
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
import java.util.Optional;
import java.util.Set;

/**
 * 服务账号管理：CRUD、启停、责任人、有效期、密钥轮换与角色绑定。
 *
 * <p>密钥以租户 DEK 信封加密存放（{@code DataCryptoService}），校验走「解密 + 常量时间比较」。
 * 不像 API Key 那样只存哈希，是因为有四条路径必须拿到原文：{@code NhiAgentService} 用它做
 * Agent 断言的 HMAC 验签密钥，{@link #secretMatches} 与 {@link #currentFingerprint} 需还原后
 * 比对与算指纹，{@link #revealSecret} 还要在创建/轮换后回显一次。
 * 这与 {@code nxi_app.client_secret} 的处理一致。任何 VO、日志与审计明细里
 * 只允许出现 {@link SecretMasking#fingerprint} 指纹。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class NhiServiceAccountService {

    private static final int DEFAULT_ROTATION_POLICY_DAYS = 90;
    private static final int DEFAULT_ROTATION_WARN_DAYS = 7;
    private static final int DEFAULT_MAX_TOKEN_TTL_SECONDS = 3600;

    private static final Set<String> KEY_PAIR_TYPES = Set.of(
            NhiConstants.KEY_PAIR_SYMMETRIC, NhiConstants.KEY_PAIR_RSA, NhiConstants.KEY_PAIR_SM2);

    /** 人工可切换的状态；EXPIRED / REVOKED 只能由系统或注销流程写入 */
    private static final Set<String> SWITCHABLE_STATUSES = Set.of(
            NhiConstants.STATUS_ACTIVE, NhiConstants.STATUS_DISABLED);

    private static final int SWEEP_BATCH = 500;

    private final NhiServiceAccountMapper serviceAccountMapper;
    private final NhiApiKeyMapper apiKeyMapper;
    private final NhiAgentMapper agentMapper;
    private final DataCryptoService dataCryptoService;
    private final SubjectRoleService subjectRoleService;
    private final AuditService auditService;
    private final NhiPrincipalAssembler principalAssembler;
    private final IdentityEventPublisher eventPublisher;

    /** 创建结果：详情 + 只出现一次的密钥明文。 */
    public record CreatedServiceAccount(ServiceAccountVO serviceAccount, ServiceAccountSecretVO secret) {
    }

    // ============================== 查询 ==============================

    public PageResult<ServiceAccountVO> page(Long tenantId, ServiceAccountQuery query) {
        ServiceAccountQuery q = query == null ? new ServiceAccountQuery() : query;
        LocalDateTime now = LocalDateTime.now();
        LambdaQueryWrapper<NhiServiceAccountEntity> wrapper =
                NhiTenants.apply(new LambdaQueryWrapper<NhiServiceAccountEntity>(),
                                NhiServiceAccountEntity::getTenantId, tenantId)
                        .eq(trimToNull(q.getKind()) != null, NhiServiceAccountEntity::getKind, trimToNull(q.getKind()))
                        .eq(trimToNull(q.getEnvironment()) != null,
                                NhiServiceAccountEntity::getEnvironment, trimToNull(q.getEnvironment()))
                        .eq(trimToNull(q.getStatus()) != null,
                                NhiServiceAccountEntity::getStatus, trimToNull(q.getStatus()))
                        .eq(q.getOwnerUserId() != null, NhiServiceAccountEntity::getOwnerUserId, q.getOwnerUserId())
                        .eq(q.getOwnerOrgId() != null, NhiServiceAccountEntity::getOwnerOrgId, q.getOwnerOrgId())
                        .eq(trimToNull(q.getClientId()) != null,
                                NhiServiceAccountEntity::getClientId, trimToNull(q.getClientId()))
                        .and(q.getKeyword() != null, w -> w
                                .like(NhiServiceAccountEntity::getClientId, q.getKeyword()).or()
                                .like(NhiServiceAccountEntity::getName, q.getKeyword()).or()
                                .like(NhiServiceAccountEntity::getDescription, q.getKeyword()));
        if (q.getExpiringWithinDays() != null && q.getExpiringWithinDays() > 0) {
            wrapper.isNotNull(NhiServiceAccountEntity::getExpiresAt)
                    .gt(NhiServiceAccountEntity::getExpiresAt, now)
                    .le(NhiServiceAccountEntity::getExpiresAt, now.plusDays(q.getExpiringWithinDays()));
        }
        if (Boolean.TRUE.equals(q.getRotationOverdue())) {
            wrapper.gt(NhiServiceAccountEntity::getRotationPolicyDays, 0)
                    .and(w -> w.apply("DATE_ADD(COALESCE(secret_last_rotated, created_at), "
                            + "INTERVAL rotation_policy_days DAY) <= {0}", now));
        }
        if (q.getHasSecret() != null) {
            if (Boolean.TRUE.equals(q.getHasSecret())) {
                wrapper.isNotNull(NhiServiceAccountEntity::getSecretCipher)
                        .ne(NhiServiceAccountEntity::getSecretCipher, "");
            } else {
                wrapper.and(w -> w.isNull(NhiServiceAccountEntity::getSecretCipher)
                        .or().eq(NhiServiceAccountEntity::getSecretCipher, ""));
            }
        }
        wrapper.orderByDesc(NhiServiceAccountEntity::getId);

        Page<NhiServiceAccountEntity> page = serviceAccountMapper.selectPage(
                new Page<>(q.getPageNum(), q.getPageSize()), wrapper);
        List<ServiceAccountVO> records = page.getRecords().stream()
                .map(entity -> decorate(tenantId, entity))
                .toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public ServiceAccountVO get(Long tenantId, Long id) {
        return decorate(tenantId, requireOwned(tenantId, id));
    }

    public ServiceAccountVO getByClientId(Long tenantId, String clientId) {
        String value = trimToNull(clientId);
        if (value == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "client_id 不能为空");
        }
        NhiServiceAccountEntity entity = serviceAccountMapper.selectOne(
                NhiTenants.apply(new LambdaQueryWrapper<NhiServiceAccountEntity>(),
                                NhiServiceAccountEntity::getTenantId, tenantId)
                        .eq(NhiServiceAccountEntity::getClientId, value)
                        .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "服务账号不存在: " + value);
        }
        return decorate(tenantId, entity);
    }

    /** 服务账号当前生效的角色绑定。 */
    public List<SubjectRoleVO> roles(Long tenantId, Long id) {
        requireOwned(tenantId, id);
        return subjectRoleService.listEffective(tenantId, SubjectTypes.SERVICE_ACCOUNT, id);
    }

    // ============================== 写入 ==============================

    @Transactional(rollbackFor = Exception.class)
    public CreatedServiceAccount create(Long tenantId, ServiceAccountSaveRequest request, String operator) {
        long tenant = NhiTenants.normalize(tenantId);
        String clientId = trimToNull(request.getClientId());
        if (clientId == null) {
            clientId = NhiSecrets.newServiceAccountClientId();
        } else if (existsByClientId(tenant, clientId, null)) {
            throw new BizException(ErrorCode.CONFLICT, "client_id 已存在: " + clientId);
        }
        validateOwner(tenant, request.getOwnerUserId());
        String keyPairType = normalizeKeyPairType(request.getKeyPairType());

        boolean generateSecret = !Boolean.FALSE.equals(request.getGenerateSecret());
        String plaintext = generateSecret ? NhiSecrets.newClientSecret() : null;
        LocalDateTime now = LocalDateTime.now();

        NhiServiceAccountEntity entity = NhiServiceAccountEntity.builder()
                .tenantId(tenant)
                .clientId(clientId)
                .name(request.getName().trim())
                .description(trimToNull(request.getDescription()))
                .kind(trimToNull(request.getKind()) == null
                        ? NhiConstants.SA_KIND_SERVICE : request.getKind().trim().toUpperCase())
                .ownerUserId(request.getOwnerUserId())
                .ownerOrgId(request.getOwnerOrgId())
                .environment(trimToNull(request.getEnvironment()))
                .secretCipher(plaintext == null ? null : dataCryptoService.encrypt(tenant, plaintext))
                .secretLastRotated(plaintext == null ? null : now)
                .rotationPolicyDays(request.getRotationPolicyDays() == null
                        ? DEFAULT_ROTATION_POLICY_DAYS : request.getRotationPolicyDays())
                .rotationWarnDays(request.getRotationWarnDays() == null
                        ? DEFAULT_ROTATION_WARN_DAYS : request.getRotationWarnDays())
                .keyPairType(keyPairType)
                .publicKeyPem(trimToNull(request.getPublicKeyPem()))
                .mtlsEnabled(Boolean.TRUE.equals(request.getMtlsEnabled()) ? 1 : 0)
                .mtlsCaFingerprint(normalizeFingerprint(request.getMtlsCaFingerprint()))
                .ipAllowList(NhiScopeMatcher.join(request.getIpAllowList()))
                .maxTokenTtlSeconds(request.getMaxTokenTtlSeconds() == null
                        ? DEFAULT_MAX_TOKEN_TTL_SECONDS : request.getMaxTokenTtlSeconds())
                .scopes(NhiScopeMatcher.join(request.getScopes()))
                .expiresAt(request.getExpiresAt())
                .status(NhiConstants.STATUS_ACTIVE)
                .createdBy(operator)
                .build();
        validateCredentialShape(entity);
        try {
            serviceAccountMapper.insert(entity);
        } catch (org.springframework.dao.DuplicateKeyException e) {
            throw new BizException(ErrorCode.CONFLICT, "client_id 已存在: " + clientId);
        }

        bindRoles(tenant, entity.getId(), request.getRoleIds(), null, "服务账号创建时绑定", operator);

        audit(tenant, NhiConstants.AUDIT_SA_CREATED, entity, AuditResult.SUCCESS, operator, detail -> {
            detail.put("kind", entity.getKind());
            detail.put("ownerUserId", entity.getOwnerUserId());
            detail.put("secretIssued", plaintext != null);
            detail.put("secretFingerprint", plaintext == null ? null : SecretMasking.fingerprint(plaintext));
            detail.put("expiresAt", entity.getExpiresAt() == null ? "NEVER" : entity.getExpiresAt().toString());
        });
        // 载荷只带 client_id 与归属，不带密钥明文或指纹 —— Webhook 出站到第三方 URL
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.SERVICE_ACCOUNT_CREATED, tenant)
                .with("clientId", entity.getClientId())
                .with("kind", entity.getKind())
                .with("ownerUserId", entity.getOwnerUserId()));
        log.info("created service account {} (id={}) for tenant {}", clientId, entity.getId(), tenant);
        return new CreatedServiceAccount(decorate(tenant, entity),
                plaintext == null ? null : secretVO(entity, plaintext));
    }

    @Transactional(rollbackFor = Exception.class)
    public ServiceAccountVO update(Long tenantId, Long id, ServiceAccountSaveRequest request, String operator) {
        NhiServiceAccountEntity entity = requireOwned(tenantId, id);
        long tenant = entity.getTenantId();
        Map<String, Object> before = snapshot(entity);

        String requestedClientId = trimToNull(request.getClientId());
        // client_id 是对外契约（等同 OIDC client_id），下发后不可改：改动会让所有已接入方失效
        if (requestedClientId != null && !requestedClientId.equals(entity.getClientId())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "client_id 不可修改，请注销后重建: " + entity.getClientId());
        }
        validateOwner(tenant, request.getOwnerUserId());

        entity.setName(request.getName().trim());
        entity.setDescription(trimToNull(request.getDescription()));
        if (trimToNull(request.getKind()) != null) {
            entity.setKind(request.getKind().trim().toUpperCase());
        }
        entity.setOwnerUserId(request.getOwnerUserId());
        entity.setOwnerOrgId(request.getOwnerOrgId());
        entity.setEnvironment(trimToNull(request.getEnvironment()));
        if (request.getRotationPolicyDays() != null) {
            entity.setRotationPolicyDays(request.getRotationPolicyDays());
        }
        if (request.getRotationWarnDays() != null) {
            entity.setRotationWarnDays(request.getRotationWarnDays());
        }
        if (trimToNull(request.getKeyPairType()) != null) {
            entity.setKeyPairType(normalizeKeyPairType(request.getKeyPairType()));
        }
        if (trimToNull(request.getPublicKeyPem()) != null) {
            entity.setPublicKeyPem(request.getPublicKeyPem().trim());
        }
        if (request.getMtlsEnabled() != null) {
            entity.setMtlsEnabled(Boolean.TRUE.equals(request.getMtlsEnabled()) ? 1 : 0);
        }
        if (trimToNull(request.getMtlsCaFingerprint()) != null) {
            entity.setMtlsCaFingerprint(normalizeFingerprint(request.getMtlsCaFingerprint()));
        }
        if (request.getIpAllowList() != null) {
            entity.setIpAllowList(NhiScopeMatcher.join(request.getIpAllowList()));
        }
        if (request.getMaxTokenTtlSeconds() != null) {
            entity.setMaxTokenTtlSeconds(request.getMaxTokenTtlSeconds());
        }
        if (request.getScopes() != null) {
            entity.setScopes(NhiScopeMatcher.join(request.getScopes()));
        }
        entity.setExpiresAt(request.getExpiresAt());
        validateCredentialShape(entity);
        serviceAccountMapper.updateById(entity);

        if (request.getRoleIds() != null) {
            replaceRoles(tenant, entity.getId(), request.getRoleIds(), operator);
        }

        audit(tenant, NhiConstants.AUDIT_SA_UPDATED, entity, AuditResult.SUCCESS, operator, detail -> {
            detail.put("before", before);
            detail.put("after", snapshot(entity));
        });
        return decorate(tenant, entity);
    }

    /** 启用 / 停用。停用立即生效于认证路径，但保留数据与角色绑定以便恢复。 */
    @Transactional(rollbackFor = Exception.class)
    public void changeStatus(Long tenantId, Long id, String status, String reason, String operator) {
        String target = trimToNull(status) == null ? null : status.trim().toUpperCase();
        if (target == null || !SWITCHABLE_STATUSES.contains(target)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "状态只能是 ACTIVE 或 DISABLED，EXPIRED/REVOKED 由系统写入");
        }
        NhiServiceAccountEntity entity = requireOwned(tenantId, id);
        String previous = entity.getStatus();
        if (target.equals(previous)) {
            return;
        }
        entity.setStatus(target);
        serviceAccountMapper.updateById(entity);

        // 停用立即生效：认证路径每次都重新读 status 列，不依赖任何缓存，
        // 已签发的令牌则靠自身 TTL 自然收敛
        audit(entity.getTenantId(), NhiConstants.AUDIT_SA_STATUS_CHANGED, entity, AuditResult.SUCCESS, operator,
                detail -> {
                    detail.put("from", previous);
                    detail.put("to", target);
                    detail.put("reason", reason);
                });
        log.info("service account {} status {} -> {} by {}", entity.getClientId(), previous, target, operator);
    }

    /**
     * 轮换客户端密钥，返回只出现一次的新明文。
     *
     * <p>即刻生效、无宽限期：表里只有一个 {@code secret_cipher} 列。需要新旧并存的过渡窗口时，
     * 为同一工作负载并存两个服务账号，或改用带 {@code rotation_grace_until} 的 API Key。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public ServiceAccountSecretVO rotateSecret(Long tenantId, Long id, String reason, String operator) {
        NhiServiceAccountEntity entity = requireOwned(tenantId, id);
        String plaintext = NhiSecrets.newClientSecret();
        LocalDateTime now = LocalDateTime.now();
        String previousFingerprint = currentFingerprint(entity);

        entity.setSecretCipher(dataCryptoService.encrypt(entity.getTenantId(), plaintext));
        entity.setSecretLastRotated(now);
        serviceAccountMapper.updateById(entity);

        audit(entity.getTenantId(), NhiConstants.AUDIT_SA_SECRET_ROTATED, entity, AuditResult.SUCCESS, operator,
                detail -> {
                    detail.put("previousFingerprint", previousFingerprint);
                    detail.put("newFingerprint", SecretMasking.fingerprint(plaintext));
                    detail.put("reason", reason);
                });
        log.info("rotated secret of service account {} by {}", entity.getClientId(), operator);
        return secretVO(entity, plaintext);
    }

    /**
     * 回显密钥明文。密文可解，这是运维找回凭证的唯一途径，每次调用都留下审计痕迹。
     */
    public ServiceAccountSecretVO revealSecret(Long tenantId, Long id, String operator) {
        NhiServiceAccountEntity entity = requireOwned(tenantId, id);
        String plaintext = decryptSecret(entity);
        if (plaintext == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "该服务账号尚未签发密钥");
        }
        audit(entity.getTenantId(), NhiConstants.AUDIT_SA_SECRET_REVEALED, entity, AuditResult.SUCCESS, operator,
                detail -> detail.put("secretFingerprint", SecretMasking.fingerprint(plaintext)));
        return secretVO(entity, plaintext);
    }

    /**
     * 注销服务账号（逻辑删除）。
     *
     * @param force 为 false 时，仍被 Agent 引用或仍持有未吊销 API Key 的账号拒绝删除：
     *              静默级联会在调用方只当删除一个账号时中断线上 Agent
     */
    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long id, boolean force, String operator) {
        NhiServiceAccountEntity entity = requireOwned(tenantId, id);
        long tenant = entity.getTenantId();
        if (!force) {
            long liveKeys = apiKeyMapper.selectCount(new LambdaQueryWrapper<NhiApiKeyEntity>()
                    .eq(NhiApiKeyEntity::getTenantId, tenant)
                    .eq(NhiApiKeyEntity::getOwnerType, NhiConstants.OWNER_TYPE_SERVICE_ACCOUNT)
                    .eq(NhiApiKeyEntity::getOwnerId, id)
                    .eq(NhiApiKeyEntity::getStatus, NhiConstants.STATUS_ACTIVE));
            if (liveKeys > 0) {
                throw new BizException(ErrorCode.CONFLICT,
                        "该服务账号仍有 " + liveKeys + " 把生效中的 API Key，请先吊销或使用 force=true");
            }
            long boundAgents = agentMapper.selectCount(new LambdaQueryWrapper<NhiAgentEntity>()
                    .eq(NhiAgentEntity::getTenantId, tenant)
                    .eq(NhiAgentEntity::getServiceAccountId, id));
            if (boundAgents > 0) {
                throw new BizException(ErrorCode.CONFLICT,
                        "该服务账号被 " + boundAgents + " 个 Agent 引用，请先解绑或使用 force=true");
            }
        }
        if (force) {
            apiKeyMapper.update(null, new LambdaUpdateWrapper<NhiApiKeyEntity>()
                    .eq(NhiApiKeyEntity::getTenantId, tenant)
                    .eq(NhiApiKeyEntity::getOwnerType, NhiConstants.OWNER_TYPE_SERVICE_ACCOUNT)
                    .eq(NhiApiKeyEntity::getOwnerId, id)
                    .eq(NhiApiKeyEntity::getStatus, NhiConstants.STATUS_ACTIVE)
                    .set(NhiApiKeyEntity::getStatus, NhiConstants.STATUS_REVOKED)
                    .set(NhiApiKeyEntity::getRevokedAt, LocalDateTime.now())
                    .set(NhiApiKeyEntity::getRevokeReason, "属主服务账号已注销"));
        }
        serviceAccountMapper.deleteById(id);
        // 角色绑定一并回收：注销后仍挂着角色会占用角色成员数上限，
        // 也让审计无法说清该角色当前归谁
        subjectRoleService.revokeAll(tenant, SubjectTypes.SERVICE_ACCOUNT, id,
                "服务账号已注销: " + entity.getClientId(), operator);
        audit(tenant, NhiConstants.AUDIT_SA_DELETED, entity, AuditResult.SUCCESS, operator, detail -> {
            detail.put("force", force);
            detail.put("clientId", entity.getClientId());
        });
        // 注销是服务账号唯一的终态：凭据就此作废，不再认证通过。词汇表里只有 revoked 一个终态事件，
        // 故落在它上面，避免订阅方靠轮询列表接口才能知道该 client_id 已作废。
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.SERVICE_ACCOUNT_REVOKED, tenant)
                .with("clientId", entity.getClientId())
                .with("force", force));
        log.info("deleted service account {} (id={}) by {}, force={}", entity.getClientId(), id, operator, force);
    }

    // ============================== 角色绑定 ==============================

    /** 授予角色。返回绑定后的生效角色列表，方便前端一次刷新。 */
    @Transactional(rollbackFor = Exception.class)
    public List<SubjectRoleVO> bindRoles(Long tenantId, Long id, SubjectRoleBindRequest request, String operator) {
        requireOwned(tenantId, id);
        if (request == null || request.getRoleIds() == null || request.getRoleIds().isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "角色 ID 列表不能为空");
        }
        bindRoles(tenantId, id, request.getRoleIds(), request.getExpireAt(), request.getReason(), operator);
        return subjectRoleService.listEffective(tenantId, SubjectTypes.SERVICE_ACCOUNT, id);
    }

    @Transactional(rollbackFor = Exception.class)
    public int unbindRole(Long tenantId, Long id, Long roleId, String reason, String operator) {
        requireOwned(tenantId, id);
        if (roleId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "角色 ID 不能为空");
        }
        int rows = subjectRoleService.revoke(tenantId, SubjectTypes.SERVICE_ACCOUNT, id, roleId, null,
                reason == null ? "服务账号角色回收" : reason, operator);
        if (rows == 0) {
            throw new BizException(ErrorCode.NOT_FOUND, "该服务账号未绑定此角色: " + roleId);
        }
        return rows;
    }

    private void bindRoles(long tenantId, Long subjectId, List<Long> roleIds, LocalDateTime expireAt,
                           String reason, String operator) {
        if (roleIds == null || roleIds.isEmpty()) {
            return;
        }
        for (Long roleId : roleIds) {
            if (roleId == null) {
                continue;
            }
            subjectRoleService.grant(tenantId, SubjectTypes.SERVICE_ACCOUNT, subjectId, roleId, null,
                    SubjectRoleService.SOURCE_MANUAL, LocalDateTime.now(), expireAt, null, reason, operator, false);
        }
    }

    /** 全量替换角色绑定：先算差集再增删，避免先全删后全加造成的权限真空窗口。 */
    private void replaceRoles(long tenantId, Long subjectId, List<Long> targetRoleIds, String operator) {
        Set<Long> target = new LinkedHashSet<>();
        targetRoleIds.forEach(roleId -> {
            if (roleId != null) {
                target.add(roleId);
            }
        });
        Set<Long> current = subjectRoleService.effectiveRoleIds(tenantId, SubjectTypes.SERVICE_ACCOUNT, subjectId);
        for (Long roleId : current) {
            if (!target.contains(roleId)) {
                subjectRoleService.revoke(tenantId, SubjectTypes.SERVICE_ACCOUNT, subjectId, roleId, null,
                        "服务账号更新时移除", operator);
            }
        }
        List<Long> toAdd = new ArrayList<>();
        for (Long roleId : target) {
            if (!current.contains(roleId)) {
                toAdd.add(roleId);
            }
        }
        bindRoles(tenantId, subjectId, toAdd, null, "服务账号更新时绑定", operator);
    }

    // ============================== 机器认证支撑 ==============================

    /**
     * 用 client_id + client_secret 认证服务账号。
     *
     * <p>{@code uk_sa_client} 是 (tenant_id, client_id, deleted)，client_id 只在租户内唯一，
     * 而机器认证发生在租户上下文建立之前，因此必须取出所有同名行逐个比对。
     * 只取第一行会让其他租户的同名账号永远认证不上。</p>
     */
    public Optional<NhiServiceAccountEntity> authenticateByClientSecret(String clientId, String clientSecret,
                                                                        String ip) {
        String id = trimToNull(clientId);
        if (id == null || clientSecret == null || clientSecret.isEmpty()) {
            return Optional.empty();
        }
        List<NhiServiceAccountEntity> candidates = serviceAccountMapper.selectByClientIdAnyTenant(id);
        NhiServiceAccountEntity matched = null;
        for (NhiServiceAccountEntity candidate : candidates) {
            if (secretMatches(candidate, clientSecret)) {
                matched = candidate;
                break;
            }
        }
        if (matched == null) {
            auditAuthFailure(candidates.isEmpty() ? null : candidates.get(0), id, ip, "client_id 或密钥不正确");
            return Optional.empty();
        }
        return requireUsable(matched, ip);
    }

    /** 用 mTLS 客户端证书链的 CA 指纹认证。 */
    public Optional<NhiServiceAccountEntity> authenticateByMtls(String fingerprint, String ip) {
        String value = parseFingerprint(fingerprint);
        if (value == null) {
            return Optional.empty();
        }
        List<NhiServiceAccountEntity> candidates = serviceAccountMapper.selectByMtlsFingerprint(value);
        for (NhiServiceAccountEntity candidate : candidates) {
            Optional<NhiServiceAccountEntity> usable = requireUsable(candidate, ip);
            if (usable.isPresent()) {
                return usable;
            }
        }
        if (!candidates.isEmpty()) {
            auditAuthFailure(candidates.get(0), candidates.get(0).getClientId(), ip, "mTLS 账号不可用");
        }
        return Optional.empty();
    }

    /** 按 client_id 取可用账号，供 JWT 断言等先定位再验签的分支使用。 */
    public Optional<NhiServiceAccountEntity> findUsableByClientId(String clientId, String ip) {
        String id = trimToNull(clientId);
        if (id == null) {
            return Optional.empty();
        }
        for (NhiServiceAccountEntity candidate : serviceAccountMapper.selectByClientIdAnyTenant(id)) {
            Optional<NhiServiceAccountEntity> usable = requireUsable(candidate, ip);
            if (usable.isPresent()) {
                return usable;
            }
        }
        return Optional.empty();
    }

    /** 认证通过后刷新最近使用信息。频率不高（每次成功认证一次），直接同步写。 */
    public void touchLastUsed(NhiServiceAccountEntity entity, String ip) {
        if (entity == null || entity.getId() == null) {
            return;
        }
        serviceAccountMapper.update(null, new LambdaUpdateWrapper<NhiServiceAccountEntity>()
                .eq(NhiServiceAccountEntity::getId, entity.getId())
                .set(NhiServiceAccountEntity::getLastUsedAt, LocalDateTime.now())
                .set(NhiServiceAccountEntity::getLastUsedIp, ip));
        entity.setLastUsedAt(LocalDateTime.now());
        entity.setLastUsedIp(ip);
    }

    /** 解密后的明文密钥；未签发或解密失败时返回 null。 */
    public String decryptSecret(NhiServiceAccountEntity entity) {
        if (entity == null || entity.getSecretCipher() == null || entity.getSecretCipher().isBlank()) {
            return null;
        }
        try {
            return dataCryptoService.decrypt(entity.getSecretCipher());
        } catch (BizException e) {
            log.error("服务账号 {} 的密钥解密失败，租户主密钥可能已被轮换或删除: {}",
                    entity.getClientId(), e.getMessage());
            return null;
        }
    }

    /** JWT 断言验签公钥；未配置时返回 null。 */
    public String publicKeyPemOf(NhiServiceAccountEntity entity) {
        return entity == null ? null : trimToNull(entity.getPublicKeyPem());
    }

    /** 到期巡检：把已过 expires_at 的 ACTIVE 账号刷成 EXPIRED，返回处理条数。 */
    @Transactional(rollbackFor = Exception.class)
    public int expireOverdue() {
        LocalDateTime now = LocalDateTime.now();
        List<NhiServiceAccountEntity> overdue = serviceAccountMapper.selectExpiredActive(now, SWEEP_BATCH);
        for (NhiServiceAccountEntity entity : overdue) {
            serviceAccountMapper.update(null, new LambdaUpdateWrapper<NhiServiceAccountEntity>()
                    .eq(NhiServiceAccountEntity::getId, entity.getId())
                    .eq(NhiServiceAccountEntity::getStatus, NhiConstants.STATUS_ACTIVE)
                    .set(NhiServiceAccountEntity::getStatus, NhiConstants.STATUS_EXPIRED));
            audit(entity.getTenantId(), NhiConstants.AUDIT_SA_STATUS_CHANGED, entity, AuditResult.SUCCESS,
                    "system", detail -> {
                        detail.put("from", NhiConstants.STATUS_ACTIVE);
                        detail.put("to", NhiConstants.STATUS_EXPIRED);
                        detail.put("expiresAt", entity.getExpiresAt().toString());
                    });
        }
        if (!overdue.isEmpty()) {
            log.info("expired {} overdue service accounts", overdue.size());
        }
        return overdue.size();
    }

    // ============================== 内部方法 ==============================

    private Optional<NhiServiceAccountEntity> requireUsable(NhiServiceAccountEntity entity, String ip) {
        LocalDateTime now = LocalDateTime.now();
        if (!NhiConstants.STATUS_ACTIVE.equals(entity.getStatus())) {
            auditAuthFailure(entity, entity.getClientId(), ip, "服务账号状态为 " + entity.getStatus());
            return Optional.empty();
        }
        if (entity.getExpiresAt() != null && !entity.getExpiresAt().isAfter(now)) {
            serviceAccountMapper.update(null, new LambdaUpdateWrapper<NhiServiceAccountEntity>()
                    .eq(NhiServiceAccountEntity::getId, entity.getId())
                    .eq(NhiServiceAccountEntity::getStatus, NhiConstants.STATUS_ACTIVE)
                    .set(NhiServiceAccountEntity::getStatus, NhiConstants.STATUS_EXPIRED));
            entity.setStatus(NhiConstants.STATUS_EXPIRED);
            auditAuthFailure(entity, entity.getClientId(), ip, "服务账号已于 " + entity.getExpiresAt() + " 过期");
            return Optional.empty();
        }
        if (!ipAllowed(entity.getIpAllowList(), ip)) {
            auditAuthFailure(entity, entity.getClientId(), ip, "来源 IP 不在白名单内: " + ip);
            return Optional.empty();
        }
        return Optional.of(entity);
    }

    private boolean secretMatches(NhiServiceAccountEntity entity, String plaintext) {
        String stored = decryptSecret(entity);
        return stored != null && CodecUtils.constantTimeEquals(stored, plaintext);
    }

    private String currentFingerprint(NhiServiceAccountEntity entity) {
        String plaintext = decryptSecret(entity);
        return plaintext == null ? null : SecretMasking.fingerprint(plaintext);
    }

    private NhiServiceAccountEntity requireOwned(Long tenantId, Long id) {
        if (id == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "服务账号 ID 不能为空");
        }
        NhiServiceAccountEntity entity = serviceAccountMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "服务账号不存在: " + id);
        }
        NhiTenants.requireAccess(entity.getTenantId(), tenantId);
        return entity;
    }

    private boolean existsByClientId(long tenantId, String clientId, Long excludeId) {
        return serviceAccountMapper.selectCount(NhiTenants.apply(new LambdaQueryWrapper<NhiServiceAccountEntity>(),
                        NhiServiceAccountEntity::getTenantId, tenantId)
                .eq(NhiServiceAccountEntity::getClientId, clientId)
                .ne(excludeId != null, NhiServiceAccountEntity::getId, excludeId)) > 0;
    }

    private void validateOwner(long tenantId, Long ownerUserId) {
        if (ownerUserId != null && !principalAssembler.userExists(tenantId, ownerUserId)) {
            throw new BizException(ErrorCode.USER_NOT_FOUND, "责任人不存在: " + ownerUserId);
        }
    }

    /**
     * 凭证形态自洽性校验：账号至少要有一种可用凭证，否则永远认证不上，
     * 只会留下一条无法使用的记录。
     */
    private void validateCredentialShape(NhiServiceAccountEntity entity) {
        boolean hasSecret = entity.getSecretCipher() != null && !entity.getSecretCipher().isBlank();
        boolean hasPublicKey = trimToNull(entity.getPublicKeyPem()) != null;
        boolean hasMtls = entity.getMtlsEnabled() != null && entity.getMtlsEnabled() == 1
                && normalizeFingerprint(entity.getMtlsCaFingerprint()) != null;
        if (!hasSecret && !hasPublicKey && !hasMtls) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "服务账号至少需要一种凭证：客户端密钥、验签公钥或 mTLS CA 指纹");
        }
        // 非对称密钥类型意味着账号靠 JWT 断言或 mTLS 认证，没有公钥就无从验签
        if (!NhiConstants.KEY_PAIR_SYMMETRIC.equals(entity.getKeyPairType()) && !hasPublicKey) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "key_pair_type 为 RSA/SM2 时必须提供验签公钥 public_key_pem");
        }
    }

    private String normalizeKeyPairType(String raw) {
        String value = trimToNull(raw);
        if (value == null) {
            return NhiConstants.KEY_PAIR_SYMMETRIC;
        }
        String upper = value.toUpperCase();
        if (!KEY_PAIR_TYPES.contains(upper)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "key_pair_type 只能是 SYMMETRIC/RSA/SM2");
        }
        return upper;
    }

    /**
     * 归一化证书指纹为 64 位小写十六进制，非法输入抛错 —— 写入路径使用。
     * 刻意不用正则：{@code String.matches} 每次都会重新编译 Pattern。
     */
    private String normalizeFingerprint(String raw) {
        String hex = parseFingerprint(raw);
        if (trimToNull(raw) != null && hex == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "CA 指纹必须是 64 位 SHA-256 十六进制串");
        }
        return hex;
    }

    /**
     * 宽松版指纹解析，非法输入返回 null，供认证热路径使用。
     * 过滤器不捕获实现方抛出的异常，畸形指纹头会让请求以 500 结束，
     * 因此认证侧一律降级为匹配不上。
     */
    private static String parseFingerprint(String raw) {
        if (raw == null) {
            return null;
        }
        String value = raw.trim();
        if (value.isEmpty()) {
            return null;
        }
        String hex = value.replace(":", "").toLowerCase();
        if (hex.length() != 64) {
            return null;
        }
        for (int i = 0; i < hex.length(); i++) {
            if (Character.digit(hex.charAt(i), 16) < 0) {
                return null;
            }
        }
        return hex;
    }

    private ServiceAccountVO decorate(Long tenantId, NhiServiceAccountEntity entity) {
        ServiceAccountVO vo = ServiceAccountVO.from(entity);
        vo.setOwnerUserName(principalAssembler.resolveUserName(entity.getTenantId(), entity.getOwnerUserId()));
        vo.setRoleCodes(new ArrayList<>(principalAssembler.roleCodesOf(
                entity.getTenantId(), SubjectTypes.SERVICE_ACCOUNT, entity.getId())));
        vo.setPermissionCodes(new ArrayList<>(principalAssembler.permissionCodesOf(
                entity.getTenantId(), SubjectTypes.SERVICE_ACCOUNT, entity.getId())));
        return vo;
    }

    private ServiceAccountSecretVO secretVO(NhiServiceAccountEntity entity, String plaintext) {
        ServiceAccountSecretVO vo = new ServiceAccountSecretVO();
        vo.setId(entity.getId());
        vo.setClientId(entity.getClientId());
        vo.setClientSecret(plaintext);
        vo.setSecretFingerprint(SecretMasking.fingerprint(plaintext));
        vo.setRotatedAt(entity.getSecretLastRotated());
        int policyDays = entity.getRotationPolicyDays() == null ? 0 : entity.getRotationPolicyDays();
        if (policyDays > 0 && entity.getSecretLastRotated() != null) {
            vo.setRotationDueAt(entity.getSecretLastRotated().plusDays(policyDays));
        }
        vo.setExpiresAt(entity.getExpiresAt());
        return vo;
    }

    private Map<String, Object> snapshot(NhiServiceAccountEntity entity) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("name", entity.getName());
        map.put("kind", entity.getKind());
        map.put("ownerUserId", entity.getOwnerUserId());
        map.put("environment", entity.getEnvironment());
        map.put("keyPairType", entity.getKeyPairType());
        map.put("publicKeyFingerprint", SecretMasking.fingerprint(entity.getPublicKeyPem()));
        map.put("mtlsEnabled", entity.getMtlsEnabled());
        map.put("ipAllowList", entity.getIpAllowList());
        map.put("scopes", entity.getScopes());
        map.put("maxTokenTtlSeconds", entity.getMaxTokenTtlSeconds());
        map.put("rotationPolicyDays", entity.getRotationPolicyDays());
        map.put("expiresAt", entity.getExpiresAt() == null ? null : entity.getExpiresAt().toString());
        map.put("status", entity.getStatus());
        return map;
    }

    private static boolean ipAllowed(String allowList, String ip) {
        String csv = allowList == null ? null : allowList.trim();
        if (csv == null || csv.isEmpty()) {
            return true;
        }
        return ip != null && IpUtils.matchesAny(ip, csv);
    }

    private void auditAuthFailure(NhiServiceAccountEntity entity, String clientId, String ip, String reason) {
        Long tenantId = entity == null ? null : entity.getTenantId();
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHENTICATION)
                .eventType(NhiConstants.AUDIT_SA_AUTH_FAILED)
                .action("service_account.authenticate")
                .result(AuditResult.FAILURE)
                .severity(AuditSeverity.WARN)
                .actorType(NhiConstants.AUDIT_TARGET_SERVICE_ACCOUNT)
                .actorId(entity == null ? null : String.valueOf(entity.getId()))
                .actorName(clientId)
                .actorIp(ip)
                .targetType(NhiConstants.AUDIT_TARGET_SERVICE_ACCOUNT)
                .targetId(entity == null ? null : String.valueOf(entity.getId()))
                .targetName(clientId)
                .errorCode(String.valueOf(ErrorCode.SERVICE_ACCOUNT_DISABLED.getCode()))
                .errorMessage(reason)
                .build();
        event.addDetail("credentialKind", NhiConstants.CREDENTIAL_KIND_CLIENT_SECRET);
        auditService.record(event);
        log.debug("service account authentication failed: clientId={} ip={} reason={}", clientId, ip, reason);
    }

    private void audit(long tenantId, String eventType, NhiServiceAccountEntity entity, AuditResult result,
                       String operator, java.util.function.Consumer<Map<String, Object>> detailFiller) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detailFiller.accept(detail);
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.NHI)
                .eventType(eventType)
                .actorName(operator)
                .targetType(NhiConstants.AUDIT_TARGET_SERVICE_ACCOUNT)
                .targetId(String.valueOf(entity.getId()))
                .targetName(entity.getClientId())
                .resource("service-account:" + entity.getId())
                .result(result)
                .detail(detail)
                .build();
        auditService.record(event);
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
