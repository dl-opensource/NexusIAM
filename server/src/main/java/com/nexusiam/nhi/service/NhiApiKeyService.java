package com.nexusiam.nhi.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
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
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.nhi.dto.ApiKeyIssueRequest;
import com.nexusiam.nhi.dto.ApiKeyQuery;
import com.nexusiam.nhi.dto.ApiKeyUsageQuery;
import com.nexusiam.nhi.entity.NhiAgentEntity;
import com.nexusiam.nhi.entity.NhiApiKeyEntity;
import com.nexusiam.nhi.entity.NhiApiKeyUsageEntity;
import com.nexusiam.nhi.entity.NhiServiceAccountEntity;
import com.nexusiam.nhi.mapper.NhiAgentMapper;
import com.nexusiam.nhi.mapper.NhiApiKeyMapper;
import com.nexusiam.nhi.mapper.NhiApiKeyUsageMapper;
import com.nexusiam.nhi.mapper.NhiServiceAccountMapper;
import com.nexusiam.nhi.support.NhiConstants;
import com.nexusiam.nhi.support.NhiRateLimiter;
import com.nexusiam.nhi.support.NhiScopeMatcher;
import com.nexusiam.nhi.support.NhiSecrets;
import com.nexusiam.nhi.support.NhiTenants;
import com.nexusiam.nhi.vo.ApiKeyIssuedVO;
import com.nexusiam.nhi.vo.ApiKeyUsageReportVO;
import com.nexusiam.nhi.vo.ApiKeyUsageStatVO;
import com.nexusiam.nhi.vo.ApiKeyUsageVO;
import com.nexusiam.nhi.vo.ApiKeyVO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * API Key 管理：签发、轮换、吊销、检索、用量统计与机器认证。
 *
 * <p>明文格式 {@code nxi_ak_<12hex>.<40位随机>}：公开标识命中 {@code uk_api_key_id}，
 * 机密尾段只以摘要形式落库。明文仅在签发与轮换的响应里出现一次，之后任何接口都取不回来：
 * 库里既无明文也无可逆密文，只有 {@code secret_hash} 与供界面识别的 {@code secret_prefix}。</p>
 *
 * <p>{@code secret_prefix} 刻意只从<b>公开标识</b>派生，不从机密尾段截取：
 * 遗留的整串式 Key 若截前 16 位，会把机密的一部分直接显示在列表页上。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class NhiApiKeyService {

    /** key_id 随机段 12 位十六进制 = 48 bit，碰撞概率可忽略；仍留几次重试以处理唯一键冲突 */
    private static final int MAX_KEY_ID_ATTEMPTS = 5;

    private static final int DEFAULT_GRACE_DAYS = 7;
    private static final int MAX_GRACE_DAYS = 90;
    private static final int DEFAULT_REPORT_DAYS = 30;
    private static final int MAX_TOP_LIMIT = 100;
    private static final int SWEEP_BATCH = 500;

    private static final Set<String> OWNER_TYPES = Set.of(
            NhiConstants.OWNER_TYPE_USER,
            NhiConstants.OWNER_TYPE_SERVICE_ACCOUNT,
            NhiConstants.OWNER_TYPE_AGENT);

    /** 遗留整串式 Key 的摘要反查顺序：SHA-256 是默认值，命中率最高，放最前 */
    private static final List<String> LEGACY_ALGORITHMS =
            List.of(NhiConstants.ALG_SHA256, NhiConstants.ALG_SM3, NhiConstants.ALG_SHA512);

    private final NhiApiKeyMapper apiKeyMapper;
    private final NhiApiKeyUsageMapper usageMapper;
    private final NhiServiceAccountMapper serviceAccountMapper;
    private final NhiAgentMapper agentMapper;
    private final NhiPrincipalAssembler principalAssembler;
    private final NhiRateLimiter rateLimiter;
    private final NhiUsageRecorder usageRecorder;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;

    /** 属主解析结果。 */
    private record Owner(String type, Long id) {
    }

    // ============================== 查询 ==============================

    public PageResult<ApiKeyVO> page(Long tenantId, ApiKeyQuery query) {
        ApiKeyQuery q = query == null ? new ApiKeyQuery() : query;
        LocalDateTime now = LocalDateTime.now();
        LambdaQueryWrapper<NhiApiKeyEntity> wrapper =
                NhiTenants.apply(new LambdaQueryWrapper<NhiApiKeyEntity>(), NhiApiKeyEntity::getTenantId, tenantId)
                        .eq(trimToNull(q.getOwnerType()) != null,
                                NhiApiKeyEntity::getOwnerType, trimToNull(q.getOwnerType()))
                        .eq(q.getOwnerId() != null, NhiApiKeyEntity::getOwnerId, q.getOwnerId())
                        .eq(trimToNull(q.getStatus()) != null, NhiApiKeyEntity::getStatus, trimToNull(q.getStatus()))
                        .eq(trimToNull(q.getKeyId()) != null, NhiApiKeyEntity::getKeyId, trimToNull(q.getKeyId()))
                        .like(trimToNull(q.getSecretPrefix()) != null,
                                NhiApiKeyEntity::getSecretPrefix, trimToNull(q.getSecretPrefix()))
                        .and(q.getKeyword() != null, w -> w
                                .like(NhiApiKeyEntity::getKeyId, q.getKeyword()).or()
                                .like(NhiApiKeyEntity::getName, q.getKeyword()).or()
                                .like(NhiApiKeyEntity::getDescription, q.getKeyword()));
        if (trimToNull(q.getScope()) != null) {
            wrapper.apply("FIND_IN_SET({0}, scopes) > 0", q.getScope().trim());
        }
        if (q.getExpiringWithinDays() != null && q.getExpiringWithinDays() > 0) {
            wrapper.isNotNull(NhiApiKeyEntity::getExpiresAt)
                    .gt(NhiApiKeyEntity::getExpiresAt, now)
                    .le(NhiApiKeyEntity::getExpiresAt, now.plusDays(q.getExpiringWithinDays()));
        }
        if (Boolean.TRUE.equals(q.getRotateOverdue())) {
            wrapper.gt(NhiApiKeyEntity::getRotateAfterDays, 0)
                    .apply("DATE_ADD(COALESCE(last_rotated_at, created_at), INTERVAL rotate_after_days DAY) <= {0}",
                            now);
        }
        if (Boolean.TRUE.equals(q.getNeverUsed())) {
            wrapper.isNull(NhiApiKeyEntity::getLastUsedAt);
        }
        wrapper.orderByDesc(NhiApiKeyEntity::getId);

        Page<NhiApiKeyEntity> page = apiKeyMapper.selectPage(new Page<>(q.getPageNum(), q.getPageSize()), wrapper);
        List<ApiKeyVO> records = page.getRecords().stream().map(this::decorate).toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public ApiKeyVO get(Long tenantId, Long id) {
        return decorate(requireOwned(tenantId, id));
    }

    /** 某把 Key 的调用明细分页。 */
    public PageResult<ApiKeyUsageVO> pageUsage(Long tenantId, Long id, ApiKeyUsageQuery query) {
        NhiApiKeyEntity key = requireOwned(tenantId, id);
        ApiKeyUsageQuery q = query == null ? new ApiKeyUsageQuery() : query;
        LocalDateTime[] window = window(q.getFrom(), q.getTo());
        LambdaQueryWrapper<NhiApiKeyUsageEntity> wrapper = new LambdaQueryWrapper<NhiApiKeyUsageEntity>()
                .eq(NhiApiKeyUsageEntity::getTenantId, key.getTenantId())
                .eq(NhiApiKeyUsageEntity::getApiKeyId, key.getId())
                .eq(trimToNull(q.getResult()) != null, NhiApiKeyUsageEntity::getResult, trimToNull(q.getResult()))
                .eq(trimToNull(q.getMethod()) != null, NhiApiKeyUsageEntity::getMethod, trimToNull(q.getMethod()))
                .eq(trimToNull(q.getIp()) != null, NhiApiKeyUsageEntity::getIp, trimToNull(q.getIp()))
                .likeRight(trimToNull(q.getPathPrefix()) != null,
                        NhiApiKeyUsageEntity::getPath, trimToNull(q.getPathPrefix()))
                .ge(NhiApiKeyUsageEntity::getCreatedAt, window[0])
                .lt(NhiApiKeyUsageEntity::getCreatedAt, window[1])
                .orderByDesc(NhiApiKeyUsageEntity::getId);
        Page<NhiApiKeyUsageEntity> page = usageMapper.selectPage(
                new Page<>(q.getPageNum(), q.getPageSize()), wrapper);
        return PageResult.of(page.getRecords().stream().map(ApiKeyUsageVO::from).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    /** 某把 Key 的用量报表：总览 + 按天序列 + Top 路径。 */
    public ApiKeyUsageReportVO usageReport(Long tenantId, Long id, ApiKeyUsageQuery query) {
        NhiApiKeyEntity key = requireOwned(tenantId, id);
        ApiKeyUsageQuery q = query == null ? new ApiKeyUsageQuery() : query;
        LocalDateTime[] window = window(q.getFrom(), q.getTo());

        ApiKeyUsageReportVO report = new ApiKeyUsageReportVO();
        report.setApiKeyId(key.getId());
        report.setKeyId(key.getKeyId());
        report.setName(key.getName());
        report.setFrom(window[0]);
        report.setTo(window[1]);
        report.setUseCount(key.getUseCount() == null ? 0L : key.getUseCount());
        report.setOverview(nullToEmpty(usageMapper.statOfKey(key.getTenantId(), key.getId(), window[0], window[1])));
        report.setDaily(new ArrayList<>(
                usageMapper.dailySeriesOfKey(key.getTenantId(), key.getId(), window[0], window[1])));
        report.setTopPaths(new ArrayList<>(
                usageMapper.topPathsOfKey(key.getTenantId(), key.getId(), window[0], window[1], topLimit(q))));
        return report;
    }

    /** 租户维度的 Top Key，用于高频调用巡检视图。 */
    public List<ApiKeyUsageStatVO> topKeys(Long tenantId, LocalDateTime from, LocalDateTime to, int limit) {
        LocalDateTime[] window = window(from, to);
        return new ArrayList<>(usageMapper.topKeysOfTenant(NhiTenants.normalize(tenantId),
                window[0], window[1], Math.max(1, Math.min(limit, MAX_TOP_LIMIT))));
    }

    // ============================== 签发 / 轮换 / 吊销 ==============================

    @Transactional(rollbackFor = Exception.class)
    public ApiKeyIssuedVO issue(Long tenantId, ApiKeyIssueRequest request, String operator) {
        long tenant = NhiTenants.normalize(tenantId);
        Owner owner = resolveOwner(tenant, request);
        String algorithm = NhiSecrets.normalizeAlgorithm(request.getAlgorithm());
        String keyId = uniqueKeyId();
        String secret = NhiSecrets.newApiKeySecret();
        String plaintext = NhiSecrets.composeApiKey(keyId, secret);
        LocalDateTime now = LocalDateTime.now();

        NhiApiKeyEntity entity = NhiApiKeyEntity.builder()
                .tenantId(tenant)
                .keyId(keyId)
                .name(request.getName().trim())
                .description(trimToNull(request.getDescription()))
                .ownerType(owner.type())
                .ownerId(owner.id())
                .secretHash(NhiSecrets.digest(secret, algorithm))
                .secretPrefix(NhiSecrets.secretPrefix(keyId))
                .algorithm(algorithm)
                .scopes(NhiScopeMatcher.join(request.getScopes()))
                .permissionCodes(NhiScopeMatcher.join(request.getPermissionCodes()))
                .roleIds(NhiScopeMatcher.joinIds(request.getRoleIds()))
                .ipAllowList(NhiScopeMatcher.join(request.getIpAllowList()))
                .rateLimitPerMinute(request.getRateLimitPerMinute() == null ? 0 : request.getRateLimitPerMinute())
                .rotateAfterDays(request.getRotateAfterDays() == null ? 0 : request.getRotateAfterDays())
                .lastRotatedAt(now)
                .expiresAt(resolveExpiry(request.getExpiresAt(), request.getExpiresInDays(), now))
                .useCount(0L)
                .status(NhiConstants.STATUS_ACTIVE)
                .createdBy(operator)
                .build();
        try {
            apiKeyMapper.insert(entity);
        } catch (DuplicateKeyException e) {
            throw new BizException(ErrorCode.CONFLICT, "API Key 标识冲突，请重试: " + keyId);
        }

        audit(entity, NhiConstants.AUDIT_KEY_ISSUED, AuditResult.SUCCESS, operator, detail -> {
            detail.put("ownerType", entity.getOwnerType());
            detail.put("ownerId", entity.getOwnerId());
            detail.put("algorithm", algorithm);
            detail.put("secretPrefix", entity.getSecretPrefix());
            detail.put("scopes", entity.getScopes());
            detail.put("rateLimitPerMinute", entity.getRateLimitPerMinute());
            detail.put("expiresAt", entity.getExpiresAt() == null ? "NEVER" : entity.getExpiresAt().toString());
        });
        // 审计写证据，Webhook 送通知：同一件事两个去处，缺任一处都只在一个界面上可见。
        // 载荷只带标识与作用域，不带机密本身或哈希 —— Webhook 出站到第三方 URL。
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.API_KEY_ISSUED, tenantId)
                .with("keyId", entity.getKeyId())
                .with("ownerType", entity.getOwnerType())
                .with("ownerId", entity.getOwnerId())
                .with("algorithm", algorithm)
                .with("scopes", entity.getScopes()));
        log.info("issued api key {} for {}:{} of tenant {}", keyId, owner.type(), owner.id(), tenant);
        return issuedVO(entity, plaintext, false);
    }

    /**
     * 轮换机密尾段。公开标识 {@code key_id} 保持不变：调用方配置里通常写死了标识，
     * 换标识要求所有接入方同时改配置；只换机密段配合宽限期可做到无损切换。
     */
    @Transactional(rollbackFor = Exception.class)
    public ApiKeyIssuedVO rotate(Long tenantId, Long id, Integer graceDays, String reason, String operator) {
        NhiApiKeyEntity key = requireOwned(tenantId, id);
        if (NhiConstants.STATUS_REVOKED.equals(key.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "已吊销的 API Key 不能轮换，请重新签发");
        }
        int grace = graceDays == null ? DEFAULT_GRACE_DAYS : Math.max(0, Math.min(graceDays, MAX_GRACE_DAYS));
        String secret = NhiSecrets.newApiKeySecret();
        String plaintext = NhiSecrets.composeApiKey(key.getKeyId(), secret);
        LocalDateTime now = LocalDateTime.now();
        String previousPrefix = key.getSecretPrefix();

        key.setPreviousSecretHash(key.getSecretHash());
        key.setRotationGraceUntil(grace > 0 ? now.plusDays(grace) : null);
        key.setSecretHash(NhiSecrets.digest(secret, key.getAlgorithm()));
        key.setSecretPrefix(NhiSecrets.secretPrefix(key.getKeyId()));
        key.setLastRotatedAt(now);
        // grace=0 必须把宽限期真的写成 NULL：全局 not_null 更新策略下 updateById 会整列跳过 null，
        // 上一次轮换留下的截止时间会继续放行本次已换掉的旧机密。
        apiKeyMapper.update(key, new LambdaUpdateWrapper<NhiApiKeyEntity>()
                .eq(NhiApiKeyEntity::getId, key.getId())
                .set(grace == 0, NhiApiKeyEntity::getRotationGraceUntil, null));
        // 轮换常伴随旧 Key 疑似泄露，限流窗口一并清零，避免继承攻击者累积的计数
        rateLimiter.reset(rateLimitKey(key.getId()));

        audit(key, NhiConstants.AUDIT_KEY_ROTATED, AuditResult.SUCCESS, operator, detail -> {
            detail.put("graceDays", grace);
            detail.put("rotationGraceUntil",
                    key.getRotationGraceUntil() == null ? "NONE" : key.getRotationGraceUntil().toString());
            detail.put("previousSecretPrefix", previousPrefix);
            detail.put("reason", reason);
        });
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.API_KEY_ROTATED, tenantId)
                .with("keyId", key.getKeyId())
                .with("graceDays", grace)
                .with("reason", reason));
        log.info("rotated api key {} by {}, grace {} day(s)", key.getKeyId(), operator, grace);
        return issuedVO(key, plaintext, true);
    }

    @Transactional(rollbackFor = Exception.class)
    public void revoke(Long tenantId, Long id, String reason, String operator) {
        NhiApiKeyEntity key = requireOwned(tenantId, id);
        if (NhiConstants.STATUS_REVOKED.equals(key.getStatus())) {
            // 幂等：重复吊销不报错，否则批量清理脚本会在第一把已吊销的 Key 上中断
            return;
        }
        LocalDateTime now = LocalDateTime.now();
        key.setStatus(NhiConstants.STATUS_REVOKED);
        key.setRevokedAt(now);
        key.setRevokeReason(truncate(reason, 255));
        // 宽限期里的旧机密一并清掉，使库状态与「已吊销」一致；实际拦截旧机密的是
        // requireUsable 先检查 revoked_at/status，这两列显式 SET NULL 只是不留误导性残留值。
        key.setPreviousSecretHash(null);
        key.setRotationGraceUntil(null);
        apiKeyMapper.update(key, new LambdaUpdateWrapper<NhiApiKeyEntity>()
                .eq(NhiApiKeyEntity::getId, key.getId())
                .set(NhiApiKeyEntity::getPreviousSecretHash, null)
                .set(NhiApiKeyEntity::getRotationGraceUntil, null));
        rateLimiter.reset(rateLimitKey(key.getId()));

        audit(key, NhiConstants.AUDIT_KEY_REVOKED, AuditResult.SUCCESS, operator, detail -> {
            detail.put("reason", reason);
            detail.put("useCount", key.getUseCount());
            detail.put("lastUsedAt", key.getLastUsedAt() == null ? "NEVER" : key.getLastUsedAt().toString());
        });
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.API_KEY_REVOKED, tenantId)
                .with("keyId", key.getKeyId())
                .with("reason", reason));
        log.info("revoked api key {} by {}: {}", key.getKeyId(), operator, reason);
    }

    /**
     * 逻辑删除。用量明细一并保留：Key 行只是被打上删除标记，
     * 流水是审计证据，不因清理列表而消失。
     */
    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long id, String operator) {
        NhiApiKeyEntity key = requireOwned(tenantId, id);
        if (NhiConstants.STATUS_ACTIVE.equals(key.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "生效中的 API Key 必须先吊销再删除");
        }
        apiKeyMapper.deleteById(id);
        rateLimiter.reset(rateLimitKey(key.getId()));
        audit(key, NhiConstants.AUDIT_KEY_DELETED, AuditResult.SUCCESS, operator,
                detail -> detail.put("status", key.getStatus()));
        log.info("deleted api key {} by {}", key.getKeyId(), operator);
    }

    // ============================== 机器认证 ==============================

    /**
     * 校验一把明文 API Key。
     *
     * <p>解析顺序：</p>
     * <ol>
     *   <li>结构化 Key（含 {@code .} 且以 {@code nxi_ak_} 开头）：先用公开标识命中唯一索引，
     *       再在 Java 侧做<b>常量时间</b>摘要比较；</li>
     *   <li>遗留整串式 Key（含 {@code nxi_} 前缀但无分隔符的静态 Key）：按摘要反查
     *       {@code idx_api_key_hash}，依次尝试 SHA-256 / SM3 / SHA-512。</li>
     * </ol>
     *
     * <p>结构化 Key 公开标识命中但机密段不符时，<b>不</b>回落到整串哈希路径，
     * 避免给攻击者多一次猜测机会。</p>
     */
    public Optional<NhiApiKeyEntity> authenticate(String rawKey, String ip) {
        String value = trimToNull(rawKey);
        if (value == null) {
            return Optional.empty();
        }
        NhiApiKeyEntity key = lookup(value);
        if (key == null) {
            auditAuthFailure(null, NhiSecrets.extractKeyId(value), ip, "API Key 不存在或机密段不正确");
            return Optional.empty();
        }
        return requireUsable(key, ip);
    }

    private NhiApiKeyEntity lookup(String rawKey) {
        LocalDateTime now = LocalDateTime.now();
        if (NhiSecrets.isStructuredApiKey(rawKey)) {
            NhiApiKeyEntity byId = apiKeyMapper.selectByKeyId(NhiSecrets.extractKeyId(rawKey));
            return byId != null && secretMatches(byId, NhiSecrets.extractSecret(rawKey), now) ? byId : null;
        }
        for (String algorithm : LEGACY_ALGORITHMS) {
            String hash = NhiSecrets.digest(rawKey, algorithm);
            NhiApiKeyEntity byHash = apiKeyMapper.selectBySecretHash(hash);
            if (byHash != null) {
                return byHash;
            }
            NhiApiKeyEntity byPrevious = apiKeyMapper.selectByPreviousSecretHash(hash, now);
            if (byPrevious != null) {
                return byPrevious;
            }
        }
        return null;
    }

    private boolean secretMatches(NhiApiKeyEntity key, String secret, LocalDateTime now) {
        String digest = NhiSecrets.digest(secret, NhiSecrets.normalizeAlgorithm(key.getAlgorithm()));
        if (CodecUtils.constantTimeEquals(digest, key.getSecretHash())) {
            return true;
        }
        return key.getRotationGraceUntil() != null
                && key.getRotationGraceUntil().isAfter(now)
                && CodecUtils.constantTimeEquals(digest, key.getPreviousSecretHash());
    }

    private Optional<NhiApiKeyEntity> requireUsable(NhiApiKeyEntity key, String ip) {
        LocalDateTime now = LocalDateTime.now();
        if (key.getRevokedAt() != null || NhiConstants.STATUS_REVOKED.equals(key.getStatus())) {
            auditAuthFailure(key, key.getKeyId(), ip, "API Key 已吊销");
            return Optional.empty();
        }
        if (!NhiConstants.STATUS_ACTIVE.equals(key.getStatus())) {
            auditAuthFailure(key, key.getKeyId(), ip, "API Key 状态为 " + key.getStatus());
            return Optional.empty();
        }
        if (key.getExpiresAt() != null && !key.getExpiresAt().isAfter(now)) {
            apiKeyMapper.update(null, new LambdaUpdateWrapper<NhiApiKeyEntity>()
                    .eq(NhiApiKeyEntity::getId, key.getId())
                    .eq(NhiApiKeyEntity::getStatus, NhiConstants.STATUS_ACTIVE)
                    .set(NhiApiKeyEntity::getStatus, NhiConstants.STATUS_EXPIRED));
            key.setStatus(NhiConstants.STATUS_EXPIRED);
            auditAuthFailure(key, key.getKeyId(), ip, "API Key 已于 " + key.getExpiresAt() + " 过期");
            return Optional.empty();
        }
        String allowList = key.getIpAllowList();
        if (allowList != null && !allowList.isBlank() && (ip == null || !IpUtils.matchesAny(ip, allowList))) {
            auditAuthFailure(key, key.getKeyId(), ip, "来源 IP 不在白名单内: " + ip);
            return Optional.empty();
        }
        int limit = key.getRateLimitPerMinute() == null ? 0 : key.getRateLimitPerMinute();
        if (limit > 0 && !rateLimiter.tryAcquire(rateLimitKey(key.getId()), limit)) {
            usageRecorder.recordOutcome(key, NhiConstants.USAGE_RATE_LIMITED, 429, 0L,
                    NhiUsageRecorder.currentRequest());
            auditAuthFailure(key, key.getKeyId(), ip, "超出每分钟调用上限 " + limit);
            return Optional.empty();
        }
        return Optional.of(key);
    }

    /** 到期巡检：把已过 expires_at 的 ACTIVE Key 刷成 EXPIRED，返回处理条数。 */
    @Transactional(rollbackFor = Exception.class)
    public int expireOverdue() {
        LocalDateTime now = LocalDateTime.now();
        List<NhiApiKeyEntity> overdue = apiKeyMapper.selectExpiredActive(now, SWEEP_BATCH);
        for (NhiApiKeyEntity key : overdue) {
            apiKeyMapper.update(null, new LambdaUpdateWrapper<NhiApiKeyEntity>()
                    .eq(NhiApiKeyEntity::getId, key.getId())
                    .eq(NhiApiKeyEntity::getStatus, NhiConstants.STATUS_ACTIVE)
                    .set(NhiApiKeyEntity::getStatus, NhiConstants.STATUS_EXPIRED));
            audit(key, NhiConstants.AUDIT_KEY_EXPIRED, AuditResult.SUCCESS, "system", detail -> {
                detail.put("reason", "到期自动失效");
                detail.put("expiresAt", key.getExpiresAt().toString());
            });
        }
        if (!overdue.isEmpty()) {
            log.info("expired {} overdue api keys", overdue.size());
        }
        return overdue.size();
    }

    // ============================== 内部方法 ==============================

    private Owner resolveOwner(long tenantId, ApiKeyIssueRequest request) {
        String type = trimToNull(request.getOwnerType());
        Long id = request.getOwnerId();
        if (type == null && id == null) {
            // 未指定属主时默认给调用者自己签发，这是最常见的诉求
            UserPrincipal current = SecurityUtils.currentPrincipal().orElse(null);
            if (current != null && current.getId() != null) {
                type = current.getPrincipalType();
                id = current.getId();
            }
        }
        if (type == null) {
            type = NhiConstants.OWNER_TYPE_USER;
        }
        String ownerType = type.trim().toUpperCase();
        if (!OWNER_TYPES.contains(ownerType)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "owner_type 只能是 USER/SERVICE_ACCOUNT/AGENT");
        }
        if (id == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "owner_id 不能为空");
        }
        validateOwner(tenantId, ownerType, id);
        return new Owner(ownerType, id);
    }

    private void validateOwner(long tenantId, String ownerType, Long ownerId) {
        boolean exists = switch (ownerType) {
            case NhiConstants.OWNER_TYPE_SERVICE_ACCOUNT -> serviceAccountMapper.selectCount(
                    new LambdaQueryWrapper<NhiServiceAccountEntity>()
                            .eq(NhiServiceAccountEntity::getId, ownerId)
                            .eq(NhiServiceAccountEntity::getTenantId, tenantId)) > 0;
            case NhiConstants.OWNER_TYPE_AGENT -> agentMapper.selectCount(
                    new LambdaQueryWrapper<NhiAgentEntity>()
                            .eq(NhiAgentEntity::getId, ownerId)
                            .eq(NhiAgentEntity::getTenantId, tenantId)) > 0;
            default -> principalAssembler.userExists(tenantId, ownerId);
        };
        if (!exists) {
            throw new BizException(ErrorCode.NOT_FOUND, "API Key 属主不存在: " + ownerType + ":" + ownerId);
        }
    }

    private String uniqueKeyId() {
        for (int attempt = 0; attempt < MAX_KEY_ID_ATTEMPTS; attempt++) {
            String candidate = NhiSecrets.newApiKeyId();
            if (apiKeyMapper.selectByKeyId(candidate) == null) {
                return candidate;
            }
        }
        throw new BizException(ErrorCode.INTERNAL_ERROR, "无法生成唯一的 API Key 标识，请重试");
    }

    private LocalDateTime resolveExpiry(LocalDateTime expiresAt, Integer expiresInDays, LocalDateTime now) {
        if (expiresAt != null) {
            if (!expiresAt.isAfter(now)) {
                throw new BizException(ErrorCode.BAD_REQUEST, "过期时间必须晚于当前时间");
            }
            return expiresAt;
        }
        if (expiresInDays != null && expiresInDays > 0) {
            return now.plusDays(expiresInDays);
        }
        return null;
    }

    private NhiApiKeyEntity requireOwned(Long tenantId, Long id) {
        if (id == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "API Key ID 不能为空");
        }
        NhiApiKeyEntity entity = apiKeyMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "API Key 不存在: " + id);
        }
        NhiTenants.requireAccess(entity.getTenantId(), tenantId);
        return entity;
    }

    private ApiKeyVO decorate(NhiApiKeyEntity entity) {
        ApiKeyVO vo = ApiKeyVO.from(entity);
        vo.setOwnerName(resolveOwnerName(entity));
        int limit = entity.getRateLimitPerMinute() == null ? 0 : entity.getRateLimitPerMinute();
        vo.setCurrentMinuteCalls(limit > 0 ? rateLimiter.currentCount(rateLimitKey(entity.getId())) : 0);
        return vo;
    }

    private String resolveOwnerName(NhiApiKeyEntity entity) {
        if (entity.getOwnerId() == null) {
            return null;
        }
        return switch (entity.getOwnerType() == null ? "" : entity.getOwnerType()) {
            case NhiConstants.OWNER_TYPE_SERVICE_ACCOUNT -> {
                NhiServiceAccountEntity sa = serviceAccountMapper.selectById(entity.getOwnerId());
                yield sa == null ? "#" + entity.getOwnerId() : sa.getName();
            }
            case NhiConstants.OWNER_TYPE_AGENT -> {
                NhiAgentEntity agent = agentMapper.selectById(entity.getOwnerId());
                yield agent == null ? "#" + entity.getOwnerId() : agent.getName();
            }
            default -> principalAssembler.resolveUserName(entity.getTenantId(), entity.getOwnerId());
        };
    }

    private ApiKeyIssuedVO issuedVO(NhiApiKeyEntity entity, String plaintext, boolean rotated) {
        ApiKeyIssuedVO vo = new ApiKeyIssuedVO();
        vo.setId(entity.getId());
        vo.setKeyId(entity.getKeyId());
        vo.setName(entity.getName());
        vo.setApiKey(plaintext);
        vo.setSecretPrefix(entity.getSecretPrefix());
        vo.setAlgorithm(entity.getAlgorithm());
        vo.setOwnerType(entity.getOwnerType());
        vo.setOwnerId(entity.getOwnerId());
        vo.setScopes(NhiScopeMatcher.splitToList(entity.getScopes()));
        vo.setPermissionCodes(NhiScopeMatcher.splitToList(entity.getPermissionCodes()));
        vo.setRateLimitPerMinute(entity.getRateLimitPerMinute());
        vo.setIssuedAt(entity.getLastRotatedAt());
        vo.setExpiresAt(entity.getExpiresAt());
        vo.setRotationGraceUntil(entity.getRotationGraceUntil());
        vo.setRotated(rotated);
        return vo;
    }

    /** 统计窗口：缺省取最近 30 天，右开区间以便按天分组时不漏掉今天。 */
    private static LocalDateTime[] window(LocalDateTime from, LocalDateTime to) {
        LocalDateTime end = to == null ? LocalDateTime.now().plusDays(1).withHour(0).withMinute(0)
                .withSecond(0).withNano(0) : to;
        LocalDateTime start = from == null ? end.minusDays(DEFAULT_REPORT_DAYS) : from;
        if (!start.isBefore(end)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "统计起始时间必须早于结束时间");
        }
        return new LocalDateTime[]{start, end};
    }

    private static int topLimit(ApiKeyUsageQuery query) {
        int pageSize = (int) query.getPageSize();
        return pageSize <= 0 ? 10 : Math.max(1, Math.min(pageSize, MAX_TOP_LIMIT));
    }

    private static ApiKeyUsageStatVO nullToEmpty(ApiKeyUsageStatVO stat) {
        if (stat != null) {
            return stat;
        }
        // COUNT/AVG 在无行时 MyBatis 会返回全 null 的对象甚至 null，报表不能因此缺项
        ApiKeyUsageStatVO empty = new ApiKeyUsageStatVO();
        empty.setTotalCalls(0L);
        empty.setAllowedCalls(0L);
        empty.setDeniedCalls(0L);
        empty.setRateLimitedCalls(0L);
        empty.setAvgDurationMs(0D);
        empty.setMaxDurationMs(0L);
        return empty;
    }

    private static String rateLimitKey(Long apiKeyId) {
        return "apikey:" + apiKeyId;
    }

    private void auditAuthFailure(NhiApiKeyEntity key, String keyId, String ip, String reason) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(key == null ? null : key.getTenantId())
                .category(AuditCategory.AUTHENTICATION)
                .eventType(NhiConstants.AUDIT_KEY_AUTH_FAILED)
                .action("api_key.authenticate")
                .result(AuditResult.FAILURE)
                .severity(AuditSeverity.WARN)
                .actorType(NhiConstants.AUDIT_TARGET_API_KEY)
                .actorId(key == null ? null : String.valueOf(key.getId()))
                .actorName(keyId)
                .actorIp(ip)
                .targetType(NhiConstants.AUDIT_TARGET_API_KEY)
                .targetId(key == null ? null : String.valueOf(key.getId()))
                .targetName(keyId)
                .errorCode(String.valueOf(ErrorCode.API_KEY_INVALID.getCode()))
                .errorMessage(reason)
                .build();
        event.addDetail("credentialKind", NhiConstants.CREDENTIAL_KIND_API_KEY);
        auditService.record(event);
        log.debug("api key authentication failed: keyId={} ip={} reason={}", keyId, ip, reason);
    }

    private void audit(NhiApiKeyEntity key, String eventType, AuditResult result, String operator,
                       java.util.function.Consumer<Map<String, Object>> detailFiller) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detailFiller.accept(detail);
        AuditEvent event = AuditEvent.builder()
                .tenantId(key.getTenantId())
                .category(AuditCategory.NHI)
                .eventType(eventType)
                .actorName(operator)
                .targetType(NhiConstants.AUDIT_TARGET_API_KEY)
                .targetId(String.valueOf(key.getId()))
                .targetName(key.getKeyId())
                .resource("api-key:" + key.getId())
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

    private static String truncate(String value, int max) {
        if (value == null || value.length() <= max) {
            return value;
        }
        return value.substring(0, max);
    }
}
