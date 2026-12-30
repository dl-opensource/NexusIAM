package com.nexusiam.app.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.app.dto.SigningKeyGenerateRequest;
import com.nexusiam.app.dto.SigningKeyQuery;
import com.nexusiam.app.dto.SigningKeyRotateRequest;
import com.nexusiam.app.entity.SigningKeyEntity;
import com.nexusiam.app.key.JwkSourceFactory;
import com.nexusiam.app.mapper.SigningKeyMapper;
import com.nexusiam.app.support.PemUtils;
import com.nexusiam.app.support.SigningAlgorithm;
import com.nexusiam.app.vo.SigningKeyVO;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.crypto.SmCryptoService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 签名密钥生命周期：生成（RSA/EC/SM2）-> 激活 -> 轮换 -> 退役（宽限期验签）-> 吊销。
 *
 * <p>租户策略：密钥可以是平台级（tenant_id = 0）共享，也可以是租户专属；读取时优先租户专属，
 * 缺失时回落到平台级。私钥一律以 PKCS#8 Base64 交给 {@link DataCryptoService} 加密后落库，
 * 任何 VO、日志、审计明细都只出现 kid 与公钥指纹。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SigningKeyService {

    public static final String STATUS_PENDING = "PENDING";
    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_RETIRED = "RETIRED";
    public static final String STATUS_REVOKED = "REVOKED";

    public static final String USAGE_SIGNING = "SIGNING";
    public static final String USAGE_ENCRYPTION = "ENCRYPTION";

    private static final Set<String> USAGES = Set.of(USAGE_SIGNING, USAGE_ENCRYPTION);
    private static final List<String> VERIFIABLE_STATUSES = List.of(STATUS_ACTIVE, STATUS_RETIRED);

    private final SigningKeyMapper keyMapper;
    private final DataCryptoService dataCryptoService;
    private final SmCryptoService smCryptoService;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final JwkSourceFactory jwkSourceFactory;

    /** 退役密钥仍可验签的天数，保证轮换前签发的令牌在有效期内依旧可验 */
    @Value("${nexusiam.key.overlap-days:7}")
    private int overlapDays = 7;

    /** 新密钥默认有效期（天），2 年 */
    @Value("${nexusiam.key.validity-days:730}")
    private int validityDays = 730;

    // ============================== 生成与轮换 ==============================

    @Transactional(rollbackFor = Exception.class)
    public SigningKeyVO generate(SigningKeyGenerateRequest request) {
        SigningAlgorithm algorithm = SigningAlgorithm.parse(request.getAlgorithm());
        String usage = normalizeUsage(request.getUsage());
        long tenantId = resolveTenantId(request.getTenantId());
        int validity = request.getValidityDays() == null ? validityDays : request.getValidityDays();

        SigningKeyEntity entity = doGenerate(tenantId, algorithm, usage, validity);

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("kid", entity.getKid());
        detail.put("algorithm", entity.getAlgorithm());
        detail.put("keyType", entity.getKeyType());
        detail.put("usage", usage);
        detail.put("keyAlias", trimOrNull(request.getKeyAlias()));
        detail.put("validityDays", validity);
        detail.put("status", entity.getStatus());
        audit("key.generated", entity, detail);
        eventPublisher.publish(IdentityEvent.of("key.generated", entity.getTenantId())
                .with("kid", entity.getKid())
                .with("algorithm", entity.getAlgorithm())
                .with("keyType", entity.getKeyType())
                .with("usage", usage)
                .with("status", entity.getStatus()));
        return toVO(entity);
    }

    /** 生成并立即激活：新密钥 ACTIVE，原 ACTIVE 密钥进入带宽限期的 RETIRED。 */
    @Transactional(rollbackFor = Exception.class)
    public SigningKeyVO rotate(Long tenantId, String algorithm, String usage) {
        return rotate(tenantId, algorithm, usage, null);
    }

    @Transactional(rollbackFor = Exception.class)
    public SigningKeyVO rotate(Long tenantId, String algorithm, String usage, String reason) {
        SigningAlgorithm spec = SigningAlgorithm.parse(algorithm);
        String normalizedUsage = normalizeUsage(usage);
        long tenant = resolveTenantId(tenantId);

        SigningKeyEntity generated = doGenerate(tenant, spec, normalizedUsage, validityDays);
        SigningKeyEntity previous = applyActivation(generated);
        jwkSourceFactory.refresh();

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("kid", generated.getKid());
        detail.put("previousKid", previous == null ? null : previous.getKid());
        detail.put("previousVerifiableUntil", previous == null ? null : verifiableUntil(previous));
        detail.put("algorithm", generated.getAlgorithm());
        detail.put("keyType", generated.getKeyType());
        detail.put("usage", normalizedUsage);
        detail.put("overlapDays", overlapDays);
        detail.put("reason", trimOrNull(reason));
        audit("key.rotated", generated, detail);
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.KEY_ROTATED, generated.getTenantId())
                .with("kid", generated.getKid())
                .with("previousKid", previous == null ? null : previous.getKid())
                .with("algorithm", generated.getAlgorithm())
                .with("usage", normalizedUsage)
                .with("overlapDays", overlapDays));
        log.info("signing key rotated: tenant={}, alg={}, usage={}, kid={}, previousKid={}",
                generated.getTenantId(), generated.getAlgorithm(), normalizedUsage, generated.getKid(),
                previous == null ? null : previous.getKid());
        return toVO(generated);
    }

    @Transactional(rollbackFor = Exception.class)
    public SigningKeyVO rotate(SigningKeyRotateRequest request) {
        return rotate(request.getTenantId(), request.getAlgorithm(), request.getUsage(), request.getReason());
    }

    /**
     * 激活密钥：同 (tenantId, algorithm, usage) 分组内已有的 ACTIVE 密钥降级为 RETIRED，
     * 并保留 rotatedAt + overlapDays 的验签宽限期。
     */
    @Transactional(rollbackFor = Exception.class)
    public SigningKeyVO activate(Long keyId) {
        SigningKeyEntity target = require(keyId);
        if (STATUS_REVOKED.equals(target.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "已吊销的密钥不允许激活: " + target.getKid());
        }
        SigningKeyEntity previous = applyActivation(target);
        jwkSourceFactory.refresh();

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("kid", target.getKid());
        detail.put("previousKid", previous == null ? null : previous.getKid());
        detail.put("algorithm", target.getAlgorithm());
        detail.put("usage", target.getKeyUsage());
        detail.put("overlapDays", overlapDays);
        audit("key.activated", target, detail);
        eventPublisher.publish(IdentityEvent.of("key.activated", target.getTenantId())
                .with("kid", target.getKid())
                .with("previousKid", previous == null ? null : previous.getKid())
                .with("algorithm", target.getAlgorithm())
                .with("usage", target.getKeyUsage()));
        return toVO(target);
    }

    /** 吊销密钥：此后不再出现在任何查询、JWKS 与验签集合中。 */
    @Transactional(rollbackFor = Exception.class)
    public void revoke(Long keyId) {
        SigningKeyEntity entity = require(keyId);
        if (STATUS_REVOKED.equals(entity.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "密钥已处于吊销状态: " + entity.getKid());
        }
        String previousStatus = entity.getStatus();
        entity.setStatus(STATUS_REVOKED);
        entity.setRotatedAt(LocalDateTime.now());
        keyMapper.updateById(entity);
        jwkSourceFactory.refresh();

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("kid", entity.getKid());
        detail.put("algorithm", entity.getAlgorithm());
        detail.put("usage", entity.getKeyUsage());
        detail.put("from", previousStatus);
        audit("key.revoked", entity, detail);
        eventPublisher.publish(IdentityEvent.of("key.revoked", entity.getTenantId())
                .with("kid", entity.getKid())
                .with("algorithm", entity.getAlgorithm())
                .with("from", previousStatus));
    }

    // ============================== 查询 ==============================

    public PageResult<SigningKeyVO> page(SigningKeyQuery query) {
        SigningKeyQuery condition = query == null ? new SigningKeyQuery() : query;
        LambdaQueryWrapper<SigningKeyEntity> wrapper = new LambdaQueryWrapper<>();
        if (SecurityUtils.isPlatformAdmin()) {
            wrapper.eq(condition.getTenantId() != null, SigningKeyEntity::getTenantId, condition.getTenantId());
        } else {
            // 租户既能看到自己的密钥，也能看到平台级共享密钥
            wrapper.in(SigningKeyEntity::getTenantId,
                    List.of(TenantContext.effectiveTenantId(), TenantContext.PLATFORM_TENANT_ID));
        }
        String keyword = condition.getKeyword();
        wrapper.eq(hasText(condition.getAlgorithm()), SigningKeyEntity::getAlgorithm,
                        algorithmOrNull(condition.getAlgorithm()))
                .eq(hasText(condition.getUsage()), SigningKeyEntity::getKeyUsage, upper(condition.getUsage()))
                .eq(hasText(condition.getKeyType()), SigningKeyEntity::getKeyType, upper(condition.getKeyType()))
                .eq(hasText(condition.getStatus()), SigningKeyEntity::getStatus, upper(condition.getStatus()))
                .and(keyword != null, w -> w.like(SigningKeyEntity::getKid, keyword)
                        .or().like(SigningKeyEntity::getSuccessorKid, keyword))
                .orderByDesc(SigningKeyEntity::getId);
        IPage<SigningKeyEntity> page = keyMapper.selectPage(
                Page.of(condition.getPageNum(), condition.getPageSize()), wrapper);
        return PageResult.of(page.getRecords().stream().map(this::toVO).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    /** 当前用于签发的密钥：租户专属优先，缺失时回落平台级。 */
    public SigningKeyEntity activeKey(Long tenantId, String algorithm, String usage) {
        String alg = SigningAlgorithm.toJwsAlgorithm(algorithm);
        String use = normalizeUsage(usage);
        long tenant = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        SigningKeyEntity key = selectActive(tenant, alg, use);
        if (key == null && tenant != TenantContext.PLATFORM_TENANT_ID) {
            key = selectActive(TenantContext.PLATFORM_TENANT_ID, alg, use);
        }
        return key;
    }

    public SigningKeyEntity requireActiveKey(Long tenantId, String algorithm, String usage) {
        SigningKeyEntity key = activeKey(tenantId, algorithm, usage);
        if (key == null) {
            throw new BizException(ErrorCode.CRYPTO_ERROR,
                    "未找到可用的签名密钥(" + algorithm + "/" + usage + ")，请先生成并激活密钥");
        }
        return key;
    }

    /**
     * 当前用于签发的密钥，<b>不限定算法</b>：租户专属优先，缺失时回落平台级。
     *
     * <p>{@link #activeKey} 要求调用方先说出算法，而 JWT 直发没有「协议规定的算法」——
     * 它只能用手头最好的那一把。选择顺序是刻意的：<b>标准 JOSE（RSA / EC）优先，SM2 仅当
     * 没有别的可用密钥时兜底</b>。反过来先挑 SM2 会让所有接入方被迫引入国密实现，
     * 而 Nimbus 的 {@code JWKSource} 连 SM2 都不装载（见 {@code JwkSourceFactory}），
     * 拿它当默认值等于默认不可验签。</p>
     *
     * <p><b>层级选择必须与 JWKS 发布口径逐字一致，否则会签出没人验得了的令牌。</b>
     * {@code JwkSourceFactory.jwkSetVo} 的规则是「租户有可验签密钥就只发租户的，一条都没有才发平台的」。
     * 若这里改成「先找租户的 ACTIVE，找不到就回落平台」，那么当租户只剩 RETIRED 密钥（例如其他
     * 密钥都被吊销）时，我们会用平台密钥签，而该租户的 {@code /api/v1/keys/jwks} 里根本没有那个 kid ——
     * 接入方验签恒定失败，而现象只是「令牌无效」。所以这里先定“哪一层”，再在当前层里挑
     * ACTIVE + SIGNING 的那一把；挑不到就返回 null 让调用方报错，绝不跨层借用。</p>
     *
     * <p>只看 {@code usage = SIGNING}：加密用途的密钥拿去签令牌，后果是同一把私钥同时承担
     * 两种职责，而轮换节奏与泄露影响面都不一样。</p>
     *
     * @return 可用密钥；该层没有可签发的密钥时返回 {@code null}，由调用方决定抛什么错
     */
    public SigningKeyEntity activeSigningKey(Long tenantId) {
        long tenant = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        List<SigningKeyEntity> published = selectVerifiable(tenant, null, null);
        if (published.isEmpty() && tenant != TenantContext.PLATFORM_TENANT_ID) {
            published = selectVerifiable(TenantContext.PLATFORM_TENANT_ID, null, null);
        }
        SigningKeyEntity sm2 = null;
        for (SigningKeyEntity key : published) {
            if (!STATUS_ACTIVE.equals(key.getStatus()) || !USAGE_SIGNING.equalsIgnoreCase(key.getKeyUsage())) {
                // RETIRED 只能验签、ENCRYPTION 不能签令牌
                continue;
            }
            if (!SigningAlgorithm.KEY_TYPE_SM2.equalsIgnoreCase(key.getKeyType())) {
                return key;
            }
            if (sm2 == null) {
                sm2 = key;
            }
        }
        return sm2;
    }

    /** 验签集合：ACTIVE 密钥 + 仍处宽限期的 RETIRED 密钥。 */
    public List<SigningKeyEntity> verificationKeys(Long tenantId, String algorithm, String usage) {
        String alg = SigningAlgorithm.toJwsAlgorithm(algorithm);
        String use = normalizeUsage(usage);
        long tenant = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        List<SigningKeyEntity> keys = selectVerifiable(tenant, alg, use);
        if (keys.isEmpty() && tenant != TenantContext.PLATFORM_TENANT_ID) {
            keys = selectVerifiable(TenantContext.PLATFORM_TENANT_ID, alg, use);
        }
        return keys;
    }

    /** 不限算法与用途的验签集合，用于对外发布 JWKS。 */
    public List<SigningKeyEntity> verificationKeys(Long tenantId) {
        long tenant = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        List<SigningKeyEntity> keys = selectVerifiable(tenant, null, null);
        if (keys.isEmpty() && tenant != TenantContext.PLATFORM_TENANT_ID) {
            keys = selectVerifiable(TenantContext.PLATFORM_TENANT_ID, null, null);
        }
        return keys;
    }

    /**
     * 全量可验签密钥（跨租户），供 JWKS / Nimbus JWKSource 使用；
     * 调用方只允许读取公钥字段，私钥密文不得外传。
     */
    public List<SigningKeyEntity> verificationKeysGlobal() {
        LocalDateTime now = LocalDateTime.now();
        List<SigningKeyEntity> candidates = keyMapper.selectList(new LambdaQueryWrapper<SigningKeyEntity>()
                .in(SigningKeyEntity::getStatus, VERIFIABLE_STATUSES)
                .gt(SigningKeyEntity::getNotAfter, now)
                .orderByDesc(SigningKeyEntity::getRotatedAt)
                .orderByDesc(SigningKeyEntity::getId));
        return candidates.stream().filter(key -> isVerifiable(key, now)).toList();
    }

    public SigningKeyEntity require(Long keyId) {
        SigningKeyEntity entity = keyId == null ? null : keyMapper.selectById(keyId);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "签名密钥不存在: " + keyId);
        }
        SecurityUtils.requireSameTenant(entity.getTenantId());
        return entity;
    }

    public SigningKeyEntity findByKid(String kid) {
        if (!hasText(kid)) {
            return null;
        }
        return keyMapper.selectOne(new LambdaQueryWrapper<SigningKeyEntity>()
                .eq(SigningKeyEntity::getKid, kid.trim())
                .last("LIMIT 1"));
    }

    // ============================== 密钥材料 ==============================

    public KeyPair loadKeyPair(Long keyId) {
        return loadKeyPair(require(keyId));
    }

    /** 解密私钥并与公钥组装成 KeyPair，SM2 走 BouncyCastle 的 EC 实现。 */
    public KeyPair loadKeyPair(SigningKeyEntity entity) {
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "签名密钥不存在");
        }
        if (STATUS_REVOKED.equals(entity.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "密钥已吊销，禁止使用: " + entity.getKid());
        }
        return new KeyPair(loadPublicKey(entity), loadPrivateKey(entity));
    }

    public PublicKey loadPublicKey(SigningKeyEntity entity) {
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "签名密钥不存在");
        }
        if (SigningAlgorithm.KEY_TYPE_SM2.equalsIgnoreCase(entity.getKeyType())) {
            return smCryptoService.decodePublicKey(PemUtils.stripPem(entity.getPublicKeyPem()));
        }
        return PemUtils.parsePublic(entity.getPublicKeyPem(), entity.getKeyType());
    }

    public PublicKey loadPublicKey(Long keyId) {
        return loadPublicKey(require(keyId));
    }

    public PrivateKey loadPrivateKey(SigningKeyEntity entity) {
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "签名密钥不存在");
        }
        if (!hasText(entity.getPrivateKeyCipher())) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "密钥缺少私钥密文: " + entity.getKid());
        }
        String pkcs8 = dataCryptoService.decrypt(entity.getPrivateKeyCipher());
        if (SigningAlgorithm.KEY_TYPE_SM2.equalsIgnoreCase(entity.getKeyType())) {
            return smCryptoService.decodePrivateKey(pkcs8);
        }
        return PemUtils.parsePrivate(pkcs8, entity.getKeyType());
    }

    // ============================== 内部方法 ==============================

    private SigningKeyEntity doGenerate(long tenantId, SigningAlgorithm algorithm, String usage, int validity) {
        KeyPair keyPair = generateKeyPair(algorithm);
        LocalDateTime now = LocalDateTime.now();
        SigningKeyEntity entity = SigningKeyEntity.builder()
                .tenantId(tenantId)
                .kid(CodecUtils.uuid())
                .algorithm(algorithm.jwsAlgorithm())
                .keyUsage(usage)
                .keyType(algorithm.keyType())
                .publicKeyPem(PemUtils.toPublicPem(keyPair.getPublic()))
                .privateKeyCipher(dataCryptoService.encrypt(tenantId, PemUtils.toPkcs8Base64(keyPair.getPrivate())))
                .notBefore(now)
                .notAfter(now.plusDays(validity))
                .status(STATUS_PENDING)
                .build();
        keyMapper.insert(entity);
        log.info("signing key generated: tenant={}, kid={}, alg={}, keyType={}, usage={}, notAfter={}",
                tenantId, entity.getKid(), entity.getAlgorithm(), entity.getKeyType(), usage, entity.getNotAfter());
        return entity;
    }

    private KeyPair generateKeyPair(SigningAlgorithm algorithm) {
        try {
            return switch (algorithm) {
                case RSA2048, RSA4096 -> {
                    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
                    generator.initialize(algorithm.keySize());
                    yield generator.generateKeyPair();
                }
                case EC_P256, EC_P384 -> {
                    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
                    generator.initialize(new ECGenParameterSpec(algorithm.curveName()));
                    yield generator.generateKeyPair();
                }
                case SM2 -> smCryptoService.generateSm2KeyPair();
            };
        } catch (Exception e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "密钥生成失败: " + e.getMessage(), e);
        }
    }

    /** 把目标密钥置为 ACTIVE，同组原 ACTIVE 密钥降级为 RETIRED 并记录宽限期起点。 */
    private SigningKeyEntity applyActivation(SigningKeyEntity target) {
        LocalDateTime now = LocalDateTime.now();
        List<SigningKeyEntity> actives = keyMapper.selectList(new LambdaQueryWrapper<SigningKeyEntity>()
                .eq(SigningKeyEntity::getTenantId, target.getTenantId())
                .eq(SigningKeyEntity::getAlgorithm, target.getAlgorithm())
                .eq(SigningKeyEntity::getKeyUsage, target.getKeyUsage())
                .eq(SigningKeyEntity::getStatus, STATUS_ACTIVE)
                .ne(target.getId() != null, SigningKeyEntity::getId, target.getId()));
        for (SigningKeyEntity previous : actives) {
            previous.setStatus(STATUS_RETIRED);
            // rotatedAt 即宽限期起点：该时刻之后 overlapDays 天内旧密钥仍可验签
            previous.setRotatedAt(now);
            previous.setSuccessorKid(target.getKid());
            keyMapper.updateById(previous);
        }
        target.setStatus(STATUS_ACTIVE);
        target.setRotatedAt(now);
        keyMapper.updateById(target);
        return actives.isEmpty() ? null : actives.get(0);
    }

    private SigningKeyEntity selectActive(long tenantId, String algorithm, String usage) {
        return keyMapper.selectOne(new LambdaQueryWrapper<SigningKeyEntity>()
                .eq(SigningKeyEntity::getTenantId, tenantId)
                .eq(SigningKeyEntity::getAlgorithm, algorithm)
                .eq(SigningKeyEntity::getKeyUsage, usage)
                .eq(SigningKeyEntity::getStatus, STATUS_ACTIVE)
                .gt(SigningKeyEntity::getNotAfter, LocalDateTime.now())
                .orderByDesc(SigningKeyEntity::getRotatedAt)
                .orderByDesc(SigningKeyEntity::getId)
                .last("LIMIT 1"));
    }

    private List<SigningKeyEntity> selectVerifiable(long tenantId, String algorithm, String usage) {
        LocalDateTime now = LocalDateTime.now();
        List<SigningKeyEntity> candidates = keyMapper.selectList(new LambdaQueryWrapper<SigningKeyEntity>()
                .eq(SigningKeyEntity::getTenantId, tenantId)
                .eq(algorithm != null, SigningKeyEntity::getAlgorithm, algorithm)
                .eq(usage != null, SigningKeyEntity::getKeyUsage, usage)
                .in(SigningKeyEntity::getStatus, VERIFIABLE_STATUSES)
                .gt(SigningKeyEntity::getNotAfter, now)
                .orderByAsc(SigningKeyEntity::getStatus)
                .orderByDesc(SigningKeyEntity::getRotatedAt)
                .orderByDesc(SigningKeyEntity::getId));
        return candidates.stream().filter(key -> isVerifiable(key, now)).toList();
    }

    private boolean isVerifiable(SigningKeyEntity entity, LocalDateTime now) {
        if (STATUS_ACTIVE.equals(entity.getStatus())) {
            return true;
        }
        if (!STATUS_RETIRED.equals(entity.getStatus())) {
            return false;
        }
        LocalDateTime until = verifiableUntil(entity);
        return until != null && until.isAfter(now);
    }

    /** RETIRED 密钥的验签截止时间 = 降级时刻 + overlapDays；其余状态即证书有效期。 */
    public LocalDateTime verifiableUntil(SigningKeyEntity entity) {
        if (entity == null) {
            return null;
        }
        if (STATUS_RETIRED.equals(entity.getStatus())) {
            LocalDateTime base = entity.getRotatedAt() == null ? entity.getUpdatedAt() : entity.getRotatedAt();
            return base == null ? null : base.plusDays(Math.max(overlapDays, 0));
        }
        return entity.getNotAfter();
    }

    public int overlapDays() {
        return overlapDays;
    }

    private long resolveTenantId(Long requested) {
        Long acting = TenantContext.actingTenantId();
        if (acting != null) {
            // 与 AppService.resolveTenantScope 同一个口径：切换期间只认目标租户，
            // 否则会在一屏「租户 B」的界面上给租户 A 签发密钥
            if (requested == null || requested.equals(acting)) {
                return acting;
            }
            throw new BizException(ErrorCode.TENANT_FORBIDDEN, "切换租户期间只能操作目标租户的密钥");
        }
        long current = TenantContext.effectiveTenantId();
        if (requested == null || requested == current) {
            return current;
        }
        if (!SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN, "仅平台管理员可操作其他租户或平台级密钥");
        }
        return requested;
    }

    private String normalizeUsage(String usage) {
        if (!hasText(usage)) {
            return USAGE_SIGNING;
        }
        String normalized = usage.trim().toUpperCase();
        if (!USAGES.contains(normalized)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "非法的密钥用途: " + usage + "，可选 " + USAGES);
        }
        return normalized;
    }

    public SigningKeyVO toVO(SigningKeyEntity entity) {
        return SigningKeyVO.from(entity, verifiableUntil(entity));
    }

    private void audit(String eventType, SigningKeyEntity key, Map<String, Object> detail) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(key == null || key.getTenantId() == null
                        ? TenantContext.effectiveTenantId() : key.getTenantId())
                .category(AuditCategory.CRYPTO)
                .eventType(eventType)
                .action(eventType)
                .targetType("SIGNING_KEY")
                .targetId(key == null || key.getId() == null ? null : String.valueOf(key.getId()))
                .targetName(key == null ? null : key.getKid())
                .resource("signing_key:" + (key == null ? "" : key.getKid()))
                .build();
        if (detail != null) {
            detail.forEach(event::addDetail);
        }
        auditService.record(event);
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String upper(String value) {
        return hasText(value) ? value.trim().toUpperCase() : null;
    }

    private static String algorithmOrNull(String value) {
        return hasText(value) ? SigningAlgorithm.toJwsAlgorithm(value) : null;
    }

    private static String trimOrNull(String value) {
        return hasText(value) ? value.trim() : null;
    }
}
