package com.nexusiam.mfa.impl.factor;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.audit.AuditService;
import com.nexusiam.mfa.impl.MfaFactors;
import com.nexusiam.mfa.impl.RedisKeys;
import com.nexusiam.mfa.impl.WebAuthnOriginResolver;
import com.nexusiam.mfa.impl.WebAuthnProperties;
import com.nexusiam.mfa.impl.entity.MfaWebAuthnEntity;
import com.nexusiam.mfa.impl.mapper.MfaWebAuthnMapper;
import com.webauthn4j.WebAuthnManager;
import com.webauthn4j.authenticator.Authenticator;
import com.webauthn4j.converter.AttestedCredentialDataConverter;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.AttestationConveyancePreference;
import com.webauthn4j.data.AuthenticationData;
import com.webauthn4j.data.AuthenticationParameters;
import com.webauthn4j.data.AuthenticatorSelectionCriteria;
import com.webauthn4j.data.AuthenticatorTransport;
import com.webauthn4j.data.PublicKeyCredentialCreationOptions;
import com.webauthn4j.data.PublicKeyCredentialDescriptor;
import com.webauthn4j.data.PublicKeyCredentialParameters;
import com.webauthn4j.data.PublicKeyCredentialRequestOptions;
import com.webauthn4j.data.PublicKeyCredentialRpEntity;
import com.webauthn4j.data.PublicKeyCredentialType;
import com.webauthn4j.data.PublicKeyCredentialUserEntity;
import com.webauthn4j.data.RegistrationData;
import com.webauthn4j.data.RegistrationParameters;
import com.webauthn4j.data.ResidentKeyRequirement;
import com.webauthn4j.data.UserVerificationRequirement;
import com.webauthn4j.data.attestation.AttestationObject;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.data.attestation.authenticator.AuthenticatorData;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.data.attestation.statement.NoneAttestationStatement;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.client.challenge.Challenge;
import com.webauthn4j.data.client.challenge.DefaultChallenge;
import com.webauthn4j.data.extension.authenticator.RegistrationExtensionAuthenticatorOutput;
import com.webauthn4j.server.ServerProperty;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * WebAuthn / Passkey 因子。基于 webauthn4j 完成注册与认证两条流程，
 * 凭证以 AttestedCredentialData 的 CBOR 字节持久化，认证时重建 Authenticator。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class WebAuthnService {

    private static final String STATUS_ACTIVE = "ACTIVE";
    private static final List<PublicKeyCredentialParameters> SUPPORTED_ALGORITHMS = List.of(
            new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.ES256),
            new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.ES384),
            new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.ES512),
            new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.EdDSA),
            new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.RS256),
            new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.RS384),
            new PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, COSEAlgorithmIdentifier.RS512));

    private final MfaWebAuthnMapper webAuthnMapper;
    private final WebAuthnProperties properties;
    private final WebAuthnOriginResolver originResolver;
    private final StringRedisTemplate redis;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;

    @Value("${nexusiam.base-url:http://localhost:8080}")
    private String baseUrl;

    private final ObjectConverter objectConverter = new ObjectConverter();
    private final WebAuthnManager webAuthnManager = WebAuthnManager.createNonStrictWebAuthnManager();
    private final AttestedCredentialDataConverter attestedCredentialDataConverter =
            new AttestedCredentialDataConverter(new ObjectConverter());

    // ==================== 注册 ====================

    @Data
    public static class WebAuthnOptions {
        private String challengeId;
        private String challenge;
        private String rpId;
        private Map<String, Object> publicKey;
        private int expiresInSeconds;
        /** true 表示无用户名登录（discoverable credential） */
        private boolean usernameless;
    }

    /**
     * 发起注册。
     *
     * <p>{@code authenticatorName} 在 begin 阶段采集：{@code navigator.credentials.create()}
     * 弹出的界面由浏览器与操作系统绘制，本平台无法在其中加入输入框，名称只能来自自有表单，
     * 而 begin 是表单仍在页面上、仪式尚未开始的唯一时机。存入挑战后，
     * complete 一侧即使未再次提交表单值也不会丢失名称；用户在浏览器选出认证器后改名时，
     * complete 提交的值优先。</p>
     */
    public WebAuthnOptions beginRegistration(long tenantId, long userId, String username, String displayName,
                                             boolean requireResidentKey, String deviceName,
                                             String authenticatorName) {
        byte[] challengeBytes = CodecUtils.randomBytes(32);
        String challengeId = CodecUtils.uuid();

        PublicKeyCredentialUserEntity user = new PublicKeyCredentialUserEntity(
                String.valueOf(userId).getBytes(StandardCharsets.UTF_8),
                username == null ? String.valueOf(userId) : username,
                displayName == null || displayName.isBlank() ? (username == null ? String.valueOf(userId) : username) : displayName);

        List<PublicKeyCredentialDescriptor> exclude = new ArrayList<>();
        for (MfaWebAuthnEntity existing : listCredentials(tenantId, userId)) {
            exclude.add(new PublicKeyCredentialDescriptor(PublicKeyCredentialType.PUBLIC_KEY,
                    CodecUtils.base64UrlDecode(existing.getCredentialId()), parseTransports(existing.getTransports())));
        }

        ResidentKeyRequirement residentKey = requireResidentKey || properties.isResidentKeyPreferred()
                ? ResidentKeyRequirement.PREFERRED : ResidentKeyRequirement.DISCOURAGED;
        AuthenticatorSelectionCriteria selection = new AuthenticatorSelectionCriteria(
                null, residentKey, userVerification());

        PublicKeyCredentialCreationOptions options = new PublicKeyCredentialCreationOptions(
                new PublicKeyCredentialRpEntity(rpId(), properties.getRpName()),
                user,
                new DefaultChallenge(challengeBytes),
                SUPPORTED_ALGORITHMS,
                properties.getTimeoutMillis(),
                exclude,
                selection,
                attestationPreference(),
                null);

        Map<String, String> profile = new LinkedHashMap<>();
        profile.put("username", username);
        profile.put("deviceName", deviceName);
        profile.put("authenticatorName", requestedName(authenticatorName));
        saveChallenge(challengeId, "REG", tenantId, userId, challengeBytes, profile);
        return toOptions(challengeId, challengeBytes, options, false);
    }

    @Data
    public static class RegisteredCredential {
        private Long id;
        private Long tenantId;
        private Long userId;
        private String credentialId;
        private String aaguid;
        private String algorithm;
        /** 最终落库的认证器名称：用户填写值，或按 AAGUID 派生的默认名 */
        private String authenticatorName;
        private String deviceName;
        private boolean backupEligible;
        private boolean backupState;
        private boolean passkey;
    }

    /**
     * 校验注册响应并落库。
     *
     * <p>{@code userAgent} 只用于派生 device_name（注册环境），不参与认证器型号判定：
     * 同一台机器上的 YubiKey 与系统自带的 Windows Hello 上报的 UA 完全相同，
     * 以 UA 作型号会给两个不同的凭证赋予同一名称。型号只认 AAGUID。</p>
     */
    public RegisteredCredential finishRegistration(long tenantId, long userId, String username,
                                                   String challengeId, String responseJson,
                                                   String deviceName, String authenticatorName,
                                                   String userAgent) {
        Map<String, String> challenge = loadAndConsumeChallenge(challengeId, "REG");
        if (challenge == null) {
            throw new BizException(ErrorCode.WEBAUTHN_FAILED, "WebAuthn 挑战已过期，请重新发起注册");
        }
        long challengeTenant = Long.parseLong(challenge.getOrDefault("tenantId", String.valueOf(tenantId)));
        long challengeUser = Long.parseLong(challenge.getOrDefault("userId", String.valueOf(userId)));
        if (challengeTenant != tenantId || challengeUser != userId) {
            throw new BizException(ErrorCode.WEBAUTHN_FAILED, "WebAuthn 挑战与当前用户不匹配");
        }
        RegistrationData data;
        try {
            data = webAuthnManager.parseRegistrationResponseJSON(responseJson);
        } catch (Exception e) {
            throw new BizException(ErrorCode.WEBAUTHN_FAILED, "WebAuthn 注册响应解析失败: " + e.getMessage(), e);
        }
        ServerProperty serverProperty = serverProperty(challenge.get("challenge"));
        try {
            webAuthnManager.verify(data, new RegistrationParameters(serverProperty, SUPPORTED_ALGORITHMS,
                    UserVerificationRequirement.REQUIRED.getValue().equals(properties.getUserVerificationPreference()), true));
        } catch (Exception e) {
            audit(tenantId, userId, "WEBAUTHN_REGISTER", AuditResult.FAILURE, AuditSeverity.WARN,
                    "WebAuthn 注册校验失败: " + e.getMessage());
            throw new BizException(ErrorCode.WEBAUTHN_FAILED, "WebAuthn 注册校验失败: " + e.getMessage(), e);
        }

        AttestationObject attestationObject = data.getAttestationObject();
        if (attestationObject == null) {
            throw new BizException(ErrorCode.WEBAUTHN_FAILED, "attestationObject 缺失");
        }
        AuthenticatorData<RegistrationExtensionAuthenticatorOutput> authData = attestationObject.getAuthenticatorData();
        AttestedCredentialData acd = authData == null ? null : authData.getAttestedCredentialData();
        if (acd == null) {
            throw new BizException(ErrorCode.WEBAUTHN_FAILED, "attestedCredentialData 缺失");
        }

        String credentialIdB64 = CodecUtils.base64UrlEncode(acd.getCredentialId());
        String credentialIdHash = CodecUtils.sha256Hex(credentialIdB64);
        MfaWebAuthnEntity duplicated = findByCredentialHash(credentialIdHash, null);
        if (duplicated != null && !duplicated.getUserId().equals(userId)) {
            throw new BizException(ErrorCode.CONFLICT, "该认证器已被其他账号注册");
        }

        boolean backupEligible = authData.isFlagBE();
        boolean backupState = authData.isFlagBS();
        String publicKey = CodecUtils.base64UrlEncode(attestedCredentialDataConverter.convert(acd));
        String resolvedDeviceName = firstNonBlank(deviceName, challenge.get("deviceName"));
        String resolvedAuthenticatorName = firstNonBlank(requestedName(authenticatorName),
                requestedName(challenge.get("authenticatorName")));

        MfaWebAuthnEntity entity = duplicated != null ? duplicated : new MfaWebAuthnEntity();
        entity.setTenantId(tenantId);
        entity.setUserId(userId);
        entity.setCredentialId(credentialIdB64);
        entity.setCredentialIdHash(credentialIdHash);
        entity.setPublicKey(publicKey);
        entity.setSignatureCount(authData.getSignCount());
        entity.setAlgorithm(acd.getCOSEKey() == null || acd.getCOSEKey().getAlgorithm() == null
                ? "ES256" : acd.getCOSEKey().getAlgorithm().toSignatureAlgorithm().toString());
        entity.setAaguid(acd.getAaguid() == null ? null : String.valueOf(acd.getAaguid().getValue()));
        entity.setAuthenticatorName(resolveAuthenticatorName(tenantId, userId, duplicated,
                resolvedAuthenticatorName, entity.getAaguid(), backupEligible, data.getTransports()));
        entity.setBackupEligible(backupEligible ? 1 : 0);
        entity.setBackupState(backupState ? 1 : 0);
        entity.setTransports(joinTransports(data.getTransports()));
        entity.setAttestationFormat(attestationObject.getFormat());
        entity.setDeviceName(resolvedDeviceName == null || resolvedDeviceName.isBlank()
                ? describeClient(userAgent, backupEligible) : resolvedDeviceName);
        entity.setStatus(STATUS_ACTIVE);
        if (entity.getIsPrimary() == null) {
            entity.setIsPrimary(countCredentials(tenantId, userId) == 0 ? 1 : 0);
        }
        if (duplicated == null) {
            webAuthnMapper.insert(entity);
        } else {
            webAuthnMapper.updateById(entity);
        }

        RegisteredCredential result = new RegisteredCredential();
        result.setId(entity.getId());
        result.setTenantId(tenantId);
        result.setUserId(userId);
        result.setCredentialId(credentialIdB64);
        result.setAaguid(entity.getAaguid());
        result.setAlgorithm(entity.getAlgorithm());
        result.setAuthenticatorName(entity.getAuthenticatorName());
        result.setDeviceName(entity.getDeviceName());
        result.setBackupEligible(backupEligible);
        result.setBackupState(backupState);
        result.setPasskey(backupEligible || Integer.valueOf(1).equals(entity.getIsPrimary()));

        audit(tenantId, userId, "WEBAUTHN_REGISTER", AuditResult.SUCCESS, AuditSeverity.INFO,
                "注册 WebAuthn 凭证 " + label(entity));
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.PASSKEY_REGISTERED, tenantId)
                .with("userId", userId)
                .with("credentialId", credentialIdB64)
                .with("authenticatorName", entity.getAuthenticatorName())
                .with("deviceName", entity.getDeviceName())
                .with("backupEligible", backupEligible));
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.MFA_ENROLLED, tenantId)
                .with("userId", userId).with("factor", MfaFactors.WEBAUTHN));
        return result;
    }

    // ==================== 认证 ====================

    public WebAuthnOptions beginAuthentication(Long tenantId, Long userId, boolean usernameless) {
        byte[] challengeBytes = CodecUtils.randomBytes(32);
        String challengeId = CodecUtils.uuid();
        List<PublicKeyCredentialDescriptor> allow = new ArrayList<>();
        if (!usernameless && tenantId != null && userId != null) {
            List<MfaWebAuthnEntity> credentials = listCredentials(tenantId, userId);
            if (credentials.isEmpty()) {
                throw new BizException(ErrorCode.PASSKEY_NOT_ENROLLED, "尚未注册 Passkey / 安全密钥");
            }
            for (MfaWebAuthnEntity credential : credentials) {
                allow.add(new PublicKeyCredentialDescriptor(PublicKeyCredentialType.PUBLIC_KEY,
                        CodecUtils.base64UrlDecode(credential.getCredentialId()), parseTransports(credential.getTransports())));
            }
        }
        PublicKeyCredentialRequestOptions options = new PublicKeyCredentialRequestOptions(
                new DefaultChallenge(challengeBytes),
                properties.getTimeoutMillis(),
                rpId(),
                allow.isEmpty() ? null : allow,
                userVerification(),
                null,
                null);
        saveChallenge(challengeId, "AUTH",
                tenantId == null ? 0L : tenantId,
                userId == null ? 0L : userId,
                challengeBytes, null);
        return toOptions(challengeId, challengeBytes, options, usernameless);
    }

    @Data
    public static class AuthenticationOutcome {
        private Long tenantId;
        private Long userId;
        private Long credentialRecordId;
        private String credentialId;
        private String deviceName;
        private long signatureCount;
        private boolean counterRegression;
        private boolean userVerified;
        private boolean passkey;
    }

    /**
     * 认证校验。userId 为空时按 credentialId（或 userHandle）反查凭证，
     * 这就是 Passkey 无用户名登录的入口。
     */
    public AuthenticationOutcome finishAuthentication(Long tenantId, Long userId,
                                                      String challengeId, String responseJson) {
        Map<String, String> challenge = loadAndConsumeChallenge(challengeId, "AUTH");
        if (challenge == null) {
            throw new BizException(ErrorCode.WEBAUTHN_FAILED, "WebAuthn 挑战已过期，请重新发起认证");
        }
        AuthenticationData data;
        try {
            data = webAuthnManager.parseAuthenticationResponseJSON(responseJson);
        } catch (Exception e) {
            throw new BizException(ErrorCode.WEBAUTHN_FAILED, "WebAuthn 认证响应解析失败: " + e.getMessage(), e);
        }
        byte[] rawCredentialId = data.getCredentialId();
        if (rawCredentialId == null || rawCredentialId.length == 0) {
            throw new BizException(ErrorCode.WEBAUTHN_FAILED, "credentialId 缺失");
        }
        String credentialIdB64 = CodecUtils.base64UrlEncode(rawCredentialId);
        MfaWebAuthnEntity credential = findByCredentialHash(CodecUtils.sha256Hex(credentialIdB64), tenantId);
        if (credential == null || !STATUS_ACTIVE.equals(credential.getStatus())) {
            throw new BizException(ErrorCode.PASSKEY_NOT_ENROLLED, "未找到匹配的 Passkey 凭证");
        }
        if (userId != null && !userId.equals(credential.getUserId())) {
            throw new BizException(ErrorCode.WEBAUTHN_FAILED, "凭证不属于当前用户");
        }

        Authenticator authenticator = stored(
                attestedCredentialDataConverter.convert(CodecUtils.base64UrlDecode(credential.getPublicKey())),
                credential.getSignatureCount() == null ? 0L : credential.getSignatureCount(),
                parseTransports(credential.getTransports()));

        ServerProperty serverProperty = serverProperty(challenge.get("challenge"));
        boolean uvRequired = UserVerificationRequirement.REQUIRED.getValue()
                .equals(properties.getUserVerificationPreference());
        try {
            webAuthnManager.verify(data, new AuthenticationParameters(serverProperty, authenticator, uvRequired, true));
        } catch (Exception e) {
            audit(credential.getTenantId(), credential.getUserId(), "WEBAUTHN_AUTH", AuditResult.FAILURE,
                    AuditSeverity.WARN, "WebAuthn 认证校验失败: " + e.getMessage());
            throw new BizException(ErrorCode.WEBAUTHN_FAILED, "WebAuthn 认证校验失败: " + e.getMessage(), e);
        }

        AuthenticatorData<?> authData = data.getAuthenticatorData();
        long newCount = authData == null ? 0L : authData.getSignCount();
        long storedCount = credential.getSignatureCount() == null ? 0L : credential.getSignatureCount();
        boolean regression = (newCount != 0 || storedCount != 0) && newCount <= storedCount;

        MfaWebAuthnEntity update = new MfaWebAuthnEntity();
        update.setId(credential.getId());
        update.setSignatureCount(newCount);
        update.setLastUsedAt(LocalDateTime.now());
        if (authData != null && authData.isFlagBS()) {
            update.setBackupState(1);
        }
        webAuthnMapper.updateById(update);

        if (regression) {
            log.warn("webauthn signature counter regression: credential={}, stored={}, reported={} - possible cloned authenticator",
                    credentialIdB64, storedCount, newCount);
            audit(credential.getTenantId(), credential.getUserId(), "WEBAUTHN_COUNTER_REGRESSION",
                    AuditResult.SUCCESS, AuditSeverity.CRITICAL,
                    "WebAuthn 签名计数器回退（stored=" + storedCount + ", reported=" + newCount + "），疑似认证器被克隆");
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.RISK_DETECTED, credential.getTenantId())
                    .with("userId", credential.getUserId())
                    .with("detectionType", "WEBAUTHN_COUNTER_REGRESSION")
                    .with("credentialId", credentialIdB64)
                    .with("storedCount", storedCount)
                    .with("reportedCount", newCount));
            if (properties.isRejectOnCounterRegression()) {
                throw new BizException(ErrorCode.WEBAUTHN_FAILED, "认证器签名计数器异常回退，已拒绝本次认证");
            }
        }

        AuthenticationOutcome outcome = new AuthenticationOutcome();
        outcome.setTenantId(credential.getTenantId());
        outcome.setUserId(credential.getUserId());
        outcome.setCredentialRecordId(credential.getId());
        outcome.setCredentialId(credentialIdB64);
        outcome.setDeviceName(credential.getDeviceName());
        outcome.setSignatureCount(newCount);
        outcome.setCounterRegression(regression);
        outcome.setUserVerified(authData != null && authData.isFlagUV());
        outcome.setPasskey(Integer.valueOf(1).equals(credential.getBackupEligible())
                || Integer.valueOf(1).equals(credential.getIsPrimary()));
        return outcome;
    }

    // ==================== 查询与维护 ====================

    public List<MfaWebAuthnEntity> listCredentials(Long tenantId, Long userId) {
        return webAuthnMapper.selectList(new LambdaQueryWrapper<MfaWebAuthnEntity>()
                .eq(MfaWebAuthnEntity::getTenantId, tenantId)
                .eq(MfaWebAuthnEntity::getUserId, userId)
                .eq(MfaWebAuthnEntity::getStatus, STATUS_ACTIVE)
                .orderByDesc(MfaWebAuthnEntity::getIsPrimary)
                .orderByDesc(MfaWebAuthnEntity::getId));
    }

    public int countCredentials(Long tenantId, Long userId) {
        Long count = webAuthnMapper.selectCount(new LambdaQueryWrapper<MfaWebAuthnEntity>()
                .eq(MfaWebAuthnEntity::getTenantId, tenantId)
                .eq(MfaWebAuthnEntity::getUserId, userId)
                .eq(MfaWebAuthnEntity::getStatus, STATUS_ACTIVE));
        return count == null ? 0 : count.intValue();
    }

    public int countPasskeys(Long tenantId, Long userId) {
        Long count = webAuthnMapper.selectCount(new LambdaQueryWrapper<MfaWebAuthnEntity>()
                .eq(MfaWebAuthnEntity::getTenantId, tenantId)
                .eq(MfaWebAuthnEntity::getUserId, userId)
                .eq(MfaWebAuthnEntity::getStatus, STATUS_ACTIVE)
                .and(w -> w.eq(MfaWebAuthnEntity::getBackupEligible, 1).or().eq(MfaWebAuthnEntity::getIsPrimary, 1)));
        return count == null ? 0 : count.intValue();
    }

    /**
     * 按 id + 租户 + 用户定位一个凭证。三个条件缺一不可：
     * 缺少 tenantId 即跨租户，缺少 userId 即可操作他人凭证。
     * 删除与改名共用这一处，避免两条路径的收敛范围产生偏差。
     */
    private MfaWebAuthnEntity findOwned(long tenantId, long userId, Long credentialRecordId) {
        MfaWebAuthnEntity entity = webAuthnMapper.selectOne(new LambdaQueryWrapper<MfaWebAuthnEntity>()
                .eq(MfaWebAuthnEntity::getId, credentialRecordId)
                .eq(MfaWebAuthnEntity::getTenantId, tenantId)
                .eq(MfaWebAuthnEntity::getUserId, userId)
                .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "凭证不存在");
        }
        return entity;
    }

    /**
     * 重命名自己的凭证。
     *
     * <p>名称是用户在列表中识别凭证的唯一依据。取得会话的攻击者可把新绑定的凭证改成用户熟悉的
     * 名称，使受害者无法察觉账号已被接管，因此改名与删除同级留痕。</p>
     */
    public MfaWebAuthnEntity rename(long tenantId, long userId, Long credentialRecordId, String authenticatorName) {
        MfaWebAuthnEntity entity = findOwned(tenantId, userId, credentialRecordId);
        // 此处与注册时的取名不同：空名必须报错而不是退回自动派生，
        // 用户提交保存但未填写名称时，静默改成系统派生名不符合其请求
        String name = authenticatorName == null ? "" : authenticatorName.trim();
        if (name.isEmpty()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "认证器名称不能为空");
        }
        requireNameWithinColumn(name);
        String previous = entity.getAuthenticatorName() == null || entity.getAuthenticatorName().isBlank()
                ? "（无）" : entity.getAuthenticatorName();

        MfaWebAuthnEntity update = new MfaWebAuthnEntity();
        update.setId(entity.getId());
        update.setAuthenticatorName(name);
        webAuthnMapper.updateById(update);

        audit(tenantId, userId, "WEBAUTHN_RENAME", AuditResult.SUCCESS, AuditSeverity.INFO,
                "重命名 WebAuthn 凭证：" + previous + " → " + name);
        entity.setAuthenticatorName(name);
        MfaWebAuthnEntity refreshed = webAuthnMapper.selectById(entity.getId());
        return refreshed == null ? entity : refreshed;
    }

    public void remove(long tenantId, long userId, Long credentialRecordId) {
        MfaWebAuthnEntity entity = findOwned(tenantId, userId, credentialRecordId);
        webAuthnMapper.deleteById(entity.getId());
        audit(tenantId, userId, "WEBAUTHN_REMOVE", AuditResult.SUCCESS, AuditSeverity.INFO,
                "删除 WebAuthn 凭证 " + label(entity));
    }

    public MfaWebAuthnEntity findByCredentialHash(String credentialIdHash, Long tenantId) {
        LambdaQueryWrapper<MfaWebAuthnEntity> wrapper = new LambdaQueryWrapper<MfaWebAuthnEntity>()
                .eq(MfaWebAuthnEntity::getCredentialIdHash, credentialIdHash);
        if (tenantId != null) {
            wrapper.eq(MfaWebAuthnEntity::getTenantId, tenantId);
        }
        return webAuthnMapper.selectOne(wrapper.last("LIMIT 1"));
    }

    /** 无用户名登录时按 rpId 查候选凭证（全部 ACTIVE 凭证均可能匹配，由前端断言决定）。 */
    public List<MfaWebAuthnEntity> discoverCandidates(Long tenantId) {
        LambdaQueryWrapper<MfaWebAuthnEntity> wrapper = new LambdaQueryWrapper<MfaWebAuthnEntity>()
                .eq(MfaWebAuthnEntity::getStatus, STATUS_ACTIVE);
        if (tenantId != null) {
            wrapper.eq(MfaWebAuthnEntity::getTenantId, tenantId);
        }
        return webAuthnMapper.selectList(wrapper.last("LIMIT 200"));
    }

    // ==================== 内部工具 ====================

    /**
     * 认证器名称的落库值：用户已填写则取用户值，未填写则按 AAGUID 派生。
     *
     * <p>派生名必须带编号：同一用户名下两个同型号 YubiKey 若都叫
     * "YubiKey · 外接"，用户删除遗失的那个时无法确定目标。</p>
     */
    private String resolveAuthenticatorName(long tenantId, long userId, MfaWebAuthnEntity duplicated,
                                            String requested, String aaguid, boolean backupEligible,
                                            Set<AuthenticatorTransport> transports) {
        if (requested != null) {
            return requested;
        }
        if (duplicated != null && duplicated.getAuthenticatorName() != null
                && !duplicated.getAuthenticatorName().isBlank()) {
            // 同一凭证重新注册：名称是用户对该凭证的标识，不因重新注册而重新编号
            return duplicated.getAuthenticatorName();
        }
        return AuthenticatorNamer.distinguish(
                AuthenticatorNamer.describe(aaguid, backupEligible, transports),
                takenNames(tenantId, userId, duplicated == null ? null : duplicated.getId()));
    }

    private List<String> takenNames(long tenantId, long userId, Long excludeId) {
        List<String> names = new ArrayList<>();
        for (MfaWebAuthnEntity existing : listCredentials(tenantId, userId)) {
            if (existing.getId() != null && existing.getId().equals(excludeId)) {
                continue;
            }
            if (existing.getAuthenticatorName() != null && !existing.getAuthenticatorName().isBlank()) {
                names.add(existing.getAuthenticatorName());
            }
        }
        return names;
    }

    /** 用户填写的名称，trim 后为空表示未填写，交由自动派生。 */
    private static String requestedName(String raw) {
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        requireNameWithinColumn(trimmed);
        return trimmed;
    }

    /**
     * 超过列宽即拒绝，不截断：截断后用户看到的与落库值不一致，
     * 两个名称前缀相同的凭证还可能被截成同一字符串。
     * {@code String.length()} 统计 UTF-16 码元，遇到 emoji 会比 MySQL 的字符数多算，
     * 多算的方向是拒绝而不是溢出，符合此处取舍。
     */
    private static void requireNameWithinColumn(String name) {
        if (name.length() > AuthenticatorNamer.NAME_MAX_LENGTH) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "认证器名称不能超过 " + AuthenticatorNamer.NAME_MAX_LENGTH + " 个字符");
        }
    }

    /**
     * device_name 记录注册环境，与 authenticator_name 记录的凭证型号分开。
     * 用户未自行填写时，UA 派生的浏览器 + 系统比笼统的 "Passkey" 提供更多定位信息：
     * 列表中出现未知凭证时，可据此确定注册所用的机器。
     */
    private static String describeClient(String userAgent, boolean backupEligible) {
        String browser = IpUtils.userAgentBrowser(userAgent);
        String os = IpUtils.userAgentOs(userAgent);
        List<String> parts = new ArrayList<>(2);
        if (isIdentified(browser)) {
            parts.add(browser);
        }
        if (isIdentified(os)) {
            parts.add(os);
        }
        return parts.isEmpty() ? (backupEligible ? "Passkey" : "安全密钥") : String.join(" / ", parts);
    }

    private static boolean isIdentified(String value) {
        return value != null && !value.isBlank() && !"unknown".equals(value) && !"Other".equals(value);
    }

    /** 审计与事件中指代该凭证的字符串：取用户在列表中可识别的名称。 */
    private static String label(MfaWebAuthnEntity entity) {
        if (entity.getAuthenticatorName() != null && !entity.getAuthenticatorName().isBlank()) {
            return entity.getAuthenticatorName();
        }
        return entity.getDeviceName() == null || entity.getDeviceName().isBlank()
                ? "未命名凭证" : entity.getDeviceName();
    }

    private static String firstNonBlank(String preferred, String fallback) {
        return preferred == null || preferred.isBlank() ? fallback : preferred;
    }

    private WebAuthnOptions toOptions(String challengeId, byte[] challengeBytes, Object options, boolean usernameless) {
        WebAuthnOptions result = new WebAuthnOptions();
        result.setChallengeId(challengeId);
        result.setChallenge(CodecUtils.base64UrlEncode(challengeBytes));
        result.setRpId(rpId());
        result.setExpiresInSeconds(properties.getChallengeTtlSeconds());
        result.setUsernameless(usernameless);
        try {
            String json = objectConverter.getJsonConverter().writeValueAsString(options);
            result.setPublicKey(JsonUtils.toMap(json));
        } catch (Exception e) {
            log.warn("serialize webauthn options failed: {}", e.getMessage());
            result.setPublicKey(new LinkedHashMap<>());
        }
        return result;
    }

    /**
     * 写入挑战。附加字段用 map 传递而不是继续追加形参：此处已有多个相邻的 String 参数，
     * 调换两个实参编译器不会报错，只会使用户填写的名称静默变成设备名。
     */
    private void saveChallenge(String challengeId, String kind, long tenantId, long userId,
                               byte[] challengeBytes, Map<String, String> profile) {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("kind", kind);
        fields.put("tenantId", String.valueOf(tenantId));
        fields.put("userId", String.valueOf(userId));
        fields.put("challenge", CodecUtils.base64UrlEncode(challengeBytes));
        fields.put("rpId", rpId());
        if (profile != null) {
            profile.forEach((key, value) -> {
                // Redis 哈希不接受 null 值，未提供的字段直接不写，读的一侧按缺失处理
                if (value != null) {
                    fields.put(key, value);
                }
            });
        }
        redis.opsForHash().putAll(RedisKeys.webAuthnChallenge(challengeId), fields);
        redis.expire(RedisKeys.webAuthnChallenge(challengeId), Duration.ofSeconds(properties.getChallengeTtlSeconds()));
    }

    private Map<String, String> loadAndConsumeChallenge(String challengeId, String expectedKind) {
        if (challengeId == null || challengeId.isBlank()) {
            return null;
        }
        String key = RedisKeys.webAuthnChallenge(challengeId);
        Map<Object, Object> raw = redis.opsForHash().entries(key);
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        redis.delete(key);
        Map<String, String> result = new LinkedHashMap<>();
        raw.forEach((k, v) -> result.put(String.valueOf(k), v == null ? null : String.valueOf(v)));
        if (!expectedKind.equals(result.get("kind"))) {
            return null;
        }
        return result;
    }

    private ServerProperty serverProperty(String challengeBase64Url) {
        Challenge challenge = new DefaultChallenge(CodecUtils.base64UrlDecode(challengeBase64Url));
        String rpId = rpId();
        return new ServerProperty(origins(rpId), rpId, challenge, null);
    }

    /**
     * 允许的 Origin 集合 = 显式配置（或基址）+ <b>本次请求所在的 Origin</b>。
     *
     * <p>第三项是多租户子域入口的关键：按 {@code {租户编码}.{基域}} 登录时，浏览器提交的 origin
     * 是子域而不是基址，只认基址会使注册与认证在同一套配置下必然失败，报错形如
     * {@code The collectedClientData 'https://sxu.example.com' origin doesn't match
     * any of the preconfigured server origin}。</p>
     *
     * <p>加入集合的 origin 已通过两道校验（在依赖域之下、且确实解析到本部署的某个租户），
     * 因此这不是放宽边界，而是覆盖「同一部署、多个入口」这一本就合法的情形。
     * 取不到请求或 origin 不满足条件时返回 null，此处退回仅按配置校验。</p>
     */
    private Set<Origin> origins(String rpId) {
        Set<Origin> result = new LinkedHashSet<>();
        if (properties.getAllowedOrigins() != null) {
            for (String origin : properties.getAllowedOrigins()) {
                addOrigin(result, origin);
            }
        }
        if (result.isEmpty() && baseUrl != null && !baseUrl.isBlank()) {
            addOrigin(result, baseUrl);
        }
        addOrigin(result, originResolver.resolve(rpId));
        return result;
    }

    /**
     * 单个 origin 解析失败只忽略该项，不使整次仪式抛异常。
     * 不把 {@code Origin.create(baseUrl)} 直接放进集合：基址一旦写成带路径的形式
     * （如 {@code https://iam.example.com/iam}），报错会指向 WebAuthn 而根因是配置。
     */
    private static void addOrigin(Set<Origin> target, String raw) {
        if (raw == null || raw.isBlank()) {
            return;
        }
        try {
            target.add(Origin.create(raw.trim()));
        } catch (Exception e) {
            log.debug("ignore invalid webauthn origin {}", raw);
        }
    }

    /**
     * 依赖域（rpId）。显式配置优先；未配置时取 {@code nexusiam.base-url} 的 host。
     *
     * <p>留空即推导：WebAuthn 允许 rpId 等于当前 origin 的主机或其父域，多租户子域部署的正确取值
     * 即基址主机（它同时是 {@code {编码}.{基域}} 的父域）。默认写死 localhost 会使配置了 base-url
     * 但未设 WEBAUTHN_RP_ID 的部署在浏览器侧无法创建凭据，且报错与访问域名无关。</p>
     *
     * <p>反向约束：把 rpId 显式配成某个租户子域会使其它子域的 Passkey 全部不可用；修改 rpId 会使
     * 已注册的凭据失效。</p>
     */
    private String rpId() {
        String configured = properties.getRpId();
        if (configured != null && !configured.isBlank()) {
            return configured.trim();
        }
        String host = hostOf(baseUrl);
        return host == null || host.isBlank() ? "localhost" : host;
    }

    /** 从绝对地址里取 host（小写）；配的不是 URL 时返回 null。 */
    private static String hostOf(String url) {
        if (url == null || url.isBlank()) {
            return null;
        }
        try {
            String host = URI.create(url.trim()).getHost();
            return host == null ? null : host.toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private UserVerificationRequirement userVerification() {
        return switch (properties.getUserVerificationPreference() == null ? "preferred"
                : properties.getUserVerificationPreference().toLowerCase()) {
            case "required" -> UserVerificationRequirement.REQUIRED;
            case "discouraged" -> UserVerificationRequirement.DISCOURAGED;
            default -> UserVerificationRequirement.PREFERRED;
        };
    }

    private AttestationConveyancePreference attestationPreference() {
        return switch (properties.getAttestationPreference() == null ? "none"
                : properties.getAttestationPreference().toLowerCase()) {
            case "direct" -> AttestationConveyancePreference.DIRECT;
            case "indirect" -> AttestationConveyancePreference.INDIRECT;
            case "enterprise" -> AttestationConveyancePreference.ENTERPRISE;
            default -> AttestationConveyancePreference.NONE;
        };
    }

    private Set<AuthenticatorTransport> parseTransports(String joined) {
        if (joined == null || joined.isBlank()) {
            return Collections.emptySet();
        }
        Set<AuthenticatorTransport> result = new HashSet<>();
        for (String item : joined.split(",")) {
            String value = item.trim();
            if (value.isEmpty()) {
                continue;
            }
            try {
                result.add(AuthenticatorTransport.create(value));
            } catch (Exception e) {
                log.debug("ignore unknown transport {}", value);
            }
        }
        return result;
    }

    private String joinTransports(Set<AuthenticatorTransport> transports) {
        if (transports == null || transports.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (AuthenticatorTransport transport : transports) {
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(transport.getValue());
        }
        return sb.toString();
    }

    private void audit(long tenantId, long userId, String eventType, AuditResult result,
                       AuditSeverity severity, String message) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHENTICATION)
                .eventType(eventType)
                .action(eventType)
                .result(result)
                .severity(severity)
                .actorType("USER")
                .actorId(String.valueOf(userId))
                .targetType("MFA_CREDENTIAL")
                .targetId(String.valueOf(userId))
                .resource("webauthn")
                .errorMessage(result == AuditResult.SUCCESS ? null : message)
                .detail(new LinkedHashMap<>(Map.of("message", message == null ? "" : message)))
                .build());
    }

    /** 数据库凭证重建出的认证器，只保留校验所需字段。 */
    private static final class StoredAuthenticator implements Authenticator {

        private final AttestedCredentialData attestedCredentialData;
        private final com.webauthn4j.data.attestation.statement.AttestationStatement attestationStatement;
        private long counter;
        private final Set<AuthenticatorTransport> transports;

        private StoredAuthenticator(AttestedCredentialData attestedCredentialData,
                                    com.webauthn4j.data.attestation.statement.AttestationStatement attestationStatement,
                                    long counter, Set<AuthenticatorTransport> transports) {
            this.attestedCredentialData = attestedCredentialData;
            this.attestationStatement = attestationStatement;
            this.counter = counter;
            this.transports = transports == null ? Collections.emptySet() : transports;
        }

        @Override
        public AttestedCredentialData getAttestedCredentialData() {
            return attestedCredentialData;
        }

        @Override
        public com.webauthn4j.data.attestation.statement.AttestationStatement getAttestationStatement() {
            return attestationStatement;
        }

        @Override
        public long getCounter() {
            return counter;
        }

        @Override
        public void setCounter(long counter) {
            this.counter = counter;
        }

        @Override
        public Set<AuthenticatorTransport> getTransports() {
            return transports;
        }
    }

    static Authenticator stored(AttestedCredentialData acd, long counter, Set<AuthenticatorTransport> transports) {
        return new StoredAuthenticator(acd, new NoneAttestationStatement(), counter, transports);
    }

    static List<String> splitCsv(String value) {
        return value == null || value.isBlank() ? List.of() : Arrays.stream(value.split(",")).map(String::trim).toList();
    }
}
