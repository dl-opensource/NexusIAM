package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.crypto.PasswordHasher;
import com.nexusiam.identity.entity.CredentialEntity;
import com.nexusiam.identity.entity.PasswordHistoryEntity;
import com.nexusiam.identity.entity.PasswordPolicyEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.CredentialMapper;
import com.nexusiam.identity.mapper.PasswordHistoryMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.support.UserStatusFlow;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 口令生命周期：设置/修改/重置。口令一律经 PasswordHasher 哈希后写入
 * nxi_credential，绝不存明文；每次变更写 nxi_password_history 防复用。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PasswordService {

    private static final int HISTORY_KEEP = 24;

    /**
     * 允许迁入的存量哈希算法。
     *
     * <p>不含 {@code plain}：明文口令走 {@code initial_password}，由平台按当前首选算法哈希。
     * 允许明文原样落库会绕过「绝不存明文」这条边界。</p>
     */
    private static final Set<String> IMPORTABLE_ALGORITHMS = Set.of(
            PasswordHasher.ALG_BCRYPT, PasswordHasher.ALG_ARGON2, PasswordHasher.ALG_SM3,
            PasswordHasher.ALG_MD5_USER_SALT, PasswordHasher.ALG_SHA256_SALT,
            PasswordHasher.ALG_SHA512_SALT, PasswordHasher.ALG_PBKDF2_SALT,
            PasswordHasher.ALG_PBKDF2_DJANGO);

    /** 自带算法前缀的哈希：算法列与串内前缀必须一致，否则校验进入错误分支并恒返回 false。 */
    private static final Set<String> SELF_DESCRIBING = Set.of(
            PasswordHasher.ALG_BCRYPT, PasswordHasher.ALG_ARGON2,
            PasswordHasher.ALG_SM3, PasswordHasher.ALG_PBKDF2_DJANGO);

    private final CredentialMapper credentialMapper;
    private final PasswordHistoryMapper historyMapper;
    private final UserMapper userMapper;
    private final PasswordHasher passwordHasher;
    private final PasswordPolicyService policyService;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;

    @Value("${nexusiam.security.password-algorithm:bcrypt}")
    private String algorithm;

    public boolean verifyPassword(Long tenantId, Long userId, String rawPassword) {
        CredentialEntity credential = findActiveCredential(tenantId, userId);
        return credential != null && passwordHasher.matches(rawPassword, credential.getSecret(),
                credential.getAlgorithm(), credential.getSalt());
    }

    /**
     * 把存量算法的哈希重算成当前首选算法，口令本身不变。
     *
     * <p>不复用 {@link #store}：那条路要校验口令策略、写密码历史、刷新 password_changed_at
     * 与过期时间。迁入的口令往往不满足现行复杂度策略，走 store 会被挡下并停在弱哈希上；
     * 按登录时刻重置过期时间也不正确。这里只改凭据行的算法与哈希，并清掉外部盐——
     * 自有算法的盐已内嵌在哈希串里。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public void rehashPassword(Long tenantId, Long userId, String rawPassword) {
        CredentialEntity credential = findActiveCredential(tenantId, userId);
        if (credential == null) {
            return;
        }
        String hash = passwordHasher.hash(rawPassword, algorithm);
        String target = passwordHasher.algorithmOf(hash);
        credentialMapper.update(null, new LambdaUpdateWrapper<CredentialEntity>()
                .eq(CredentialEntity::getId, credential.getId())
                .eq(CredentialEntity::getTenantId, tenantId)
                .set(CredentialEntity::getAlgorithm, target)
                .set(CredentialEntity::getSecret, hash)
                .set(CredentialEntity::getSalt, null));
        auditService.record(baseAudit(tenantId, userId, usernameOf(tenantId, userId), "user.password.rehash")
                .addDetail("from", credential.getAlgorithm())
                .addDetail("to", target));
    }

    /**
     * 迁入外部身份平台的存量口令哈希，口令本身不变。
     *
     * <p>与 {@link #rehashPassword} 同样绕开 {@link #store}：迁入的口令通常不满足现行复杂度
     * 策略，会被立即拒绝；按导入时刻刷新 password_changed_at 与过期时间相当于为所有迁入
     * 用户延长一个完整的口令有效期。</p>
     *
     * <p>不写密码历史：此处无法取得明文，写入的只会是同一条外来哈希，对防复用无效，且会使
     * 历史表出现非本平台算法的行。首次实际改密时历史从头记录。</p>
     *
     * <p>不强制改密：迁移须允许用户使用原口令继续登录。弱哈希在首次登录时由
     * {@code LoginOrchestrator} 按 {@code needsUpgrade} 重算为首选算法。</p>
     *
     * <p>仍发布 {@code user.password.changed}：导入会覆盖已存在账号的凭据，效果等同于一次改密，
     * 该用户可能持有活跃会话，是否下线由监听器判定。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public void importHashedPassword(Long tenantId, Long userId, String hashAlgorithm,
                                     String secret, String salt, String operator) {
        if (secret == null || secret.isBlank()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "password_hash 不能为空");
        }
        if (hashAlgorithm == null || hashAlgorithm.isBlank()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "password_algorithm 不能为空：存量哈希不带算法前缀，少了它无从判断该怎么校验");
        }
        String declared = hashAlgorithm.trim().toLowerCase(Locale.ROOT);
        if (PasswordHasher.ALG_PLAIN.equals(declared)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "不接受 plain：明文口令请填 initial_password，由平台按当前算法哈希后落库");
        }
        if (!IMPORTABLE_ALGORITHMS.contains(declared)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "不支持迁入的口令算法 " + hashAlgorithm + "；可选 " + IMPORTABLE_ALGORITHMS);
        }
        String hash = secret.trim();
        // 算法列与哈希形态不一致时 matches 进入错误分支并恒返回 false，表现为导入成功但无法登录，
        // 且不产生错误线索。因此在导入处即拒绝。
        boolean selfDescribing = hash.startsWith("$2a$") || hash.startsWith("$2b$")
                || hash.startsWith("$2y$") || hash.startsWith("$argon2")
                || hash.startsWith(PasswordHasher.ALG_SM3 + "$") || hash.startsWith("pbkdf2_sha256$");
        if (SELF_DESCRIBING.contains(declared) != selfDescribing) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "password_algorithm=" + declared + " 与 password_hash 的形态不一致："
                            + (selfDescribing ? "该哈希自带算法前缀，请按前缀声明算法"
                            : "该算法的哈希是裸 hex/base64，不能声明成自带前缀的算法"));
        }
        if (PasswordHasher.ALG_PBKDF2_SALT.equals(declared) && (salt == null || salt.isBlank())) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "pbkdf2-salt 必须提供 password_salt，缺盐时校验恒为 false");
        }

        CredentialEntity credential = findActiveCredential(tenantId, userId);
        if (credential == null) {
            credential = new CredentialEntity();
            credential.setTenantId(tenantId);
            credential.setUserId(userId);
            credential.setType("PASSWORD");
            credential.setStatus("ACTIVE");
            credential.setPrimaryFlag(1);
            credential.setAlgorithm(declared);
            credential.setSecret(hash);
            credential.setSalt(salt == null || salt.isBlank() ? null : salt.trim());
            credentialMapper.insert(credential);
        } else {
            credentialMapper.update(null, new LambdaUpdateWrapper<CredentialEntity>()
                    .eq(CredentialEntity::getId, credential.getId())
                    .eq(CredentialEntity::getTenantId, tenantId)
                    .set(CredentialEntity::getAlgorithm, declared)
                    .set(CredentialEntity::getSecret, hash)
                    .set(CredentialEntity::getSalt, salt == null || salt.isBlank() ? null : salt.trim())
                    .set(CredentialEntity::getStatus, "ACTIVE"));
        }
        UserEntity update = new UserEntity();
        update.setId(userId);
        update.setMustChangePassword(0);
        userMapper.updateById(update);

        eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_PASSWORD_CHANGED, tenantId)
                .with("userId", userId)
                .with("mustChangePassword", false)
                .with("operator", operator));
        auditService.record(baseAudit(tenantId, userId, operator, "user.password.import")
                .addDetail("algorithm", declared)
                .addDetail("salted", salt != null && !salt.isBlank()));
    }

    /**
     * 设置初始口令（创建 / CSV 导入 / 身份源同步场景）。
     *
     * <p>"初始"只对创建路径成立：CSV 导入与身份源同步更新的是已存在的账号，它可能早有口令、
     * 也可能正持有活跃会话。因此这条路径同样发 {@code user.password.changed}，由
     * {@code SessionRevocationListener} 决定是否下线，取舍见 {@link #store}。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public void setInitialPassword(Long tenantId, Long userId, String rawPassword,
                                   boolean mustChange, String operator) {
        List<String> violations = policyService.validate(tenantId, rawPassword, usernameOf(tenantId, userId));
        if (!violations.isEmpty()) {
            throw new BizException(ErrorCode.PASSWORD_POLICY_VIOLATION, String.join("；", violations));
        }
        store(tenantId, userId, rawPassword, mustChange, operator, "user.password.set");
    }

    /**
     * 用户自助修改密码：只校验策略（含历史复用），不校验旧密码。
     *
     * <p>调用方的身份已经确定——自助路径来自 {@code SecurityContext}，强制改密路径来自一次性
     * {@code passwordChangeToken}。补偿控制是改密后吊销该用户的其他会话并留下
     * {@code user.password.changed} 审计；残余风险（持有一个被劫持的活跃会话即可改口令）
     * 是产品明确接受的取舍。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public void changePassword(Long tenantId, Long userId, String newPassword) {
        // 同步进来的用户没有 credential 行，"与当前口令相同"这条对首次设置口令的人不适用
        CredentialEntity credential = findActiveCredential(tenantId, userId);
        if (credential != null && passwordHasher.matches(newPassword, credential.getSecret(),
                credential.getAlgorithm(), credential.getSalt())) {
            throw new BizException(ErrorCode.PASSWORD_HISTORY_CONFLICT, "新密码不能与当前密码相同");
        }
        UserEntity user = requireUser(tenantId, userId);
        List<String> violations = policyService.validateForUser(tenantId, userId, newPassword, user.getUsername());
        if (!violations.isEmpty()) {
            auditFailure(tenantId, userId, "user.password.change_failed", String.join("；", violations));
            throw new BizException(ErrorCode.PASSWORD_POLICY_VIOLATION, String.join("；", violations));
        }
        store(tenantId, userId, newPassword, false, user.getUsername(), "user.password.changed");
    }

    /** 管理员/系统重置密码。newPassword 为空时自动生成随机密码并返回。 */
    @Transactional(rollbackFor = Exception.class)
    public String adminResetPassword(Long tenantId, Long userId, String newPassword,
                                     boolean mustChange, String operator, String reason) {
        UserEntity user = requireUser(tenantId, userId);
        // 重置口令是接管该账号最直接的一条：租户侧只按 tenant_id 校验，同租户的 TENANT_ADMIN
        // 本来可以一步跨到 PLATFORM_ADMIN（它的跨租户能力绑在平台租户上，与账号行落在哪个租户无关）。
        SecurityUtils.requireCanOperatePlatformAdmin(user.getIsPlatformAdmin());
        String generated = null;
        String raw = newPassword;
        if (raw == null || raw.isBlank()) {
            generated = generateStrongPassword();
            raw = generated;
        } else {
            List<String> violations = policyService.validateForUser(tenantId, userId, raw, user.getUsername());
            if (!violations.isEmpty()) {
                throw new BizException(ErrorCode.PASSWORD_POLICY_VIOLATION, String.join("；", violations));
            }
        }
        store(tenantId, userId, raw, mustChange, operator, "user.password.reset");
        AuditEvent audit = baseAudit(tenantId, userId, user.getUsername(), "user.password.reset");
        audit.addDetail("byAdmin", true).addDetail("reason", reason).addDetail("generated", generated != null);
        auditService.record(audit);
        return generated;
    }

    /** 忘记密码流程：凭已核销的 PASSWORD_RESET 令牌设置新密码。 */
    @Transactional(rollbackFor = Exception.class)
    public void resetPasswordByUser(Long tenantId, Long userId, String newPassword) {
        UserEntity user = requireUser(tenantId, userId);
        // 与 adminResetPassword 同一口径：令牌证明的是「持有这个账号的凭据」，不是「有权操作这个账号」，
        // 否则签发侧一旦漏掉守卫，这里就成了跨到 PLATFORM_ADMIN 的后门。匿名自助（找回密码、首登强制改密）
        // 此刻没有主体，令牌/票据本身就是本人的身份证明，那一支不拦。
        if (SecurityUtils.currentPrincipal().isPresent()) {
            SecurityUtils.requireCanOperatePlatformAdmin(user.getIsPlatformAdmin());
        }
        List<String> violations = policyService.validateForUser(tenantId, userId, newPassword, user.getUsername());
        if (!violations.isEmpty()) {
            throw new BizException(ErrorCode.PASSWORD_POLICY_VIOLATION, String.join("；", violations));
        }
        store(tenantId, userId, newPassword, false, user.getUsername(), "user.password.reset_by_token");
        releaseBruteForceLock(tenantId, user);
    }

    /**
     * 令牌改密后解除「连续失败自动锁定」：用户通常正是被锁定才来找回密码，改完口令仍被
     * locked_until 拦住会让整个流程无效。
     *
     * 只认 locked_until：自动锁定一定会写它，管理员手工置 LOCKED 不会。管理员锁只能由管理员
     * 解除，否则控制住邮箱的人即可自助绕过封禁。
     */
    private void releaseBruteForceLock(Long tenantId, UserEntity user) {
        if (user.getLockedUntil() == null) {
            return;
        }
        if (UserStatusFlow.LOCKED.equals(user.getStatus())) {
            UserEntity update = new UserEntity();
            update.setId(user.getId());
            update.setStatus(UserStatusFlow.ACTIVE);
            userMapper.updateById(update);
        }
        userMapper.clearLoginLock(user.getId());
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_UNLOCKED, tenantId)
                .with("userId", user.getId())
                .with("username", user.getUsername())
                .with("reason", "PASSWORD_RESET"));
    }

    public boolean isExpired(UserEntity user) {
        return user.getPasswordExpiredAt() != null && user.getPasswordExpiredAt().isBefore(LocalDateTime.now());
    }

    /** 生成满足默认复杂度要求的随机密码（16 位，含大小写/数字/特殊字符）。 */
    public String generateStrongPassword() {
        String base = CodecUtils.randomToken(12);
        return base + "A1@" + CodecUtils.randomToken(1).toLowerCase();
    }

    private void store(Long tenantId, Long userId, String rawPassword,
                       boolean mustChange, String operator, String eventType) {
        String hash = passwordHasher.hash(rawPassword, algorithm);
        CredentialEntity credential = findActiveCredential(tenantId, userId);
        if (credential == null) {
            credential = new CredentialEntity();
            credential.setTenantId(tenantId);
            credential.setUserId(userId);
            credential.setType("PASSWORD");
            credential.setAlgorithm(passwordHasher.algorithmOf(hash));
            credential.setSecret(hash);
            credential.setStatus("ACTIVE");
            credential.setPrimaryFlag(1);
            credentialMapper.insert(credential);
        } else {
            credential.setAlgorithm(passwordHasher.algorithmOf(hash));
            credential.setSecret(hash);
            credential.setStatus("ACTIVE");
            credentialMapper.updateById(credential);
        }

        PasswordHistoryEntity history = new PasswordHistoryEntity();
        history.setTenantId(tenantId);
        history.setUserId(userId);
        history.setAlgorithm(passwordHasher.algorithmOf(hash));
        history.setSecret(hash);
        historyMapper.insert(history);
        trimHistory(userId);

        PasswordPolicyEntity policy = policyService.getEffectivePolicy(tenantId);
        LocalDateTime now = LocalDateTime.now();
        boolean hasExpiry = policy.getExpireDays() != null && policy.getExpireDays() > 0;
        UserEntity update = new UserEntity();
        update.setId(userId);
        update.setPasswordChangedAt(now);
        if (hasExpiry) {
            update.setPasswordExpiredAt(now.plusDays(policy.getExpireDays()));
        }
        update.setMustChangePassword(mustChange ? 1 : 0);
        userMapper.updateById(update);
        if (!hasExpiry) {
            userMapper.clearPasswordExpiredAt(userId);
        }

        // 四条改密路径共用这一个发布点，设置初始口令同样发布：CSV 导入与身份源同步都会更新已有
        // 用户，该用户可能持有活跃会话。同步进来的账号没有 credential 行，
        // 但可先以 Passkey / 魔法链接等无口令方式登录（UserService#createFromSource 为这批账号写入
        // must_change_password 标记），因此此前没有口令不能推出此前没有会话。新建账号查不到会话，
        // 监听器空执行一次的代价小于漏掉一次应下线的会话：安全侧 fail closed。
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_PASSWORD_CHANGED, tenantId)
                .with("userId", userId)
                .with("mustChangePassword", mustChange)
                .with("operator", operator));
        AuditEvent audit = baseAudit(tenantId, userId, operator, eventType);
        audit.addDetail("algorithm", passwordHasher.algorithmOf(hash)).addDetail("mustChange", mustChange);
        auditService.record(audit);
    }

    private void trimHistory(Long userId) {
        List<PasswordHistoryEntity> histories = historyMapper.selectList(
                new LambdaQueryWrapper<PasswordHistoryEntity>()
                        .eq(PasswordHistoryEntity::getUserId, userId)
                        .orderByDesc(PasswordHistoryEntity::getId));
        if (histories.size() > HISTORY_KEEP) {
            List<Long> stale = histories.subList(HISTORY_KEEP, histories.size())
                    .stream().map(PasswordHistoryEntity::getId).toList();
            historyMapper.deleteByIds(stale);
        }
    }

    CredentialEntity findActiveCredential(Long tenantId, Long userId) {
        return credentialMapper.selectOne(new LambdaQueryWrapper<CredentialEntity>()
                .eq(CredentialEntity::getTenantId, tenantId)
                .eq(CredentialEntity::getUserId, userId)
                .in(CredentialEntity::getType, List.of("PASSWORD", "SM3_PASSWORD"))
                .eq(CredentialEntity::getPrimaryFlag, 1)
                .eq(CredentialEntity::getStatus, "ACTIVE")
                .orderByDesc(CredentialEntity::getId)
                .last("LIMIT 1"));
    }

    private UserEntity requireUser(Long tenantId, Long userId) {
        UserEntity user = userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getId, userId)
                .eq(UserEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (user == null) {
            throw new BizException(ErrorCode.USER_NOT_FOUND, "用户不存在: " + userId);
        }
        return user;
    }

    private String usernameOf(Long tenantId, Long userId) {
        UserEntity user = userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getId, userId)
                .eq(UserEntity::getTenantId, tenantId)
                .select(UserEntity::getUsername)
                .last("LIMIT 1"));
        return user == null ? null : user.getUsername();
    }

    private AuditEvent baseAudit(Long tenantId, Long userId, String username, String eventType) {
        return AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.USER_ADMIN)
                .eventType(eventType)
                .targetType("USER")
                .targetId(String.valueOf(userId))
                .targetName(username)
                .build();
    }

    private void auditFailure(Long tenantId, Long userId, String eventType, String message) {
        AuditEvent audit = baseAudit(tenantId, userId, usernameOf(tenantId, userId), eventType);
        audit.setResult(com.nexusiam.audit.AuditResult.FAILURE);
        audit.setErrorCode(String.valueOf(ErrorCode.PASSWORD_POLICY_VIOLATION.getCode()));
        audit.setErrorMessage(message);
        auditService.record(audit);
    }
}
