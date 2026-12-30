package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.entity.OneTimeTokenEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.OneTimeTokenMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.session.impl.RedisLockSupport;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.Set;

/**
 * 一次性令牌：签发只存 SHA-256 哈希，核销用数据库条件更新
 * （used_count < max_uses 且未过期）防并发重复使用。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class OneTimeTokenService {

    public static final String TYPE_EMAIL_VERIFY = "EMAIL_VERIFY";
    public static final String TYPE_MOBILE_VERIFY = "MOBILE_VERIFY";
    public static final String TYPE_PASSWORD_RESET = "PASSWORD_RESET";
    public static final String TYPE_MAGIC_LINK = "MAGIC_LINK";
    public static final String TYPE_ADMIN_INVITE = "ADMIN_INVITE";
    public static final String TYPE_STEP_UP = "STEP_UP";
    public static final String TYPE_DEVICE_APPROVAL = "DEVICE_APPROVAL";
    /**
     * 验证码首因子登录。
     *
     * <p>刻意不与 {@code EMAIL_VERIFY}/{@code MOBILE_VERIFY} 复用：那两个是注册核验码，
     * 复用就等于让一枚注册验证码直接当登录凭据使。除了类型分开，签发时还要带
     * {@code purpose=OTP_LOGIN} 的用途标记，核销侧两个都查。</p>
     */
    public static final String TYPE_LOGIN_OTP = "LOGIN_OTP";

    private static final Set<String> TYPES = Set.of(TYPE_EMAIL_VERIFY, TYPE_MOBILE_VERIFY, TYPE_PASSWORD_RESET,
            TYPE_MAGIC_LINK, TYPE_ADMIN_INVITE, TYPE_STEP_UP, TYPE_DEVICE_APPROVAL, TYPE_LOGIN_OTP);

    private static final Map<String, Integer> DEFAULT_TTL_SECONDS = Map.of(
            TYPE_EMAIL_VERIFY, 86400,
            TYPE_MOBILE_VERIFY, 86400,
            TYPE_PASSWORD_RESET, 1800,
            TYPE_MAGIC_LINK, 600,
            TYPE_ADMIN_INVITE, 604800,
            TYPE_STEP_UP, 300,
            TYPE_DEVICE_APPROVAL, 900,
            TYPE_LOGIN_OTP, 300);

    /**
     * 本身就是登录凭据的类型：只能为调用者本人签发。管理员替别人签一枚，等于替别人登录。
     */
    private static final Set<String> SELF_ONLY_TYPES = Set.of(TYPE_MAGIC_LINK, TYPE_STEP_UP, TYPE_LOGIN_OTP);

    /**
     * 签发即作废同类旧令牌的类型。{@code ADMIN_INVITE}/{@code DEVICE_APPROVAL}/{@code STEP_UP}
     * 刻意不在内：邀请、待审批设备、并行的升级挑战本来就该同时存在多枚未用令牌。
     */
    private static final Set<String> SUPERSEDING_TYPES = Set.of(TYPE_PASSWORD_RESET, TYPE_MAGIC_LINK,
            TYPE_EMAIL_VERIFY, TYPE_MOBILE_VERIFY, TYPE_LOGIN_OTP);

    private static final String LOCK_PURGE_EXPIRED = "identity:one-time-token-purge";

    /** 一条不带 LIMIT 的批量 DELETE，表大时可能跑很久；任务本身每天一次，锁留长一点没有代价。 */
    private static final Duration LOCK_TTL = Duration.ofMinutes(10);

    private final OneTimeTokenMapper tokenMapper;
    private final UserMapper userMapper;
    private final AuditService auditService;
    private final RedisLockSupport lockSupport;

    @Data
    public static class IssuedToken {
        private String token;
        private String tokenType;
        private Long userId;
        private String target;
        private LocalDateTime expireAt;
        private Integer maxUses;
    }

    @Data
    public static class ConsumedToken {
        private Long id;
        private Long tenantId;
        private String tokenType;
        private Long userId;
        private String target;
        private String channel;
        private Map<String, Object> payload;
        private Integer usedCount;
    }

    @Transactional(rollbackFor = Exception.class)
    public IssuedToken issue(Long tenantId, String tokenType, Long userId, String target,
                             String channel, Map<String, Object> payload,
                             Integer ttlSeconds, Integer maxUses) {
        return issue(tenantId, tokenType, userId, target, channel, payload, ttlSeconds, maxUses, null);
    }

    /**
     * 允许调用方自带明文令牌：注册验证码这类必须让人手工敲入的场景，
     * 内部生成的 48 位随机串没法用。落库仍然只存 SHA-256，核销链路不变。
     */
    @Transactional(rollbackFor = Exception.class)
    public IssuedToken issue(Long tenantId, String tokenType, Long userId, String target,
                             String channel, Map<String, Object> payload,
                             Integer ttlSeconds, Integer maxUses, String rawToken) {
        String type = tokenType == null ? "" : tokenType.trim().toUpperCase();
        if (!TYPES.contains(type)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "非法的令牌类型: " + tokenType);
        }
        Long tenant = tenantId == null ? TenantContext.tenantId() : tenantId;
        requireIssuableTarget(tenant, type, userId);
        supersedePrevious(tenant, type, userId, target);
        int ttl = ttlSeconds == null || ttlSeconds <= 0
                ? DEFAULT_TTL_SECONDS.getOrDefault(type, 600) : ttlSeconds;
        String raw = rawToken == null || rawToken.isBlank() ? CodecUtils.randomToken(48) : rawToken.trim();
        OneTimeTokenEntity entity = new OneTimeTokenEntity();
        entity.setTenantId(tenant);
        entity.setTokenHash(CodecUtils.sha256Hex(raw));
        entity.setTokenType(type);
        entity.setUserId(userId);
        entity.setTarget(target);
        entity.setChannel(channel);
        entity.setPayload(payload == null || payload.isEmpty() ? null : JsonUtils.toJson(payload));
        entity.setMaxUses(maxUses == null || maxUses < 1 ? 1 : maxUses);
        entity.setUsedCount(0);
        entity.setExpireAt(LocalDateTime.now().plusSeconds(ttl));
        entity.setIp(TenantContext.ip());
        tokenMapper.insert(entity);

        auditService.record(AuditEvent.builder()
                .tenantId(entity.getTenantId())
                .category(AuditCategory.USER_ADMIN)
                .eventType("one_time_token.issued")
                .targetType("ONE_TIME_TOKEN")
                .targetId(String.valueOf(entity.getId()))
                .targetName(type)
                .detail(Map.of("tokenType", type, "userId", userId == null ? "" : userId,
                        "target", target == null ? "" : target, "ttlSeconds", ttl))
                .build());

        IssuedToken issued = new IssuedToken();
        issued.setToken(raw);
        issued.setTokenType(type);
        issued.setUserId(userId);
        issued.setTarget(target);
        issued.setExpireAt(entity.getExpireAt());
        issued.setMaxUses(entity.getMaxUses());
        return issued;
    }

    /**
     * 签发目标校验：目标必须落在签发租户内，且调用方有权操作它。
     *
     * <p>明文令牌随响应返回调用方，可签发即等同于可取得该凭据。缺少平台管理员这一层校验时，
     * 同租户的 TENANT_ADMIN 可为平台管理员签发 PASSWORD_RESET，再通过匿名核销取得全平台权限。</p>
     *
     * <p>没有主体时不拦截：该情形是匿名自助流程（忘记密码 / 魔法链接 / 验证码登录），userId 由服务端按登录标识
     * 查出，令牌只投递到账号自身登记的邮箱或手机，调用方无法取得明文；在此抛错会使
     * 「该账号是平台管理员」成为匿名可探测的信号。</p>
     */
    private void requireIssuableTarget(Long tenantId, String type, Long userId) {
        if (userId == null) {
            // 注册核验码：账号还不存在，令牌绑的是投递目标而不是用户
            return;
        }
        UserEntity target = userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getId, userId)
                .eq(UserEntity::getTenantId, tenantId)
                .select(UserEntity::getId, UserEntity::getIsPlatformAdmin)
                .last("LIMIT 1"));
        if (target == null) {
            throw new BizException(ErrorCode.USER_NOT_FOUND, "令牌目标用户不存在: " + userId);
        }
        UserPrincipal caller = SecurityUtils.currentPrincipal().orElse(null);
        if (caller == null) {
            return;
        }
        SecurityUtils.requireCanOperatePlatformAdmin(target.getIsPlatformAdmin());
        if (SELF_ONLY_TYPES.contains(type) && !userId.equals(caller.getId())) {
            throw new BizException(ErrorCode.FORBIDDEN, "登录凭据只能为本人签发");
        }
    }

    /**
     * 作废同主体同类型的未用旧令牌：重置码这类凭据不该堆叠，否则一枚泄露的旧码在有效期内一直能用。
     * 顶满 used_count 而不是删行，核销的条件更新与前置校验都会拒，审计也还留着签发记录。
     */
    private void supersedePrevious(Long tenantId, String type, Long userId, String target) {
        if (!SUPERSEDING_TYPES.contains(type)) {
            return;
        }
        if (userId == null && (target == null || target.isBlank())) {
            return;
        }
        tokenMapper.update(null, new LambdaUpdateWrapper<OneTimeTokenEntity>()
                .eq(OneTimeTokenEntity::getTenantId, tenantId)
                .eq(OneTimeTokenEntity::getTokenType, type)
                .eq(userId != null, OneTimeTokenEntity::getUserId, userId)
                .isNull(userId == null, OneTimeTokenEntity::getUserId)
                .eq(userId == null, OneTimeTokenEntity::getTarget, target)
                .isNull(OneTimeTokenEntity::getConsumedAt)
                .setSql("used_count = max_uses, consumed_at = NOW()"));
    }

    /** 核销令牌。类型/用户不匹配、过期、超次、并发重复使用均拒绝。 */
    @Transactional(rollbackFor = Exception.class)
    public ConsumedToken consume(String rawToken, String expectedType, Long expectedUserId) {
        if (rawToken == null || rawToken.isBlank()) {
            throw new BizException(ErrorCode.TOKEN_INVALID, "令牌不能为空");
        }
        String hash = CodecUtils.sha256Hex(rawToken.trim());
        OneTimeTokenEntity entity = tokenMapper.selectOne(new LambdaQueryWrapper<OneTimeTokenEntity>()
                .eq(OneTimeTokenEntity::getTokenHash, hash)
                .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.TOKEN_INVALID, "令牌无效");
        }
        if (entity.getExpireAt() == null || entity.getExpireAt().isBefore(LocalDateTime.now())) {
            throw new BizException(ErrorCode.TOKEN_EXPIRED, "令牌已过期");
        }
        if (entity.getUsedCount() != null && entity.getMaxUses() != null
                && entity.getUsedCount() >= entity.getMaxUses()) {
            throw new BizException(ErrorCode.TOKEN_INVALID, "令牌已被使用");
        }
        if (expectedType != null && !expectedType.isBlank()
                && !entity.getTokenType().equalsIgnoreCase(expectedType.trim())) {
            throw new BizException(ErrorCode.TOKEN_INVALID, "令牌类型不匹配");
        }
        if (expectedUserId != null && !expectedUserId.equals(entity.getUserId())) {
            throw new BizException(ErrorCode.TOKEN_INVALID, "令牌与用户不匹配");
        }
        int updated = tokenMapper.consumeAtomically(hash);
        if (updated == 0) {
            throw new BizException(ErrorCode.TOKEN_INVALID, "令牌已被使用或已失效");
        }

        auditService.record(AuditEvent.builder()
                .tenantId(entity.getTenantId())
                .category(AuditCategory.USER_ADMIN)
                .eventType("one_time_token.consumed")
                .targetType("ONE_TIME_TOKEN")
                .targetId(String.valueOf(entity.getId()))
                .targetName(entity.getTokenType())
                .detail(Map.of("userId", entity.getUserId() == null ? "" : entity.getUserId()))
                .build());

        ConsumedToken consumed = new ConsumedToken();
        consumed.setId(entity.getId());
        consumed.setTenantId(entity.getTenantId());
        consumed.setTokenType(entity.getTokenType());
        consumed.setUserId(entity.getUserId());
        consumed.setTarget(entity.getTarget());
        consumed.setChannel(entity.getChannel());
        consumed.setPayload(entity.getPayload() == null ? Map.of() : JsonUtils.toMap(entity.getPayload()));
        consumed.setUsedCount((entity.getUsedCount() == null ? 0 : entity.getUsedCount()) + 1);
        return consumed;
    }

    /** 仅校验不核销，供前置检查使用。 */
    public ConsumedToken peek(String rawToken, String expectedType) {
        if (rawToken == null || rawToken.isBlank()) {
            throw new BizException(ErrorCode.TOKEN_INVALID, "令牌不能为空");
        }
        OneTimeTokenEntity entity = tokenMapper.selectOne(new LambdaQueryWrapper<OneTimeTokenEntity>()
                .eq(OneTimeTokenEntity::getTokenHash, CodecUtils.sha256Hex(rawToken.trim()))
                .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.TOKEN_INVALID, "令牌无效");
        }
        if (entity.getExpireAt() == null || entity.getExpireAt().isBefore(LocalDateTime.now())) {
            throw new BizException(ErrorCode.TOKEN_EXPIRED, "令牌已过期");
        }
        if (expectedType != null && !expectedType.isBlank()
                && !entity.getTokenType().equalsIgnoreCase(expectedType.trim())) {
            throw new BizException(ErrorCode.TOKEN_INVALID, "令牌类型不匹配");
        }
        ConsumedToken consumed = new ConsumedToken();
        consumed.setId(entity.getId());
        consumed.setTenantId(entity.getTenantId());
        consumed.setTokenType(entity.getTokenType());
        consumed.setUserId(entity.getUserId());
        consumed.setTarget(entity.getTarget());
        consumed.setChannel(entity.getChannel());
        consumed.setPayload(entity.getPayload() == null ? Map.of() : JsonUtils.toMap(entity.getPayload()));
        consumed.setUsedCount(entity.getUsedCount());
        return consumed;
    }

    /** 每日清理过期 7 天以上的令牌。 */
    @Scheduled(cron = "${nexusiam.identity.one-time-token.purge-cron:0 40 3 * * ?}")
    public void purgeExpired() {
        boolean executed = lockSupport.runWithLock(LOCK_PURGE_EXPIRED, LOCK_TTL, () -> {
            try {
                int purged = tokenMapper.purgeExpired();
                if (purged > 0) {
                    log.info("purged {} expired one-time tokens", purged);
                }
            } catch (Exception e) {
                log.warn("purge expired one-time tokens failed: {}", e.getMessage());
            }
        });
        if (!executed) {
            log.debug("其他节点正在清理过期一次性令牌，本次跳过");
        }
    }
}
