package com.nexusiam.identity.task;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.entity.PasswordPolicyEntity;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.service.PasswordPolicyService;
import com.nexusiam.identity.support.UserStatusFlow;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.session.impl.RedisLockSupport;
import com.nexusiam.template.TemplateSeedData;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * 口令到期前提醒：逐租户按生效策略的 warn_before_days 扫出即将到期的用户，各发一条站内信。
 * 幂等靠 Redis SETNX 标记（键含租户/用户/到期时刻），改密换周期即换键，同一周期只发一次。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class PasswordExpiryWarnTask {

    private static final String LOCK_CHECK = "identity:password-expiry-warn";
    private static final Duration LOCK_TTL = Duration.ofMinutes(10);

    private static final String MARK_PREFIX = "nexusiam:identity:pwd-expiry-warn:";
    private static final String TENANT_ARCHIVED = "ARCHIVED";

    private final TenantMapper tenantMapper;
    private final UserMapper userMapper;
    private final PasswordPolicyService policyService;
    private final RedisLockSupport lockSupport;
    private final StringRedisTemplate redis;
    private final Optional<NotificationPort> notificationPort;

    @Scheduled(fixedDelayString = "${nexusiam.identity.password-expiry-warn.check-interval-millis:3600000}",
            initialDelayString = "${nexusiam.identity.password-expiry-warn.initial-delay-millis:60000}")
    public void warnExpiringPasswords() {
        if (notificationPort.isEmpty()) {
            return;
        }
        boolean executed = lockSupport.runWithLock(LOCK_CHECK, LOCK_TTL, this::scan);
        if (!executed) {
            log.debug("其他节点正在检查口令到期提醒，本次跳过");
        }
    }

    private void scan() {
        List<Long> tenantIds = tenantIds();
        LocalDateTime now = LocalDateTime.now();
        int warned = 0;
        for (Long tenantId : tenantIds) {
            try {
                // 调度线程没有请求上下文，逐租户切换上下文：策略解析、用户查询与站内信都归属该租户
                warned += TenantContext.runAs(tenantId, true, true, () -> warnTenant(tenantId, now));
            } catch (Exception e) {
                // 单个租户异常不得中断整轮：其余租户的提醒继续发送
                log.error("处理口令到期提醒失败 tenant={}: {}", tenantId, e.getMessage());
            }
        }
        if (warned > 0) {
            log.info("口令到期提醒完成 tenants={} warned={}", tenantIds.size(), warned);
        }
    }

    private int warnTenant(Long tenantId, LocalDateTime now) {
        // 与登录改密闸门同一口径：生效策略由 PasswordPolicyService 解析，不另写一套回退规则
        PasswordPolicyEntity policy = policyService.getEffectivePolicy(tenantId);
        Integer warnDays = policy.getWarnBeforeDays();
        if (warnDays == null || warnDays <= 0) {
            return 0;
        }
        List<UserEntity> users = userMapper.selectList(new LambdaQueryWrapper<UserEntity>()
                .select(UserEntity::getId, UserEntity::getUsername, UserEntity::getPasswordExpiredAt)
                .eq(UserEntity::getTenantId, tenantId)
                .eq(UserEntity::getStatus, UserStatusFlow.ACTIVE)
                .isNotNull(UserEntity::getPasswordExpiredAt)
                .gt(UserEntity::getPasswordExpiredAt, now)
                .le(UserEntity::getPasswordExpiredAt, now.plusDays(warnDays)));
        int warned = 0;
        for (UserEntity user : users) {
            if (warnOnce(tenantId, user, now)) {
                warned++;
            }
        }
        return warned;
    }

    private boolean warnOnce(Long tenantId, UserEntity user, LocalDateTime now) {
        LocalDateTime expireAt = user.getPasswordExpiredAt();
        String key = MARK_PREFIX + tenantId + ":" + user.getId() + ":" + expireAt.toEpochSecond(ZoneOffset.UTC);
        // 只扫窗口内用户，距到期时长 ≤ warnDays；+1 天让标记覆盖整个提醒窗口，又在到期后自然失效，不拖到下一周期
        Duration ttl = Duration.between(now, expireAt).plusDays(1);
        // 先认领标记再发送：发送失败只丢失这一条，不会在每个调度周期重复发送（与 TenantExpiryTask 同一失败方向）
        if (!markOnce(key, ttl)) {
            return false;
        }
        send(tenantId, user, expireAt, ChronoUnit.DAYS.between(now, expireAt));
        return true;
    }

    private void send(Long tenantId, UserEntity user, LocalDateTime expireAt, long daysRemaining) {
        Map<String, Object> variables = new LinkedHashMap<>();
        // 通用站内信模板只接受 {{title}} 与 {{body}}，文案在此组装为最终内容；原始字段一并保留，便于发送日志排查
        variables.put("title", "您的登录密码即将到期");
        variables.put("body", "您的登录密码将于 " + expireAt.toLocalDate() + " 到期（剩余 " + daysRemaining
                + " 天）。请及时修改密码，以免到期后无法登录。");
        variables.put("passwordExpiredAt", expireAt.toString());
        variables.put("daysRemaining", daysRemaining);
        try {
            notificationPort.get().send(NotificationPort.SendRequest.builder()
                    .tenantId(tenantId)
                    .channel("INBOX")
                    .templateCode(TemplateSeedData.builtinCode("INBOX", "NOTIFY"))
                    .scene("NOTIFY")
                    .recipientUserId(user.getId())
                    .recipientName(user.getUsername())
                    .bizType("USER")
                    .bizId(String.valueOf(user.getId()))
                    .recordInbox(true)
                    .variables(variables)
                    .build());
        } catch (Exception e) {
            log.warn("发送口令到期提醒失败 tenant={} userId={}: {}", tenantId, user.getId(), e.getMessage());
        }
    }

    /**
     * 一次性标记。写入失败按「已提醒」处理：少发一条优于在 Redis 异常期间每个调度周期重发。
     */
    private boolean markOnce(String key, Duration ttl) {
        try {
            return Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(key, "1", ttl));
        } catch (Exception e) {
            log.warn("口令到期提醒去重标记写入失败，本次跳过: key={}, err={}", key, e.getMessage());
            return false;
        }
    }

    /** 平台租户(0)不在 nxi_tenant 表里，需显式补上；归档租户已死，跳过。直接查表而不复用 ueba.ActiveTenants，避免 identity↔ueba 包环。 */
    private List<Long> tenantIds() {
        Set<Long> ids = new LinkedHashSet<>();
        ids.add(TenantContext.PLATFORM_TENANT_ID);
        List<TenantEntity> tenants = tenantMapper.selectList(new LambdaQueryWrapper<TenantEntity>()
                .select(TenantEntity::getId)
                .ne(TenantEntity::getStatus, TENANT_ARCHIVED));
        for (TenantEntity tenant : tenants) {
            if (tenant.getId() != null) {
                ids.add(tenant.getId());
            }
        }
        return new ArrayList<>(ids);
    }
}