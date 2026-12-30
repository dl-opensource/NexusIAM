package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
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
import com.nexusiam.crypto.PasswordHasher;
import com.nexusiam.identity.dto.PasswordPolicySaveRequest;
import com.nexusiam.identity.dto.PasswordPolicyVO;
import com.nexusiam.identity.entity.PasswordHistoryEntity;
import com.nexusiam.identity.entity.PasswordPolicyEntity;
import com.nexusiam.identity.mapper.PasswordHistoryMapper;
import com.nexusiam.identity.mapper.PasswordPolicyMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * 密码策略管理与校验。平台级策略（tenant_id=0）由种子数据内置，
 * 查询按「租户默认 → 租户任一启用 → 平台默认 → 内置默认」顺序回退。
 */
@Service
@RequiredArgsConstructor
public class PasswordPolicyService {

    private static final Set<String> COMMON_WEAK_PASSWORDS = Set.of(
            "123456", "12345678", "123456789", "1234567890", "password", "password1",
            "admin", "admin123", "root", "root123", "qwerty", "qwerty123", "abc123",
            "111111", "000000", "iloveyou", "letmein", "welcome", "nexusiam", "nexusiam@2026",
            "p@ssw0rd", "passw0rd", "a123456", "88888888", "1qaz2wsx", "qwe123");

    private static final Pattern SPECIAL = Pattern.compile("[^A-Za-z0-9]");

    private final PasswordPolicyMapper policyMapper;
    private final PasswordHistoryMapper historyMapper;
    private final PasswordHasher passwordHasher;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;

    @Transactional(rollbackFor = Exception.class)
    public Long create(Long tenantId, PasswordPolicySaveRequest request) {
        Long exists = policyMapper.selectCount(new LambdaQueryWrapper<PasswordPolicyEntity>()
                .eq(PasswordPolicyEntity::getTenantId, tenantId)
                .eq(PasswordPolicyEntity::getName, request.getName()));
        if (exists != null && exists > 0) {
            throw new BizException(ErrorCode.CONFLICT, "同名密码策略已存在: " + request.getName());
        }
        PasswordPolicyEntity entity = new PasswordPolicyEntity();
        entity.setTenantId(tenantId);
        applyRequest(entity, request);
        policyMapper.insert(entity);
        if (Boolean.TRUE.equals(request.getIsDefault())) {
            markDefault(tenantId, entity.getId());
        }
        audit(tenantId, "password_policy.created", entity.getId(), entity.getName());
        eventPublisher.publish(IdentityEvent.of("password_policy.created", tenantId)
                .with("policyId", entity.getId()));
        return entity.getId();
    }

    @Transactional(rollbackFor = Exception.class)
    public void update(Long tenantId, Long id, PasswordPolicySaveRequest request) {
        PasswordPolicyEntity entity = requirePolicy(tenantId, id);
        // requirePolicy 为了让租户能读到对自己生效的平台级策略，把 tenant_id=0 也纳入了可见范围；
        // 但可见不等于可改：不加这道闸，任一租户管理员都能把全平台的口令规则改弱（包括平台管理员自己的账号），
        // 而 delete() 早就明确拒绝了平台内置策略。平台管理员的会话绑定在其归属租户上，因此按身份而非租户上下文豁免。
        if (entity.getTenantId() != null && entity.getTenantId() == TenantContext.PLATFORM_TENANT_ID
                && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "平台级密码策略只能由平台管理员修改");
        }
        applyRequest(entity, request);
        policyMapper.updateById(entity);
        if (Boolean.TRUE.equals(request.getIsDefault())) {
            // 按策略自身的租户重置默认位：平台管理员改平台级策略时，其会话租户是归属租户，
            // 用调用方租户会把归属租户的默认策略清空，而平台级默认位却出现两条并存。
            markDefault(entity.getTenantId(), id);
        }
        audit(tenantId, "password_policy.updated", id, entity.getName());
        eventPublisher.publish(IdentityEvent.of("password_policy.updated", tenantId).with("policyId", id));
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long id) {
        PasswordPolicyEntity entity = requirePolicy(tenantId, id);
        if (entity.getTenantId() == TenantContext.PLATFORM_TENANT_ID) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "平台内置密码策略不允许删除");
        }
        if (Integer.valueOf(1).equals(entity.getIsDefault())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "默认密码策略不允许删除，请先切换默认策略");
        }
        policyMapper.deleteById(id);
        audit(tenantId, "password_policy.deleted", id, entity.getName());
        eventPublisher.publish(IdentityEvent.of("password_policy.deleted", tenantId).with("policyId", id));
    }

    public PasswordPolicyVO get(Long tenantId, Long id) {
        return PasswordPolicyVO.from(requirePolicy(tenantId, id));
    }

    public PageResult<PasswordPolicyVO> page(Long tenantId, PageQuery query) {
        Page<PasswordPolicyEntity> page = policyMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()),
                new LambdaQueryWrapper<PasswordPolicyEntity>()
                        .and(w -> w.eq(PasswordPolicyEntity::getTenantId, tenantId)
                                .or().eq(PasswordPolicyEntity::getTenantId, TenantContext.PLATFORM_TENANT_ID))
                        .like(query.getKeyword() != null, PasswordPolicyEntity::getName, query.getKeyword())
                        .orderByDesc(PasswordPolicyEntity::getIsDefault)
                        .orderByAsc(PasswordPolicyEntity::getId));
        return PageResult.of(page.getRecords().stream().map(PasswordPolicyVO::from).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    /** 生效策略：租户默认 → 租户任一启用 → 平台默认 → 内置默认。 */
    public PasswordPolicyEntity getEffectivePolicy(Long tenantId) {
        if (tenantId != null && tenantId != TenantContext.PLATFORM_TENANT_ID) {
            PasswordPolicyEntity policy = firstPolicy(tenantId);
            if (policy != null) {
                return policy;
            }
        }
        PasswordPolicyEntity platform = firstPolicy(TenantContext.PLATFORM_TENANT_ID);
        return platform != null ? platform : builtinFallback();
    }

    /** 校验密码是否符合策略，返回违规项列表（空列表表示通过）。 */
    public List<String> validate(Long tenantId, String rawPassword, String username) {
        return validateAgainst(getEffectivePolicy(tenantId), rawPassword, username);
    }

    /** 在策略校验基础上追加历史复用与当前密码重复检查。 */
    public List<String> validateForUser(Long tenantId, Long userId, String rawPassword, String username) {
        PasswordPolicyEntity policy = getEffectivePolicy(tenantId);
        List<String> violations = new ArrayList<>(validateAgainst(policy, rawPassword, username));
        if (userId != null && policy.getHistoryCount() != null && policy.getHistoryCount() > 0) {
            List<PasswordHistoryEntity> histories = historyMapper.selectList(
                    new LambdaQueryWrapper<PasswordHistoryEntity>()
                            .eq(PasswordHistoryEntity::getUserId, userId)
                            .orderByDesc(PasswordHistoryEntity::getId)
                            .last("LIMIT " + Math.min(policy.getHistoryCount(), 50)));
            for (PasswordHistoryEntity history : histories) {
                if (passwordHasher.matches(rawPassword, history.getSecret())) {
                    violations.add("不能复用最近 " + policy.getHistoryCount() + " 次使用过的密码");
                    break;
                }
            }
        }
        return violations;
    }

    private List<String> validateAgainst(PasswordPolicyEntity policy, String rawPassword, String username) {
        List<String> violations = new ArrayList<>();
        if (rawPassword == null || rawPassword.isEmpty()) {
            violations.add("密码不能为空");
            return violations;
        }
        int length = rawPassword.length();
        if (policy.getMinLength() != null && length < policy.getMinLength()) {
            violations.add("密码长度不能少于 " + policy.getMinLength() + " 位");
        }
        if (policy.getMaxLength() != null && length > policy.getMaxLength()) {
            violations.add("密码长度不能超过 " + policy.getMaxLength() + " 位");
        }
        if (flag(policy.getRequireUppercase()) && !rawPassword.chars().anyMatch(Character::isUpperCase)) {
            violations.add("密码必须包含大写字母");
        }
        if (flag(policy.getRequireLowercase()) && !rawPassword.chars().anyMatch(Character::isLowerCase)) {
            violations.add("密码必须包含小写字母");
        }
        if (flag(policy.getRequireDigit()) && !rawPassword.chars().anyMatch(Character::isDigit)) {
            violations.add("密码必须包含数字");
        }
        if (flag(policy.getRequireSpecial()) && !SPECIAL.matcher(rawPassword).find()) {
            violations.add("密码必须包含特殊字符");
        }
        if (flag(policy.getDisallowUsername()) && username != null && !username.isBlank()) {
            String lowerPassword = rawPassword.toLowerCase();
            String lowerUsername = username.trim().toLowerCase();
            if (lowerPassword.contains(lowerUsername)) {
                violations.add("密码不能包含用户名");
            }
            int at = lowerUsername.indexOf('@');
            if (at > 2 && lowerPassword.contains(lowerUsername.substring(0, at))) {
                violations.add("密码不能包含用户名前缀");
            }
        }
        if (policy.getCustomRegex() != null && !policy.getCustomRegex().isBlank()) {
            try {
                if (!Pattern.matches(policy.getCustomRegex(), rawPassword)) {
                    violations.add("密码不满足自定义规则: " + policy.getCustomRegex());
                }
            } catch (PatternSyntaxException e) {
                violations.add("密码策略的自定义正则配置有误");
            }
        }
        if (flag(policy.getBreachCheckEnabled())
                && COMMON_WEAK_PASSWORDS.contains(rawPassword.toLowerCase())) {
            violations.add("密码位于常见弱密码/泄露密码库中，请更换");
        }
        return violations;
    }

    private PasswordPolicyEntity firstPolicy(Long tenantId) {
        return policyMapper.selectOne(new LambdaQueryWrapper<PasswordPolicyEntity>()
                .eq(PasswordPolicyEntity::getTenantId, tenantId)
                .eq(PasswordPolicyEntity::getStatus, "ACTIVE")
                .orderByDesc(PasswordPolicyEntity::getIsDefault)
                .orderByAsc(PasswordPolicyEntity::getId)
                .last("LIMIT 1"));
    }

    private PasswordPolicyEntity builtinFallback() {
        PasswordPolicyEntity policy = new PasswordPolicyEntity();
        policy.setTenantId(TenantContext.PLATFORM_TENANT_ID);
        policy.setName("内置兜底策略");
        policy.setMinLength(8);
        policy.setMaxLength(64);
        policy.setRequireUppercase(1);
        policy.setRequireLowercase(1);
        policy.setRequireDigit(1);
        policy.setRequireSpecial(1);
        policy.setDisallowUsername(1);
        policy.setHistoryCount(5);
        policy.setExpireDays(0);
        policy.setWarnBeforeDays(7);
        policy.setMaxFailedAttempts(5);
        policy.setLockDurationMinutes(30);
        policy.setBreachCheckEnabled(0);
        policy.setIsDefault(1);
        policy.setStatus("ACTIVE");
        return policy;
    }

    private PasswordPolicyEntity requirePolicy(Long tenantId, Long id) {
        PasswordPolicyEntity entity = id == null ? null : policyMapper.selectOne(
                new LambdaQueryWrapper<PasswordPolicyEntity>()
                        .eq(PasswordPolicyEntity::getId, id)
                        .and(w -> w.eq(PasswordPolicyEntity::getTenantId, tenantId)
                                .or().eq(PasswordPolicyEntity::getTenantId, TenantContext.PLATFORM_TENANT_ID))
                        .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "密码策略不存在: " + id);
        }
        return entity;
    }

    private void markDefault(Long tenantId, Long id) {
        PasswordPolicyEntity reset = new PasswordPolicyEntity();
        reset.setIsDefault(0);
        policyMapper.update(reset, new LambdaQueryWrapper<PasswordPolicyEntity>()
                .eq(PasswordPolicyEntity::getTenantId, tenantId)
                .eq(PasswordPolicyEntity::getIsDefault, 1));
        PasswordPolicyEntity set = new PasswordPolicyEntity();
        set.setId(id);
        set.setIsDefault(1);
        policyMapper.updateById(set);
    }

    private void applyRequest(PasswordPolicyEntity entity, PasswordPolicySaveRequest request) {
        entity.setName(request.getName());
        if (request.getMinLength() != null) {
            entity.setMinLength(request.getMinLength());
        }
        if (request.getMaxLength() != null) {
            entity.setMaxLength(request.getMaxLength());
        }
        if (entity.getMinLength() != null && entity.getMaxLength() != null
                && entity.getMinLength() > entity.getMaxLength()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "最小长度不能大于最大长度");
        }
        entity.setRequireUppercase(request.getRequireUppercase() == null
                ? entity.getRequireUppercase() : bool(request.getRequireUppercase()));
        entity.setRequireLowercase(request.getRequireLowercase() == null
                ? entity.getRequireLowercase() : bool(request.getRequireLowercase()));
        entity.setRequireDigit(request.getRequireDigit() == null
                ? entity.getRequireDigit() : bool(request.getRequireDigit()));
        entity.setRequireSpecial(request.getRequireSpecial() == null
                ? entity.getRequireSpecial() : bool(request.getRequireSpecial()));
        entity.setDisallowUsername(request.getDisallowUsername() == null
                ? entity.getDisallowUsername() : bool(request.getDisallowUsername()));
        entity.setHistoryCount(request.getHistoryCount() == null
                ? entity.getHistoryCount() : Math.max(0, request.getHistoryCount()));
        entity.setExpireDays(request.getExpireDays() == null
                ? entity.getExpireDays() : Math.max(0, request.getExpireDays()));
        entity.setWarnBeforeDays(request.getWarnBeforeDays() == null
                ? entity.getWarnBeforeDays() : request.getWarnBeforeDays());
        entity.setMaxFailedAttempts(request.getMaxFailedAttempts() == null
                ? entity.getMaxFailedAttempts() : Math.max(0, request.getMaxFailedAttempts()));
        entity.setLockDurationMinutes(request.getLockDurationMinutes() == null
                ? entity.getLockDurationMinutes() : Math.max(0, request.getLockDurationMinutes()));
        entity.setBreachCheckEnabled(request.getBreachCheckEnabled() == null
                ? entity.getBreachCheckEnabled() : bool(request.getBreachCheckEnabled()));
        if (request.getCustomRegex() != null) {
            if (request.getCustomRegex().isBlank()) {
                entity.setCustomRegex(null);
            } else {
                try {
                    Pattern.compile(request.getCustomRegex());
                } catch (PatternSyntaxException e) {
                    throw new BizException(ErrorCode.BAD_REQUEST, "自定义正则语法错误: " + e.getMessage());
                }
                entity.setCustomRegex(request.getCustomRegex());
            }
        }
        entity.setStatus(request.getStatus() == null
                ? (entity.getStatus() == null ? "ACTIVE" : entity.getStatus())
                : request.getStatus().toUpperCase());
    }

    private Integer bool(Boolean value) {
        return Boolean.TRUE.equals(value) ? 1 : 0;
    }

    private boolean flag(Integer value) {
        return value != null && value == 1;
    }

    private void audit(Long tenantId, String eventType, Long targetId, String targetName) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.CONFIG)
                .eventType(eventType)
                .targetType("PASSWORD_POLICY")
                .targetId(String.valueOf(targetId))
                .targetName(targetName)
                .build());
    }
}
